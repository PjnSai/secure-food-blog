// Recipes (create, read, update, delete, search), comments and reports.
import express from "express";
import { db, withTransaction } from "../db/pool.js";
import { requireAuth } from "../middleware/auth.js";
import { verifyCsrfToken } from "../middleware/csrf.js";
import { limit, isOn } from "../utils/settings.js";
import { limits } from "../middleware/rateLimit.js";
import { RateLimiter, ipBucket } from "../utils/rateLimiter.js";
import { takeSearch, isNewAccount } from "../utils/visitors.js";
import { limitsOff } from "../middleware/visitorLimits.js";
import {
  parseRecipeForm, checkUploadedImages, checkImageQuota, saveImage, deleteImages, isStoredImageName, thumbsFor,
} from "../middleware/upload.js";
import { accountUsage, recipeFootprint, photosBytes, formatBytes, usageLine } from "../utils/usage.js";
import { editsPerDay, editsPerHour, photoSavesPerDay, savesPerHour, savesPerDay } from "../utils/accountLimiters.js";
import { backToActivity } from "../middleware/auth.js";
import {
  validateRecipe, validateComment, validateReason, searchTerm, pageNumber, escapeLike,
  isUuid, ALLOWED_TAGS,
} from "../utils/validation.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";
import { displayName } from "../db/users.js";

const router = express.Router();

const notFound = res => res.status(404).render("error.ejs", {
  title: "Not found", message: "That recipe doesn't exist or isn't available.",
});

// Ids in URLs must be UUIDs. Anything else is a 404 before any query runs.
for (const name of ["id", "commentId"]) {
  router.param(name, (req, res, next, value) => (isUuid(value) ? next() : notFound(res)));
}

// Daily limits per account, counted in the database so they still apply
// after a restart and across several servers. They're far above what a
// real cook does in a day, and stop one account flooding the site with
// recipes (disk space), comments (spam) or reports (admin workload).
export const DAILY_LIMITS = {
  get recipes() { return limit("dailyRecipes"); },
  get comments() { return limit("dailyComments"); },
};
const maxOpenReports = () => limit("maxOpenReports");

async function createdToday(table, userId, hours = 24) {
  // table is one of two fixed names chosen by the code, never user input.
  const { rows } = await db.query(
    `SELECT COUNT(*)::int AS n FROM ${table === "recipes" ? "recipes" : "comments"}
     WHERE user_id = $1 AND created_at > NOW() - make_interval(hours => $2::int)`,
    [userId, hours],
  );
  return rows[0].n;
}

const hourlyLimitPage = (res, what, max) => res.status(429).set("Retry-After", "3600").render("error.ejs", {
  title: "Hourly limit reached",
  message: `You can add ${max} ${what} an hour. Please try again a little later; nothing you've saved is lost.`,
});

// Recipe saves that carry photos, per account per day (the hourly limit is
// limits.upload). A save without photos never counts.
const hasPhotos = files => Boolean(files.main_image?.length || files.extra_images?.length);
const photoDayLimitPage = res => res.status(429).render("error.ejs", {
  title: "Daily photo limit reached",
  message: `You can save recipes with new photos ${limit("dailyPhotoSaves")} times a day. Text-only edits still work. Please add photos again tomorrow.`,
});

const dailyLimitPage = (res, what) => res.status(429).render("error.ejs", {
  title: "Daily limit reached",
  message: `You've reached today's limit of ${DAILY_LIMITS[what]} ${what}. Please try again tomorrow.`,
});

// Runs before the upload is read, so files are never buffered for a
// request that will be refused.
async function recipeQuota(req, res, next) {
  if (!isOn("uploadsOpen")) {
    return res.status(503).render("error.ejs", { title: "Posting paused", message: "New recipes are paused for a short while. Please try again later." });
  }
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM recipes WHERE user_id = $1", [req.user.user_id]);
  if (n >= limit("maxRecipesPerUser")) {
    await audit(req, "limit.recipe_total", { flagged: true });
    return res.status(429).render("error.ejs", {
      title: "Recipe limit reached",
      message: `Each account can hold ${limit("maxRecipesPerUser")} recipes. Delete an old one to add a new one.`,
    });
  }
  if ((await createdToday("recipes", req.user.user_id)) >= DAILY_LIMITS.recipes) {
    await audit(req, "limit.daily_recipes", { flagged: true });
    return dailyLimitPage(res, "recipes");
  }
  if ((await createdToday("recipes", req.user.user_id, 1)) >= limit("hourlyRecipes")) {
    return hourlyLimitPage(res, "recipes", limit("hourlyRecipes"));
  }
  if (photoSavesPerDay.isBlocked(req.user.user_id)) return photoDayLimitPage(res);
  return next();
}

// What the recipe form shows: the account's allowances and, when editing,
// what this recipe uses now (with each photo's size, so the page can say
// what removing one frees).
async function formUsage(userId, recipe = null) {
  const usage = await accountUsage(userId);
  let footprint = null;
  let photoSizes = {};
  if (recipe) {
    footprint = await recipeFootprint(recipe);
    const names = [recipe.main_image, ...recipe.extra_images];
    const { rows } = await db.query(
      `SELECT COALESCE(thumb_of, name) AS photo, SUM(size_bytes)::int AS bytes FROM images
       WHERE name = ANY($1::text[]) OR thumb_of = ANY($1::text[]) GROUP BY 1`, [names]);
    photoSizes = Object.fromEntries(rows.map(r => [r.photo, r.bytes]));
  }
  return { usage, footprint, photoSizes, formatBytes, maxImageKb: limit("maxImageKb"), maxThumbKb: limit("maxThumbKb") };
}

// SQL fragment: hide content between two people when either has blocked
// the other. $n is the viewer's id (NULL for visitors).
const notBlocked = (authorCol, viewerParam) => `
  (${viewerParam}::uuid IS NULL OR NOT EXISTS (
     SELECT 1 FROM blocks b
     WHERE (b.blocker_id = ${authorCol} AND b.blocked_id = ${viewerParam}::uuid)
        OR (b.blocker_id = ${viewerParam}::uuid AND b.blocked_id = ${authorCol})))`;

// ------------------------------------------------------------ list pages

router.get("/", async (req, res) => {
  const viewer = req.user?.user_id ?? null;
  const { rows } = await db.query(
    `SELECT r.recipe_id, r.title, r.description, r.main_image, r.prep_time, r.cook_time, u.handle
     FROM recipes r JOIN users u ON u.user_id = r.user_id
     WHERE r.is_hidden = FALSE AND u.status = 'active' AND ${notBlocked("r.user_id", "$1")}
     ORDER BY r.created_at DESC LIMIT 8`,
    [viewer],
  );
  res.render("index.ejs", { recipes: rows });
});

// Text search scans titles, descriptions and ingredients, so searches have
// their own limit; plain browsing and tag filters only use the site-wide one.
const searchLimit = (req, res, next) => {
  if (!req.query.q) return next();
  if (!isOn("searchOpen")) {
    return res.status(503).render("error.ejs", { title: "Search paused", message: "Search is paused for a short while. You can still browse." });
  }
  // Searches per hour: per account for members, per address for signed-out
  // visitors (utils/visitors.js), counted after the per-minute limits pass.
  return searchLimits(req, res, () => {
    if (limitsOff()) return next();
    const isNew = isNewAccount(req.user);
    const hour = takeSearch({ userId: req.user?.user_id ?? null, address: ipBucket(req.ip), isNew });
    if (hour.ok) return next();
    res.set("Retry-After", String(hour.retryAfter));
    return res.status(429).render("error.ejs", {
      title: "Search limit reached",
      message: req.user
        ? `You can run ${isNew ? Math.max(1, Math.floor(limit("memberSearchesPerHour") * limit("newAccountPct") / 100)) : limit("memberSearchesPerHour")} searches an hour${isNew ? " while your account is new" : ""}. You can still browse by tag, and search comes back within the hour.`
        : `Signed-out visitors can run ${limit("previewSearchesPerHour")} searches an hour. Create a free account or sign in to search more, or browse by tag.`,
    });
  });
};
// The whole-site cap protects the database from many addresses searching at
// once. Established members (accounts past newAccountDays) don't count
// towards it and aren't stopped by it: they have their own per-account
// limits, and this way scripts from many addresses can't switch search off
// for the site's real members. Signed-out visitors and new accounts share it.
const searchLimits = (req, res, next) => limits.search(req, res, () => (
  req.user && !isNewAccount(req.user) ? next() : limits.searchSite(req, res, next)));

router.get("/browse", searchLimit, async (req, res) => {
  const viewer = req.user?.user_id ?? null;
  const q = searchTerm(req.query.q);
  const tag = Object.hasOwn(ALLOWED_TAGS, req.query.tag ?? "") ? req.query.tag : "";
  const page = pageNumber(req.query.page, limit("maxBrowsePage"));
  const pageSize = limit("recipesPerPage");

  // Fully parameterised: the search text is a value, never part of the SQL.
  const { rows } = await db.query(
    `SELECT r.recipe_id, r.title, r.description, r.main_image, r.prep_time, r.cook_time, u.handle
     FROM recipes r JOIN users u ON u.user_id = r.user_id
     WHERE r.is_hidden = FALSE AND u.status = 'active'
       AND ($1 = '' OR r.title ILIKE $2 OR r.description ILIKE $2
            OR recipe_ingredients_text(r.ingredients) ILIKE $2)
       AND ($3 = '' OR $3 = ANY (r.tags))
       AND ${notBlocked("r.user_id", "$4")}
     ORDER BY r.created_at DESC
     LIMIT $5 OFFSET $6`,
    [q, `%${escapeLike(q)}%`, tag, viewer, pageSize + 1, (page - 1) * pageSize],
  );
  res.render("browse.ejs", {
    recipes: rows.slice(0, pageSize),
    q, tag, page,
    hasNext: rows.length > pageSize,
    tags: ALLOWED_TAGS,
  });
});

// ------------------------------------------------------------ view

async function loadVisibleRecipe(req, recipeId) {
  const viewer = req.user?.user_id ?? null;
  const isAdmin = req.user?.role === "admin";
  const { rows } = await db.query(
    `SELECT r.*, u.handle, u.first_name_enc, u.last_name_enc, u.status AS author_status
     FROM recipes r JOIN users u ON u.user_id = r.user_id
     WHERE r.recipe_id = $1
       AND ($3 OR ((r.is_hidden = FALSE AND u.status = 'active') OR r.user_id = $2::uuid))
       AND ($3 OR ${notBlocked("r.user_id", "$2")})`,
    [recipeId, viewer, isAdmin],
  );
  return rows[0] ?? null;
}

// What's left of today's and the total allowance, shown under the form
// heading, so people see a limit coming instead of hitting it.
async function recipeAllowance(userId) {
  const { rows: [{ total }] } = await db.query("SELECT COUNT(*)::int AS total FROM recipes WHERE user_id = $1", [userId]);
  const today = await createdToday("recipes", userId);
  return {
    todayLeft: Math.max(0, DAILY_LIMITS.recipes - today),
    todayMax: DAILY_LIMITS.recipes,
    totalLeft: Math.max(0, limit("maxRecipesPerUser") - total),
  };
}

router.get("/recipes/new", requireAuth, async (req, res) => {
  // Say so before anyone types a whole recipe that can't be saved.
  if (!isOn("uploadsOpen")) {
    return res.status(503).render("error.ejs", { title: "Posting paused", message: "New recipes are paused for a short while. Please try again later." });
  }
  res.render("recipe-form.ejs", {
    recipe: null, values: { allow_comments: "on" }, error: null, tags: ALLOWED_TAGS, maxExtra: limit("maxExtraImages"),
    allowance: await recipeAllowance(req.user.user_id), ...(await formUsage(req.user.user_id)),
  });
});

router.get("/recipes/:id", async (req, res) => {
  const recipe = await loadVisibleRecipe(req, req.params.id);
  if (!recipe) return notFound(res);
  const viewer = req.user?.user_id ?? null;

  // Comments are shown oldest first, a page at a time ("?cpage=last" opens
  // the newest page, used after posting).
  const visibleComments = `FROM comments c JOIN users u ON u.user_id = c.user_id
     WHERE c.recipe_id = $1 AND c.is_hidden = FALSE AND u.status = 'active'
       AND ${notBlocked("c.user_id", "$2")}`;
  const { rows: [{ total }] } = await db.query(
    `SELECT COUNT(*)::int AS total ${visibleComments}`, [recipe.recipe_id, viewer],
  );
  const commentsPerPage = limit("commentsPerPage");
  const commentPages = Math.max(1, Math.ceil(total / commentsPerPage));
  const commentPage = req.query.cpage === "last" ? commentPages : Math.min(pageNumber(req.query.cpage), commentPages);
  const { rows: comments } = await db.query(
    `SELECT c.comment_id, c.body, c.created_at, c.user_id, u.handle ${visibleComments}
     ORDER BY c.created_at ASC, c.comment_id LIMIT $3 OFFSET $4`,
    [recipe.recipe_id, viewer, commentsPerPage, (commentPage - 1) * commentsPerPage],
  );

  res.render("recipe.ejs", {
    recipe,
    author: { handle: recipe.handle, name: displayName(recipe) },
    comments,
    commentTotal: total,
    commentPage,
    commentPages,
    isOwner: viewer === recipe.user_id,
    tags: ALLOWED_TAGS,
    commentUsage: viewer ? await accountUsage(viewer) : null,
    saved: viewer ? (await db.query("SELECT 1 FROM saved_recipes WHERE user_id = $1 AND recipe_id = $2", [viewer, recipe.recipe_id])).rows.length > 0 : false,
  });
});

// ------------------------------------------------------------ create

router.post("/recipes", requireAuth, limits.upload, recipeQuota, parseRecipeForm, verifyCsrfToken, async (req, res) => {
  const files = req.files ?? {};
  let recipe;
  try {
    checkUploadedImages(files);
    recipe = validateRecipe(req.body);
    await checkImageQuota(req.user.user_id, files);
    if (!files.main_image?.length) {
      const err = new Error("Add a main photo of the dish.");
      err.expose = true;
      throw err;
    }
  } catch (err) {
    if (!err.expose) throw err;
    if (err.uploadRejected) audit(req, "upload.rejected", { details: { reason: "content" } });
    return res.status(400).render("recipe-form.ejs", {
      recipe: null, values: req.body, error: err.message, tags: ALLOWED_TAGS, maxExtra: limit("maxExtraImages"),
      ...(await formUsage(req.user.user_id)),
    });
  }

  const saved = [];
  const thumbs = thumbsFor(files);
  try {
    const mainImage = await saveImage(files.main_image[0], req.user.user_id, thumbs.main);
    saved.push(mainImage);
    for (const [i, file] of (files.extra_images ?? []).entries()) saved.push(await saveImage(file, req.user.user_id, thumbs.extras[i]));

    const { rows } = await db.query(
      `INSERT INTO recipes (user_id, title, description, ingredients, steps, prep_time, cook_time,
                            servings, tags, main_image, extra_images, video_id, allow_comments)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING recipe_id`,
      [req.user.user_id, recipe.title, recipe.description, recipe.ingredients, recipe.steps,
        recipe.prepTime, recipe.cookTime, recipe.servings, recipe.tags, mainImage, saved.slice(1),
        recipe.videoId, recipe.allowComments],
    );
    await audit(req, "recipe.created", { targetId: rows[0].recipe_id });
    photoSavesPerDay.hit(req.user.user_id);
    const footprint = await recipeFootprint({ ...recipe, main_image: mainImage, extra_images: saved.slice(1) });
    setFlash(req, "success", `Recipe published. It uses ${formatBytes(footprint.total)} (${footprint.photos} photo${footprint.photos === 1 ? "" : "s"} ${formatBytes(footprint.photoBytes)}, text ${formatBytes(footprint.textBytes)}). ${usageLine(await accountUsage(req.user.user_id))}`, { clearDrafts: true });
    return res.redirect(303, `/recipes/${rows[0].recipe_id}`);
  } catch (err) {
    await deleteImages(saved); // don't leave orphaned images behind
    throw err;
  }
});

// ------------------------------------------------------------ update

// Ownership is checked BEFORE the upload is parsed, so nobody can make the
// server buffer files for a recipe they don't own.
async function loadOwnRecipe(req, res, next) {
  const { rows } = await db.query(
    "SELECT * FROM recipes WHERE recipe_id = $1 AND user_id = $2",
    [req.params.id, req.user.user_id],
  );
  if (!rows.length) {
    await audit(req, "recipe.edit_denied", { targetId: req.params.id, flagged: true });
    return notFound(res);
  }
  req.recipe = rows[0];
  return next();
}

function formValues(recipe) {
  return {
    title: recipe.title,
    description: recipe.description,
    ingredients: recipe.ingredients,
    steps: recipe.steps,
    prep_time: String(recipe.prep_time),
    cook_time: String(recipe.cook_time),
    servings: String(recipe.servings),
    tags: recipe.tags,
    video: recipe.video_id ? `https://www.youtube.com/watch?v=${recipe.video_id}` : "",
    allow_comments: recipe.allow_comments ? "on" : "",
  };
}

router.get("/recipes/:id/edit", requireAuth, loadOwnRecipe, async (req, res) => {
  res.render("recipe-form.ejs", {
    recipe: req.recipe, values: formValues(req.recipe), error: null, tags: ALLOWED_TAGS, maxExtra: limit("maxExtraImages"),
    ...(await formUsage(req.user.user_id, req.recipe)),
  });
});

// Edits: the uploads switch applies to them too (an edit can add photos),
// and each account has a daily number of edits, so the edit form can't be
// used to rewrite content or churn photos without end.

function editAllowed(req, res, next) {
  if (!isOn("uploadsOpen")) {
    return res.status(503).render("error.ejs", { title: "Editing paused", message: "Editing recipes is paused for a short while. Your recipe hasn't changed. Please try again later." });
  }
  if (editsPerDay.isBlocked(req.user.user_id)) {
    return res.status(429).render("error.ejs", {
      title: "Daily limit reached",
      message: `You've reached today's limit of ${limit("dailyRecipeEdits")} recipe edits. Please try again tomorrow.`,
    });
  }
  if (editsPerHour.isBlocked(req.user.user_id)) {
    return res.status(429).set("Retry-After", "3600").render("error.ejs", {
      title: "Hourly limit reached",
      message: `You can make ${limit("hourlyRecipeEdits")} recipe edits an hour. Your recipe hasn't changed. Please try again a little later.`,
    });
  }
  return next();
}

router.post("/recipes/:id/edit", requireAuth, loadOwnRecipe, editAllowed, limits.upload, parseRecipeForm, verifyCsrfToken, async (req, res) => {
  const current = req.recipe;
  const files = req.files ?? {};
  // The hourly upload limit is for photos: an edit that sends none (fixing a
  // typo) gives its attempt back. The daily edit limit still applies.
  if (!hasPhotos(files)) limits.upload.refund(req);
  else if (photoSavesPerDay.isBlocked(req.user.user_id)) return photoDayLimitPage(res);
  const toList = v => (Array.isArray(v) ? v : v ? [v] : []);
  // Only images that really belong to this recipe can be removed.
  const removeExtras = toList(req.body.delete_images).filter(name => current.extra_images.includes(name));
  const keptExtras = current.extra_images.filter(name => !removeExtras.includes(name));

  const before = await recipeFootprint(current);
  let recipe;
  try {
    checkUploadedImages(files);
    recipe = validateRecipe(req.body);
    // Photos replaced or removed in this edit free their space first.
    const freeing = await photosBytes([...removeExtras, ...(files.main_image?.length ? [current.main_image] : [])]);
    await checkImageQuota(req.user.user_id, files, freeing);
    if (keptExtras.length + (files.extra_images?.length ?? 0) > limit("maxExtraImages")) {
      const err = new Error(`A recipe can have at most ${limit("maxExtraImages")} extra photos. Remove some first.`);
      err.expose = true;
      throw err;
    }
  } catch (err) {
    if (!err.expose) throw err;
    return res.status(400).render("recipe-form.ejs", {
      recipe: current, values: req.body, error: err.message, tags: ALLOWED_TAGS, maxExtra: limit("maxExtraImages"),
      ...(await formUsage(req.user.user_id, current)),
    });
  }

  const saved = [];
  const thumbs = thumbsFor(files);
  try {
    let mainImage = current.main_image;
    if (files.main_image?.length) {
      mainImage = await saveImage(files.main_image[0], req.user.user_id, thumbs.main);
      saved.push(mainImage);
    }
    const newExtras = [];
    for (const [i, file] of (files.extra_images ?? []).entries()) {
      const name = await saveImage(file, req.user.user_id, thumbs.extras[i]);
      saved.push(name);
      newExtras.push(name);
    }

    const { rowCount } = await db.query(
      `UPDATE recipes SET title=$1, description=$2, ingredients=$3, steps=$4, prep_time=$5,
              cook_time=$6, servings=$7, tags=$8, main_image=$9, extra_images=$10, video_id=$11,
              allow_comments=$12, updated_at=NOW()
       WHERE recipe_id = $13 AND user_id = $14`,
      [recipe.title, recipe.description, recipe.ingredients, recipe.steps, recipe.prepTime,
        recipe.cookTime, recipe.servings, recipe.tags, mainImage, [...keptExtras, ...newExtras],
        recipe.videoId, recipe.allowComments, current.recipe_id, req.user.user_id],
    );
    if (rowCount !== 1) {
      await deleteImages(saved);
      return notFound(res);
    }
    editsPerDay.hit(req.user.user_id);
    editsPerHour.hit(req.user.user_id);
    if (hasPhotos(files)) photoSavesPerDay.hit(req.user.user_id);
    const replacedMain = mainImage !== current.main_image ? [current.main_image] : [];
    await deleteImages([...removeExtras, ...replacedMain]);
    await audit(req, "recipe.updated", { targetId: current.recipe_id });
    const after = await recipeFootprint({ ...recipe, main_image: mainImage, extra_images: [...keptExtras, ...newExtras] });
    const change = after.total - before.total;
    const changeText = change === 0 ? "no change" : `${change > 0 ? "+" : "-"}${formatBytes(Math.abs(change))}`;
    setFlash(req, "success", `Recipe updated. It now uses ${formatBytes(after.total)} (was ${formatBytes(before.total)}, ${changeText}). ${usageLine(await accountUsage(req.user.user_id))}`, { clearDrafts: true });
    return res.redirect(303, `/recipes/${current.recipe_id}`);
  } catch (err) {
    await deleteImages(saved);
    throw err;
  }
});

// ------------------------------------------------------------ delete

router.post("/recipes/:id/delete", requireAuth, limits.write, async (req, res) => {
  // The owner check is part of the DELETE itself.
  const { rows: [own] } = await db.query("SELECT * FROM recipes WHERE recipe_id = $1 AND user_id = $2", [req.params.id, req.user.user_id]);
  const freed = own ? await recipeFootprint(own) : null;
  const { rows } = await db.query(
    "DELETE FROM recipes WHERE recipe_id = $1 AND user_id = $2 RETURNING main_image, extra_images",
    [req.params.id, req.user.user_id],
  );
  if (!rows.length) {
    await audit(req, "recipe.delete_denied", { targetId: req.params.id, flagged: true });
    return notFound(res);
  }
  await deleteImages([rows[0].main_image, ...rows[0].extra_images].filter(isStoredImageName));
  await audit(req, "recipe.deleted", { targetId: req.params.id });
  setFlash(req, "success", `Recipe deleted, freeing ${formatBytes(freed?.total ?? 0)}. ${usageLine(await accountUsage(req.user.user_id))}`, { clearDrafts: true });
  return res.redirect(303, backToActivity(req) ?? `/u/${req.user.handle}`);
});

// ------------------------------------------------------------ comments

router.post("/recipes/:id/comments", requireAuth, limits.write, async (req, res) => {
  const recipe = await loadVisibleRecipe(req, req.params.id);
  if (!recipe) return notFound(res);
  if (!recipe.allow_comments) {
    setFlash(req, "warning", "Comments are turned off for this recipe.");
    return res.redirect(303, `/recipes/${recipe.recipe_id}`);
  }
  if (!isOn("commentsOpen")) {
    setFlash(req, "warning", "Comments are paused for a short while. Please try again later.");
    return res.redirect(303, `/recipes/${recipe.recipe_id}`);
  }
  if ((await createdToday("comments", req.user.user_id)) >= DAILY_LIMITS.comments) {
    await audit(req, "limit.daily_comments", { flagged: true });
    return dailyLimitPage(res, "comments");
  }
  if ((await createdToday("comments", req.user.user_id, 1)) >= limit("hourlyComments")) {
    return hourlyLimitPage(res, "comments", limit("hourlyComments"));
  }
  const { rows: [{ n: kept }] } = await db.query("SELECT COUNT(*)::int AS n FROM comments WHERE user_id = $1", [req.user.user_id]);
  if (kept >= limit("maxCommentsPerUser")) {
    setFlash(req, "warning", `You have ${kept} comments, the most an account can keep (${limit("maxCommentsPerUser")}). Delete an old comment to post a new one. Nothing was posted.`);
    return res.redirect(303, `/recipes/${recipe.recipe_id}#comments`);
  }
  let body;
  try {
    body = validateComment(req.body.body);
  } catch (err) {
    setFlash(req, "error", err.message);
    return res.redirect(303, `/recipes/${recipe.recipe_id}#comments`);
  }
  // Slow down floods and refuse the same text twice in a row (spam).
  const { rows: [last] } = await db.query(
    "SELECT body, EXTRACT(EPOCH FROM (NOW() - created_at)) AS age FROM comments WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
    [req.user.user_id],
  );
  if (last && (Number(last.age) < limit("commentCooldownSec") || (last.body === body && Number(last.age) < 3600))) {
    setFlash(req, "warning", "Please wait a moment before posting another comment (and avoid posting the same text twice).");
    return res.redirect(303, `/recipes/${recipe.recipe_id}#comments`);
  }
  // Repeat the block check in the INSERT itself (defence in depth).
  const { rowCount } = await db.query(
    `INSERT INTO comments (recipe_id, user_id, body)
     SELECT $1, $2, $3
     WHERE NOT EXISTS (SELECT 1 FROM blocks
                       WHERE (blocker_id = $4 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $4))`,
    [recipe.recipe_id, req.user.user_id, body, recipe.user_id],
  );
  if (rowCount) await audit(req, "comment.created", { targetId: recipe.recipe_id });
  const u = rowCount ? await accountUsage(req.user.user_id) : null;
  setFlash(req, rowCount ? "success" : "warning", rowCount
    ? `Comment posted (${formatBytes(Buffer.byteLength(body, "utf8"))}). Comments: ${u.comments} of ${u.commentsMax} kept, ${u.commentsToday} of ${u.commentsTodayMax} today.`
    : "You can't comment on this recipe.");
  return res.redirect(303, `/recipes/${recipe.recipe_id}?cpage=last#comments`);
});

// Comment authors can delete their comments; recipe owners can remove
// comments on their own recipes.
router.post("/comments/:commentId/delete", requireAuth, limits.write, async (req, res) => {
  const { rows } = await db.query(
    `DELETE FROM comments c USING recipes r
     WHERE c.comment_id = $1 AND r.recipe_id = c.recipe_id
       AND (c.user_id = $2 OR r.user_id = $2)
     RETURNING c.recipe_id, c.user_id`,
    [req.params.commentId, req.user.user_id],
  );
  if (!rows.length) return notFound(res);
  await audit(req, "comment.deleted", { targetId: req.params.commentId });
  if (rows[0].user_id === req.user.user_id) {
    const u = await accountUsage(req.user.user_id);
    setFlash(req, "success", `Comment removed. Comments: ${u.comments} of ${u.commentsMax} kept.`);
  } else {
    setFlash(req, "success", "Comment removed.");
  }
  return res.redirect(303, backToActivity(req) ?? `/recipes/${rows[0].recipe_id}#comments`);
});

// ------------------------------------------------------------ saved recipes

const savedLine = async userId => {
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM saved_recipes WHERE user_id = $1", [userId]);
  return `Saved recipes: ${n} of ${limit("maxSavedRecipes")}${n >= limit("maxSavedRecipes") * 0.8 ? " (nearly full: remove some you no longer need)" : ""}.`;
};

router.post("/recipes/:id/save", requireAuth, limits.write, async (req, res) => {
  const recipe = await loadVisibleRecipe(req, req.params.id);
  if (!recipe) return notFound(res);
  const back = `/recipes/${recipe.recipe_id}`;
  const userId = req.user.user_id;
  if (savesPerHour.isBlocked(userId) || savesPerDay.isBlocked(userId)) {
    const hourly = savesPerHour.isBlocked(userId);
    setFlash(req, "warning", hourly
      ? `You can save ${limit("hourlySaves")} recipes an hour. Please try again a little later.`
      : `You can save ${limit("dailySaves")} recipes a day. Please try again tomorrow.`);
    return res.redirect(303, back);
  }
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM saved_recipes WHERE user_id = $1", [userId]);
  if (n >= limit("maxSavedRecipes")) {
    setFlash(req, "warning", `Your saved list is full (${limit("maxSavedRecipes")} recipes). Remove one on My activity to save another. Nothing was saved.`);
    return res.redirect(303, back);
  }
  const { rowCount } = await db.query(
    "INSERT INTO saved_recipes (user_id, recipe_id) VALUES ($1, $2) ON CONFLICT DO NOTHING", [userId, recipe.recipe_id]);
  if (rowCount) { savesPerHour.hit(userId); savesPerDay.hit(userId); }
  setFlash(req, "success", `${rowCount ? "Saved." : "Already saved."} ${await savedLine(userId)}`);
  return res.redirect(303, back);
});

router.post("/recipes/:id/unsave", requireAuth, limits.write, async (req, res) => {
  const { rowCount } = await db.query(
    "DELETE FROM saved_recipes WHERE user_id = $1 AND recipe_id = $2", [req.user.user_id, req.params.id]);
  setFlash(req, "success", `${rowCount ? "Removed from your saved recipes." : "That recipe wasn't saved."} ${await savedLine(req.user.user_id)}`);
  return res.redirect(303, backToActivity(req) ?? `/recipes/${req.params.id}`);
});

// ------------------------------------------------------------ reports

const REPORT_TARGETS = {
  recipe: "SELECT user_id AS owner FROM recipes WHERE recipe_id = $1",
  comment: "SELECT user_id AS owner FROM comments WHERE comment_id = $1",
  user: "SELECT user_id AS owner FROM users WHERE user_id = $1",
};

router.post("/report", requireAuth, limits.write, async (req, res) => {
  const { target_type: type, target_id: targetId } = req.body;
  const back = typeof req.body.back === "string" && /^\/(?!\/)[a-z0-9/_-]*$/i.test(req.body.back) ? req.body.back : "/";
  if (typeof type !== "string" || !Object.hasOwn(REPORT_TARGETS, type) || !isUuid(targetId)) return notFound(res);

  const { rows } = await db.query(REPORT_TARGETS[type], [targetId]);
  if (!rows.length || rows[0].owner === req.user.user_id) return notFound(res);

  const { rows: [{ open }] } = await db.query(
    "SELECT COUNT(*)::int AS open FROM reports WHERE reporter_id = $1 AND status = 'open'", [req.user.user_id],
  );
  if (open >= maxOpenReports()) {
    setFlash(req, "warning", `You have ${maxOpenReports()} reports waiting for an admin. Please wait until some are reviewed.`);
    return res.redirect(303, back);
  }

  let reason;
  try {
    reason = validateReason(req.body.reason);
  } catch (err) {
    setFlash(req, "error", err.message);
    return res.redirect(303, back);
  }
  await db.query(
    `INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES ($1, $2, $3, $4)
     ON CONFLICT (reporter_id, target_type, target_id) WHERE status = 'open' DO NOTHING`,
    [req.user.user_id, type, targetId, reason],
  );
  await audit(req, "report.created", { targetId, details: { type } });
  setFlash(req, "success", "Thanks. An admin will review your report.");
  return res.redirect(303, back);
});

export default router;
