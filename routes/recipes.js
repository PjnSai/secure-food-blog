// Recipes (create, read, update, delete, search), comments and reports.
import express from "express";
import { db, withTransaction } from "../db/pool.js";
import { requireAuth } from "../middleware/auth.js";
import { verifyCsrfToken } from "../middleware/csrf.js";
import { limits } from "../middleware/rateLimit.js";
import {
  parseRecipeForm, checkUploadedImages, saveImage, deleteImages, isStoredImageName, MAX_EXTRA_IMAGES,
} from "../middleware/upload.js";
import {
  validateRecipe, validateComment, validateReason, searchTerm, pageNumber, escapeLike,
  isUuid, ALLOWED_TAGS,
} from "../utils/validation.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";
import { displayName } from "../db/users.js";

const router = express.Router();
const PAGE_SIZE = 12;

const notFound = res => res.status(404).render("error.ejs", {
  title: "Not found", message: "That recipe doesn't exist or isn't available.",
});

// Ids in URLs must be UUIDs. Anything else is a 404 before any query runs.
for (const name of ["id", "commentId"]) {
  router.param(name, (req, res, next, value) => (isUuid(value) ? next() : notFound(res)));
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

router.get("/browse", async (req, res) => {
  const viewer = req.user?.user_id ?? null;
  const q = searchTerm(req.query.q);
  const tag = Object.hasOwn(ALLOWED_TAGS, req.query.tag ?? "") ? req.query.tag : "";
  const page = pageNumber(req.query.page);

  // Fully parameterised: the search text is a value, never part of the SQL.
  const { rows } = await db.query(
    `SELECT r.recipe_id, r.title, r.description, r.main_image, r.prep_time, r.cook_time, u.handle
     FROM recipes r JOIN users u ON u.user_id = r.user_id
     WHERE r.is_hidden = FALSE AND u.status = 'active'
       AND ($1 = '' OR r.title ILIKE $2 OR r.description ILIKE $2
            OR EXISTS (SELECT 1 FROM unnest(r.ingredients) i WHERE i ILIKE $2))
       AND ($3 = '' OR $3 = ANY (r.tags))
       AND ${notBlocked("r.user_id", "$4")}
     ORDER BY r.created_at DESC
     LIMIT $5 OFFSET $6`,
    [q, `%${escapeLike(q)}%`, tag, viewer, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE],
  );
  res.render("browse.ejs", {
    recipes: rows.slice(0, PAGE_SIZE),
    q, tag, page,
    hasNext: rows.length > PAGE_SIZE,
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

router.get("/recipes/new", requireAuth, (req, res) => {
  res.render("recipe-form.ejs", { recipe: null, values: { allow_comments: "on" }, error: null, tags: ALLOWED_TAGS, maxExtra: MAX_EXTRA_IMAGES });
});

router.get("/recipes/:id", async (req, res) => {
  const recipe = await loadVisibleRecipe(req, req.params.id);
  if (!recipe) return notFound(res);
  const viewer = req.user?.user_id ?? null;

  const { rows: comments } = await db.query(
    `SELECT c.comment_id, c.body, c.created_at, c.user_id, u.handle
     FROM comments c JOIN users u ON u.user_id = c.user_id
     WHERE c.recipe_id = $1 AND c.is_hidden = FALSE AND u.status = 'active'
       AND ${notBlocked("c.user_id", "$2")}
     ORDER BY c.created_at ASC LIMIT 200`,
    [recipe.recipe_id, viewer],
  );

  res.render("recipe.ejs", {
    recipe,
    author: { handle: recipe.handle, name: displayName(recipe) },
    comments,
    isOwner: viewer === recipe.user_id,
    tags: ALLOWED_TAGS,
  });
});

// ------------------------------------------------------------ create

router.post("/recipes", requireAuth, limits.upload, parseRecipeForm, verifyCsrfToken, async (req, res) => {
  const files = req.files ?? {};
  let recipe;
  try {
    checkUploadedImages(files);
    recipe = validateRecipe(req.body);
    if (!files.main_image?.length) {
      const err = new Error("Add a main photo of the dish.");
      err.expose = true;
      throw err;
    }
  } catch (err) {
    if (!err.expose) throw err;
    if (err.uploadRejected) audit(req, "upload.rejected", { details: { reason: "content" } });
    return res.status(400).render("recipe-form.ejs", {
      recipe: null, values: req.body, error: err.message, tags: ALLOWED_TAGS, maxExtra: MAX_EXTRA_IMAGES,
    });
  }

  const saved = [];
  try {
    const mainImage = await saveImage(files.main_image[0]);
    saved.push(mainImage);
    for (const file of files.extra_images ?? []) saved.push(await saveImage(file));

    const { rows } = await db.query(
      `INSERT INTO recipes (user_id, title, description, ingredients, steps, prep_time, cook_time,
                            servings, tags, main_image, extra_images, video_id, allow_comments)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING recipe_id`,
      [req.user.user_id, recipe.title, recipe.description, recipe.ingredients, recipe.steps,
        recipe.prepTime, recipe.cookTime, recipe.servings, recipe.tags, mainImage, saved.slice(1),
        recipe.videoId, recipe.allowComments],
    );
    await audit(req, "recipe.created", { targetId: rows[0].recipe_id });
    setFlash(req, "success", "Recipe published.", { clearDrafts: true });
    return res.redirect(303, `/recipes/${rows[0].recipe_id}`);
  } catch (err) {
    await deleteImages(saved); // don't leave orphaned files behind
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

router.get("/recipes/:id/edit", requireAuth, loadOwnRecipe, (req, res) => {
  res.render("recipe-form.ejs", {
    recipe: req.recipe, values: formValues(req.recipe), error: null, tags: ALLOWED_TAGS, maxExtra: MAX_EXTRA_IMAGES,
  });
});

router.post("/recipes/:id/edit", requireAuth, loadOwnRecipe, limits.upload, parseRecipeForm, verifyCsrfToken, async (req, res) => {
  const current = req.recipe;
  const files = req.files ?? {};
  const toList = v => (Array.isArray(v) ? v : v ? [v] : []);
  // Only images that really belong to this recipe can be removed.
  const removeExtras = toList(req.body.delete_images).filter(name => current.extra_images.includes(name));
  const keptExtras = current.extra_images.filter(name => !removeExtras.includes(name));

  let recipe;
  try {
    checkUploadedImages(files);
    recipe = validateRecipe(req.body);
    if (keptExtras.length + (files.extra_images?.length ?? 0) > MAX_EXTRA_IMAGES) {
      const err = new Error(`A recipe can have at most ${MAX_EXTRA_IMAGES} extra photos. Remove some first.`);
      err.expose = true;
      throw err;
    }
  } catch (err) {
    if (!err.expose) throw err;
    return res.status(400).render("recipe-form.ejs", {
      recipe: current, values: req.body, error: err.message, tags: ALLOWED_TAGS, maxExtra: MAX_EXTRA_IMAGES,
    });
  }

  const saved = [];
  try {
    let mainImage = current.main_image;
    if (files.main_image?.length) {
      mainImage = await saveImage(files.main_image[0]);
      saved.push(mainImage);
    }
    const newExtras = [];
    for (const file of files.extra_images ?? []) {
      const name = await saveImage(file);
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
    const replacedMain = mainImage !== current.main_image ? [current.main_image] : [];
    await deleteImages([...removeExtras, ...replacedMain]);
    await audit(req, "recipe.updated", { targetId: current.recipe_id });
    setFlash(req, "success", "Recipe updated.", { clearDrafts: true });
    return res.redirect(303, `/recipes/${current.recipe_id}`);
  } catch (err) {
    await deleteImages(saved);
    throw err;
  }
});

// ------------------------------------------------------------ delete

router.post("/recipes/:id/delete", requireAuth, async (req, res) => {
  // The owner check is part of the DELETE itself.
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
  setFlash(req, "success", "Recipe deleted.", { clearDrafts: true });
  return res.redirect(303, `/u/${req.user.handle}`);
});

// ------------------------------------------------------------ comments

router.post("/recipes/:id/comments", requireAuth, limits.write, async (req, res) => {
  const recipe = await loadVisibleRecipe(req, req.params.id);
  if (!recipe) return notFound(res);
  if (!recipe.allow_comments) {
    setFlash(req, "warning", "Comments are turned off for this recipe.");
    return res.redirect(303, `/recipes/${recipe.recipe_id}`);
  }
  let body;
  try {
    body = validateComment(req.body.body);
  } catch (err) {
    setFlash(req, "error", err.message);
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
  setFlash(req, rowCount ? "success" : "warning", rowCount ? "Comment posted." : "You can't comment on this recipe.");
  return res.redirect(303, `/recipes/${recipe.recipe_id}#comments`);
});

// Comment authors can delete their comments; recipe owners can remove
// comments on their own recipes.
router.post("/comments/:commentId/delete", requireAuth, async (req, res) => {
  const { rows } = await db.query(
    `DELETE FROM comments c USING recipes r
     WHERE c.comment_id = $1 AND r.recipe_id = c.recipe_id
       AND (c.user_id = $2 OR r.user_id = $2)
     RETURNING c.recipe_id`,
    [req.params.commentId, req.user.user_id],
  );
  if (!rows.length) return notFound(res);
  await audit(req, "comment.deleted", { targetId: req.params.commentId });
  setFlash(req, "success", "Comment removed.");
  return res.redirect(303, `/recipes/${rows[0].recipe_id}#comments`);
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
