// Per-account allowances: thumbnails, hourly limits, lifetime maximums and
// the usage people are shown when they create, edit or delete something.
// Real HTTP against the app and the test database.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { saveSetting, clearSetting } from "../../utils/settings.js";
import { runMaintenance } from "../../utils/maintenance.js";
import { config } from "../../config.js";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);
const SETTINGS = ["maxUserImageMb", "maxImageKb", "hourlyRecipeEdits", "dailyPhotoSaves", "maxCommentsPerUser"];
afterEach(async () => { for (const key of SETTINGS) await clearSetting(key); });

const client = () => new Client(server.base);
// A page's visible text: tags removed, entities decoded, spaces collapsed.
const textOnly = html => html.replace(/<[^>]+>/g, " ").replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");
const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4b30000000049454e44ae426082", "hex");
const png = (name, bytes = PNG) => ({ blob: new Blob([bytes], { type: "image/png" }), name });
const padded = size => Buffer.concat([PNG, Buffer.alloc(size - PNG.length)]); // still a valid PNG header

function recipeForm(csrf, fields = {}, files = {}) {
  const form = new FormData();
  const values = {
    _csrf: csrf, title: "Allowance test", description: "A recipe used to test allowances.",
    prep_time: "5", cook_time: "5", servings: "2", allow_comments: "on", ingredients: "1 egg", steps: "Cook it.", ...fields,
  };
  for (const [k, v] of Object.entries(values)) for (const item of [].concat(v)) form.append(k, item);
  for (const [field, list] of Object.entries(files)) for (const f of [].concat(list)) form.append(field, f.blob, f.name);
  return form;
}

async function signedIn() {
  const user = await createUser();
  const c = client();
  await c.login(user);
  return { user, c };
}

// Posts a form and returns the page it redirects to (where the message shows).
async function postAndFollow(c, path, formData) {
  const res = await c.request("POST", path, { formData });
  assert.equal(res.status, 303, `${path} saved`);
  return textOnly((await c.get(res.location)).text);
}

// ------------------------------------------------------------ thumbnails

test("AL-01 a photo is stored with its small thumbnail; cards use the thumbnail; deleting the recipe removes both; both count towards the photo space", async () => {
  const { user, c } = await signedIn();
  await c.get("/recipes/new");
  const thumb = padded(500);
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png", padded(2000)), main_thumb: png("t.png", thumb) }) });
  assert.equal(res.status, 303);
  const { rows: [recipe] } = await db.query("SELECT recipe_id, main_image FROM recipes WHERE user_id = $1", [user.user_id]);
  const { rows: imgs } = await db.query("SELECT name, size_bytes, thumb_of, owner_id FROM images ORDER BY size_bytes");
  assert.equal(imgs.length, 2);
  assert.equal(imgs[0].thumb_of, recipe.main_image, "the small one is the photo's thumbnail");
  assert.equal(imgs[0].owner_id, user.user_id, "and it belongs to the same account (counts towards its space)");
  const small = await fetch(`${server.base}/uploads/t/${recipe.main_image}`);
  assert.equal(small.status, 200);
  assert.equal((await small.arrayBuffer()).byteLength, imgs[0].size_bytes, "the thumbnail URL serves the thumbnail");
  assert.match(small.headers.get("content-security-policy"), /sandbox/);
  const home = await client().get("/browse");
  assert.match(home.text, new RegExp(`/uploads/t/${recipe.main_image}`), "recipe cards load the thumbnail");
  const page = await c.get(`/recipes/${recipe.recipe_id}`);
  assert.match(page.text, new RegExp(`src="/uploads/${recipe.main_image}"`), "the recipe page shows the full photo");
  await c.post(`/recipes/${recipe.recipe_id}/delete`, { _csrf: c.csrf() });
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM images");
  assert.equal(n, 0, "photo and thumbnail are both gone");
});

test("AL-02 a photo saved without a thumbnail (no JavaScript) is used on cards itself; a thumbnail that is too big is refused and nothing is saved", async () => {
  const { user, c } = await signedIn();
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  assert.equal(res.status, 303);
  const { rows: [recipe] } = await db.query("SELECT main_image FROM recipes WHERE user_id = $1", [user.user_id]);
  const card = await fetch(`${server.base}/uploads/t/${recipe.main_image}`);
  assert.equal(card.status, 200);
  assert.equal((await card.arrayBuffer()).byteLength, PNG.length, "falls back to the photo");
  await c.get("/recipes/new");
  const big = await c.request("POST", "/recipes", {
    formData: recipeForm(c.csrf(), {}, { main_image: png("m.png"), main_thumb: png("t.png", padded(config.limits.maxThumbKb * 1024 + 1)) }),
  });
  assert.equal(big.status, 400);
  assert.match(big.text, new RegExp(`thumbnail must be ${config.limits.maxThumbKb} KB or smaller`));
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM images");
  assert.equal(n, 1, "only the first recipe's photo is stored");
});

test("AL-03 a photo over the per-photo limit (90 KB on the free tier) is refused with the limit stated", async () => {
  const { c } = await signedIn();
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png", padded(config.limits.maxImageKb * 1024 + 1)) }) });
  assert.ok([400, 413].includes(res.status));
  assert.match(res.text, new RegExp(`${config.limits.maxImageKb} KB or smaller`));
});

// ------------------------------------------------------------ usage shown on every change

test("AL-04 publishing, editing and deleting a recipe each say what it uses (or freed) and what is used and left of the account's allowance", async () => {
  const { user, c } = await signedIn();
  await c.get("/recipes/new");
  let text = await postAndFollow(c, "/recipes", recipeForm(c.csrf(), {}, { main_image: png("m.png", padded(4096)) }));
  assert.match(text, /Recipe published\. It uses \d+ KB \(1 photo 4 KB, text \d+ bytes\)/);
  assert.match(text, /Photo space: 4 KB of 2 MB used \(\d+(\.\d+)? MB left\)/);
  assert.match(text, new RegExp(`Recipes: 1 of ${config.limits.maxRecipesPerUser}`));
  const { rows: [r] } = await db.query("SELECT recipe_id FROM recipes WHERE user_id = $1", [user.user_id]);
  await c.get(`/recipes/${r.recipe_id}/edit`);
  text = await postAndFollow(c, `/recipes/${r.recipe_id}/edit`, recipeForm(c.csrf(), { description: "A longer description that adds some bytes of text to the recipe." }));
  assert.match(text, /Recipe updated\. It now uses \d+ KB \(was \d+ KB, \+\d+ bytes\)/);
  assert.match(text, /Photo space: 4 KB of 2 MB used/);
  await c.get(`/recipes/${r.recipe_id}`);
  const del = await c.post(`/recipes/${r.recipe_id}/delete`, { _csrf: c.csrf() });
  text = textOnly((await c.get(del.location)).text);
  assert.match(text, /Recipe deleted, freeing \d+ KB\. Photo space: 0 bytes of 2 MB used \(2 MB left\)\. Recipes: 0 of/);
});

test("AL-05 the recipe form shows the allowance before saving (photo space, recipes, today and this hour), and editing shows what the recipe uses now and what each photo frees", async () => {
  const { user, c } = await signedIn();
  const form = textOnly((await c.get("/recipes/new")).text);
  assert.match(form, /Photo space: 0 bytes of 2 MB used \(2 MB left\)/);
  assert.match(form, new RegExp(`Recipes: 0 of ${config.limits.maxRecipesPerUser}`));
  assert.match(form, new RegExp(`Today: 0 of ${config.limits.dailyRecipes}, this hour: 0 of ${config.limits.hourlyRecipes}`));
  const recipe = await createRecipe(user.user_id);
  const edit = await c.get(`/recipes/${recipe.recipe_id}/edit`);
  assert.match(textOnly(edit.text), /This recipe uses \d+ (bytes|KB) now \(photos \d+ (bytes|KB), text \d+ bytes\)/);
  assert.match(edit.text, /data-photo-used="\d+"/, "the page knows the numbers for the live 'after saving' line");
});

// ------------------------------------------------------------ hourly limits

test("AL-06 new recipes are limited per hour as well as per day", async () => {
  const { user, c } = await signedIn();
  for (let i = 0; i < config.limits.hourlyRecipes; i++) await createRecipe(user.user_id, { title: `Recipe ${i}` });
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  assert.equal(res.status, 429);
  assert.match(res.text, new RegExp(`${config.limits.hourlyRecipes} recipes an hour`));
  await db.query("UPDATE recipes SET created_at = NOW() - INTERVAL '61 minutes'");
  await c.get("/recipes/new");
  const later = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  assert.equal(later.status, 303, "an hour later it works again");
});

test("AL-07 recipe edits are limited per hour; saves with new photos are limited per day, but text-only edits still work", async () => {
  await saveSetting("hourlyRecipeEdits", 3, null);
  await saveSetting("dailyPhotoSaves", 3, null);
  const { c } = await signedIn();
  await c.get("/recipes/new");
  const created = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) }); // photo save 1
  const id = created.location.split("/").pop();
  for (let i = 0; i < 2; i++) { // photo saves 2 and 3 (edits 1 and 2)
    await c.get(`/recipes/${id}/edit`);
    assert.equal((await c.request("POST", `/recipes/${id}/edit`, { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) })).status, 303);
  }
  await c.get(`/recipes/${id}/edit`);
  const fourth = await c.request("POST", `/recipes/${id}/edit`, { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  assert.equal(fourth.status, 429);
  assert.match(fourth.text, /3 times a day\. Text-only edits still work/);
  await c.get(`/recipes/${id}/edit`);
  assert.equal((await c.request("POST", `/recipes/${id}/edit`, { formData: recipeForm(c.csrf(), { title: "Text only" }) })).status, 303, "edit 3, no photos");
  await c.get(`/recipes/${id}/edit`);
  const hourly = await c.request("POST", `/recipes/${id}/edit`, { formData: recipeForm(c.csrf(), { title: "One more" }) });
  assert.equal(hourly.status, 429);
  assert.match(textOnly(hourly.text), /3 recipe edits an hour\. Your recipe hasn't changed/);
});

// ------------------------------------------------------------ comments

test("AL-08 comments: a lifetime maximum (delete an old one to post), an hourly limit, and each post or delete says how many are kept", async () => {
  await saveSetting("maxCommentsPerUser", 20, null);
  const { user, c } = await signedIn();
  const other = await createUser();
  const recipe = await createRecipe(other.user_id);
  await db.query(`INSERT INTO comments (recipe_id, user_id, body, created_at)
    SELECT $1, $2, 'old ' || g, NOW() - INTERVAL '2 days' FROM generate_series(1, 20) g`, [recipe.recipe_id, user.user_id]);
  await c.get(`/recipes/${recipe.recipe_id}`);
  let res = await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "New one" });
  let page = textOnly((await c.get(res.location.replace(/#.*/, ""))).text);
  assert.match(page, /You have 20 comments, the most an account can keep \(20\)\. Delete an old comment to post a new one\. Nothing was posted\./);
  const { rows: [first] } = await db.query("SELECT comment_id FROM comments WHERE user_id = $1 LIMIT 1", [user.user_id]);
  res = await c.post(`/comments/${first.comment_id}/delete`, { _csrf: c.csrf() });
  page = textOnly((await c.get(res.location.replace(/#.*/, ""))).text);
  assert.match(page, /Comment removed\. Comments: 19 of 20 kept\./);
  res = await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "Now there is room" });
  page = textOnly((await c.get(res.location.replace(/#.*/, ""))).text);
  assert.match(page, /Comment posted \(17 bytes\)\. Comments: 20 of 20 kept, 1 of \d+ today\./);
  assert.match(page, /You have 20 of 20 comments \(nearly full: delete old ones to make room\)/, "the comment box shows the allowance too");

  // Hourly limit.
  await db.query("DELETE FROM comments");
  await db.query(`INSERT INTO comments (recipe_id, user_id, body, created_at)
    SELECT $1, $2, 'recent ' || g, NOW() - INTERVAL '30 minutes' FROM generate_series(1, $3) g`, [recipe.recipe_id, user.user_id, config.limits.hourlyComments]);
  const hourly = await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "Too soon" });
  assert.equal(hourly.status, 429);
  assert.match(hourly.text, new RegExp(`${config.limits.hourlyComments} comments an hour`));
});

// ------------------------------------------------------------ text size in bytes

test("AL-09 text is limited in characters and in bytes (emoji count as several), for recipes and comments", async () => {
  const { user, c } = await signedIn();
  await c.get("/recipes/new");
  const euro = n => "€".repeat(n); // 1 character, 3 bytes each
  const heavy = await c.request("POST", "/recipes", {
    formData: recipeForm(c.csrf(), { ingredients: Array(40).fill(euro(150)), steps: Array(4).fill(euro(600)) }, { main_image: png("m.png") }),
  });
  assert.equal(heavy.status, 400);
  assert.match(textOnly(heavy.text), /This recipe's text is \d+ KB; the most is 23 KB/);
  const long = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { title: "x".repeat(121) }, { main_image: png("m.png") }) });
  assert.equal(long.status, 400);
  assert.match(long.text, /between 3 and 120 characters/);
  const other = await createUser();
  const recipe = await createRecipe(other.user_id);
  await c.get(`/recipes/${recipe.recipe_id}`);
  let res = await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "€".repeat(400) }); // 400 characters, 1,200 bytes
  let page = textOnly((await c.get(res.location.replace(/#.*/, ""))).text);
  assert.match(page, /too long once emoji are counted/);
  res = await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "a".repeat(501) });
  page = textOnly((await c.get(res.location.replace(/#.*/, ""))).text);
  assert.match(page, /between 1 and 500 characters/);
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM comments WHERE user_id = $1", [user.user_id]);
  assert.equal(n, 0);
});

// ------------------------------------------------------------ photo space

test("AL-10 replacing a photo when the space is nearly full works, because the replaced photo's space is freed first", async () => {
  await saveSetting("maxUserImageMb", 1, null);
  await saveSetting("maxImageKb", 2048, null); // big test photos, to fill 1 MB quickly
  const { user, c } = await signedIn();
  await c.get("/recipes/new");
  const created = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png", padded(1024 * 1024 - 100)) }) });
  assert.equal(created.status, 303);
  const id = created.location.split("/").pop();
  await c.get(`/recipes/${id}/edit`);
  const swap = await c.request("POST", `/recipes/${id}/edit`, { formData: recipeForm(c.csrf(), {}, { main_image: png("n.png", padded(2000)) }) });
  assert.equal(swap.status, 303, "the old photo's space counts as free");
  const { rows: [{ bytes }] } = await db.query("SELECT SUM(size_bytes)::int AS bytes FROM images WHERE owner_id = $1", [user.user_id]);
  assert.equal(bytes, 2000);
  await c.get(`/recipes/${id}/edit`);
  const add = await c.request("POST", `/recipes/${id}/edit`, { formData: recipeForm(c.csrf(), {}, { extra_images: png("x.png", padded(1024 * 1024 - 1000)) }) });
  assert.equal(add.status, 400, "adding (not replacing) past the space is still refused");
  assert.match(textOnly(add.text), /Nothing was saved/);
});

test("AL-11 housekeeping removes a photo no recipe uses together with its thumbnail, and never removes a used photo's thumbnail", async () => {
  const user = await createUser();
  const add = (name, size, thumbOf = null) => db.query(
    `INSERT INTO images (name, content_type, data, size_bytes, owner_id, thumb_of, created_at)
     VALUES ($1, 'image/png', $2, $3, $4, $5, NOW() - INTERVAL '3 days')`, [name, PNG, size, user.user_id, thumbOf]);
  const used = "33333333-3333-4333-8333-333333333333.png";
  const unused = "11111111-1111-4111-8111-111111111111.png";
  await add(used, 900);
  await add("44444444-4444-4444-8444-444444444444.png", 300, used);
  await add(unused, 800);
  await add("22222222-2222-4222-8222-222222222222.png", 200, unused);
  await db.query(`INSERT INTO recipes (user_id, title, description, ingredients, steps, prep_time, cook_time, servings, main_image)
    VALUES ($1, 'Kept', 'A recipe whose photo is used.', '{"1 egg"}', '{"Cook it."}', 5, 5, 2, $2)`, [user.user_id, used]);
  await runMaintenance();
  const { rows } = await db.query("SELECT size_bytes, thumb_of IS NOT NULL AS thumb FROM images ORDER BY size_bytes DESC");
  assert.deepEqual(rows.map(r => `${r.size_bytes}:${r.thumb}`), ["900:false", "300:true"], "the used photo and its thumbnail stay; the unused pair is gone");
});
