// Saved recipes and the My activity page (usage, managing what takes space,
// recent activity). Real HTTP against the app and the test database.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { saveSetting, clearSetting } from "../../utils/settings.js";
import { runMaintenance } from "../../utils/maintenance.js";
import { config } from "../../config.js";
import { savesPerHour, savesPerDay } from "../../utils/accountLimiters.js";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
  await resetDb();
  savesPerHour.hits.clear();
  savesPerDay.hits.clear();
});
const SETTINGS = ["maxSavedRecipes", "hourlySaves"];
afterEach(async () => { for (const key of SETTINGS) await clearSetting(key); });

const client = () => new Client(server.base);
const textOnly = html => html.replace(/<[^>]+>/g, " ").replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, "&").replace(/\s+/g, " ");

async function signedIn() {
  const user = await createUser();
  const c = client();
  await c.login(user);
  return { user, c };
}
const flashAfter = async (c, res) => textOnly((await c.get(res.location.replace(/#.*/, ""))).text);

// ------------------------------------------------------------ saved recipes

test("AC-01 a member saves and removes a recipe; each change says how many are saved out of the maximum; saving twice changes nothing", async () => {
  const { user, c } = await signedIn();
  const other = await createUser();
  const recipe = await createRecipe(other.user_id);
  let page = await c.get(`/recipes/${recipe.recipe_id}`);
  assert.match(page.text, /Save recipe/);
  let res = await c.post(`/recipes/${recipe.recipe_id}/save`, { _csrf: c.csrf() });
  let text = await flashAfter(c, res);
  assert.match(text, new RegExp(`Saved\\. Saved recipes: 1 of ${config.limits.maxSavedRecipes}\\.`));
  assert.match(text, /Saved ✓ \(remove\)/);
  res = await c.post(`/recipes/${recipe.recipe_id}/save`, { _csrf: c.csrf() });
  assert.match(await flashAfter(c, res), /Already saved\. Saved recipes: 1 of/);
  res = await c.post(`/recipes/${recipe.recipe_id}/unsave`, { _csrf: c.csrf() });
  assert.match(await flashAfter(c, res), /Removed from your saved recipes\. Saved recipes: 0 of/);
  const { rows } = await db.query("SELECT 1 FROM saved_recipes WHERE user_id = $1", [user.user_id]);
  assert.equal(rows.length, 0);
});

test("AC-02 the saved list has a maximum (remove one to save another) and an hourly limit; a hidden recipe can't be saved", async () => {
  await saveSetting("maxSavedRecipes", 20, null);
  await saveSetting("hourlySaves", 5, null);
  const { user, c } = await signedIn();
  const other = await createUser();
  const recipes = [];
  for (let i = 0; i < 21; i++) recipes.push(await createRecipe(other.user_id, { title: `Dish ${i}` }));
  await db.query("INSERT INTO saved_recipes (user_id, recipe_id) SELECT $1, unnest($2::uuid[])", [user.user_id, recipes.slice(0, 20).map(r => r.recipe_id)]);
  await c.get(`/recipes/${recipes[20].recipe_id}`);
  let res = await c.post(`/recipes/${recipes[20].recipe_id}/save`, { _csrf: c.csrf() });
  assert.match(await flashAfter(c, res), /Your saved list is full \(20 recipes\)\. Remove one on My activity to save another\. Nothing was saved\./);
  await db.query("DELETE FROM saved_recipes");
  for (let i = 0; i < 5; i++) await c.post(`/recipes/${recipes[i].recipe_id}/save`, { _csrf: c.csrf() });
  res = await c.post(`/recipes/${recipes[5].recipe_id}/save`, { _csrf: c.csrf() });
  assert.match(await flashAfter(c, res), /You can save 5 recipes an hour/);
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM saved_recipes WHERE user_id = $1", [user.user_id]);
  assert.equal(n, 5);
  await db.query("UPDATE recipes SET is_hidden = TRUE WHERE recipe_id = $1", [recipes[6].recipe_id]);
  const hidden = await c.post(`/recipes/${recipes[6].recipe_id}/save`, { _csrf: c.csrf() });
  assert.equal(hidden.status, 404);
});

test("AC-03 saves go with their recipe or account, and housekeeping removes saves of recipes an admin has hidden", async () => {
  const { user } = await signedIn();
  const other = await createUser();
  const [a, b, d] = [await createRecipe(other.user_id), await createRecipe(other.user_id), await createRecipe(other.user_id)];
  await db.query("INSERT INTO saved_recipes (user_id, recipe_id) VALUES ($1, $2), ($1, $3), ($1, $4)", [user.user_id, a.recipe_id, b.recipe_id, d.recipe_id]);
  await db.query("DELETE FROM recipes WHERE recipe_id = $1", [a.recipe_id]);
  await db.query("UPDATE recipes SET is_hidden = TRUE WHERE recipe_id = $1", [b.recipe_id]);
  await runMaintenance();
  const { rows } = await db.query("SELECT recipe_id FROM saved_recipes");
  assert.deepEqual(rows.map(r => r.recipe_id), [d.recipe_id]);
  await db.query("DELETE FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal((await db.query("SELECT 1 FROM saved_recipes")).rows.length, 0);
});

// ------------------------------------------------------------ My activity: usage

test("AC-04 My activity needs sign-in, isn't cached, and shows every allowance with used, maximum and percentage", async () => {
  const anon = await client().get("/activity");
  assert.equal(anon.status, 302);
  assert.match(anon.location, /^\/login/);
  const { user, c } = await signedIn();
  const other = await createUser();
  const recipe = await createRecipe(user.user_id);
  await db.query("INSERT INTO comments (recipe_id, user_id, body) VALUES ($1, $2, 'Nice')", [recipe.recipe_id, user.user_id]);
  await db.query("INSERT INTO saved_recipes (user_id, recipe_id) VALUES ($1, $2)", [user.user_id, recipe.recipe_id]);
  await db.query("INSERT INTO follows (follower_id, followee_id) VALUES ($1, $2)", [user.user_id, other.user_id]);
  const page = await c.get("/activity");
  assert.equal(page.status, 200);
  assert.match(page.headers.get("cache-control"), /no-store/);
  const text = textOnly(page.text);
  const L = config.limits;
  for (const [label, used, max] of [["Recipes", 1, L.maxRecipesPerUser], ["Comments", 1, L.maxCommentsPerUser],
    ["Saved recipes", 1, L.maxSavedRecipes], ["Following", 1, L.maxFollowing], ["Blocked", 0, L.maxBlocked],
    ["New recipes today", 1, L.dailyRecipes], ["Comments this hour", 1, L.hourlyComments], ["Recipe edits today", 0, L.dailyRecipeEdits]]) {
    assert.match(text, new RegExp(`${label}( [^0-9]*)? ${used} ${max} \\d+%`), label);
  }
  assert.match(text, /Photo space \(photos and thumbnails\) 0 bytes 2 MB 0%/);
});

test("AC-05 the lists show what each recipe and comment takes; deleting or removing from My activity returns there with the new totals", async () => {
  const { user, c } = await signedIn();
  const other = await createUser();
  const mine = await createRecipe(user.user_id, { title: "Mine" });
  const theirs = await createRecipe(other.user_id, { title: "Theirs" });
  await db.query("INSERT INTO saved_recipes (user_id, recipe_id) VALUES ($1, $2)", [user.user_id, theirs.recipe_id]);
  await db.query("INSERT INTO follows (follower_id, followee_id) VALUES ($1, $2)", [user.user_id, other.user_id]);
  const page = textOnly((await c.get("/activity")).text);
  assert.match(page, /Mine · \d+ bytes \(1 photo 0 bytes, text \d+ bytes\)/);
  assert.match(page, /Delete \(frees \d+ bytes\)/);
  let res = await c.post(`/recipes/${mine.recipe_id}/delete`, { _csrf: c.csrf(), back: "/activity#recipes" });
  assert.equal(res.location, "/activity#recipes");
  assert.match(await flashAfter(c, res), /Recipe deleted, freeing \d+ bytes\. Photo space: .* Recipes: 0 of/);
  res = await c.post(`/recipes/${theirs.recipe_id}/unsave`, { _csrf: c.csrf(), back: "/activity#saved" });
  assert.equal(res.location, "/activity#saved");
  res = await c.post(`/u/${other.handle}/unfollow`, { _csrf: c.csrf(), back: "/activity#following" });
  assert.equal(res.location, "/activity#following");
  assert.match(await flashAfter(c, res), /Unfollowed\. Following: 0 of/);
});

test("AC-06 ticked comments are deleted together (only your own, at most 50 at a time), with the new total shown", async () => {
  const { user, c } = await signedIn();
  const other = await createUser();
  const recipe = await createRecipe(other.user_id);
  const { rows: mine } = await db.query(`INSERT INTO comments (recipe_id, user_id, body)
    SELECT $1, $2, 'mine ' || g FROM generate_series(1, 55) g RETURNING comment_id`, [recipe.recipe_id, user.user_id]);
  const { rows: [theirs] } = await db.query("INSERT INTO comments (recipe_id, user_id, body) VALUES ($1, $2, 'not yours') RETURNING comment_id", [recipe.recipe_id, other.user_id]);
  await c.get("/activity");
  const ids = [theirs.comment_id, ...mine.map(r => r.comment_id)]; // someone else's first, inside the 50
  // Repeated "ids" fields, as a browser sends ticked boxes.
  const res = await c.post("/activity/comments/delete", [["_csrf", c.csrf()], ...ids.map(id => ["ids", id])]);
  assert.match(await flashAfter(c, res), new RegExp(`Deleted 49 comments\\. Comments: 6 of ${config.limits.maxCommentsPerUser} kept\\.`));
  const { rows } = await db.query("SELECT user_id FROM comments");
  assert.equal(rows.filter(r => r.user_id === user.user_id).length, 6, "at most 50 ids are read at a time");
  assert.equal(rows.filter(r => r.user_id === other.user_id).length, 1, "someone else's comment is never deleted");
});

// ------------------------------------------------------------ My activity: recent activity

test("AC-07 recent activity shows your own recipe, comment and sign-in events from the last 30 days, linked to recipes that still exist", async () => {
  const { user, c } = await signedIn();
  const other = await createUser();
  const recipe = await createRecipe(user.user_id, { title: "Lentil soup" });
  const gone = "99999999-9999-4999-8999-999999999999";
  await db.query(`INSERT INTO audit_log (actor_id, action, target_id, created_at) VALUES
    ($1, 'recipe.created', $2, NOW() - INTERVAL '1 hour'),
    ($1, 'recipe.updated', $3, NOW() - INTERVAL '2 hours'),
    ($1, 'recipe.created', $2, NOW() - INTERVAL '40 days'),
    ($4, 'recipe.created', $2, NOW())`, [user.user_id, recipe.recipe_id, gone, other.user_id]);
  const page = await c.get("/activity");
  const text = textOnly(page.text);
  assert.match(text, /Published a recipe ?: Lentil soup/);
  assert.match(page.text, new RegExp(`<a href="/recipes/${recipe.recipe_id}">Lentil soup</a>`), "linked to the recipe");
  assert.match(text, /Edited a recipe \(since deleted\)/);
  assert.match(text, /Signed in/, "this test's own sign-in is listed");
  assert.equal((text.match(/Published a recipe/g) ?? []).length, 1, "neither the 40-day-old event nor someone else's is shown");
});

test("AC-08 each account keeps only its newest recipe and comment events; security and flagged events are never removed early; the database refuses to keep fewer than 100", async () => {
  const user = await createUser();
  await db.query(`INSERT INTO audit_log (actor_id, action, created_at)
    SELECT $1, 'comment.created', NOW() - make_interval(mins => g) FROM generate_series(1, 150) g`, [user.user_id]);
  await db.query(`INSERT INTO audit_log (actor_id, action, flagged, created_at) VALUES
    ($1, 'login.success', FALSE, NOW() - INTERVAL '5 days'), ($1, 'recipe.created', TRUE, NOW() - INTERVAL '5 days')`, [user.user_id]);
  const { rows: [{ n }] } = await db.query("SELECT prune_member_activity(100) AS n");
  assert.equal(n, 50);
  const { rows } = await db.query("SELECT action, flagged FROM audit_log WHERE actor_id = $1", [user.user_id]);
  assert.equal(rows.filter(r => r.action === "comment.created").length, 100);
  assert.ok(rows.some(r => r.action === "login.success"), "sign-in events stay");
  assert.ok(rows.some(r => r.flagged), "flagged events stay");
  await assert.rejects(db.query("SELECT prune_member_activity(10)"), /below the minimum/);
  await assert.rejects(db.query("DELETE FROM audit_log"), /permission denied/, "the app still can't delete log rows itself");
});

test("AC-09 the back link only returns to My activity; any other address is ignored (no open redirect)", async () => {
  const { c } = await signedIn();
  const other = await createUser();
  for (const back of ["https://evil.example/", "//evil.example/activity", "/activity.evil", "/account"]) {
    const recipe = await createRecipe(other.user_id);
    await c.get(`/recipes/${recipe.recipe_id}`);
    const res = await c.post(`/recipes/${recipe.recipe_id}/unsave`, { _csrf: c.csrf(), back });
    assert.equal(res.location, `/recipes/${recipe.recipe_id}`, back);
  }
});
