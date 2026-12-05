// Photos are stored in the database: serving, caching, storage caps, clean-up.
// Real HTTP against the app and the test database.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { saveSetting, clearSetting } from "../../utils/settings.js";
import { runMaintenance } from "../../utils/maintenance.js";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);
afterEach(async () => {
  for (const key of ["maxUserImageMb", "maxTotalImageMb"]) await clearSetting(key);
});

const client = () => new Client(server.base);
const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4b30000000049454e44ae426082", "hex");
const MB = 1024 * 1024;

function recipeForm(csrf, files = {}) {
  const form = new FormData();
  const values = {
    _csrf: csrf, title: "Photo test", description: "A recipe used to test photo storage.",
    prep_time: "5", cook_time: "5", servings: "2", allow_comments: "on",
    ingredients: "1 egg", steps: "Cook it.",
  };
  for (const [k, v] of Object.entries(values)) form.append(k, v);
  for (const [field, list] of Object.entries(files)) {
    for (const name of [].concat(list)) form.append(field, new Blob([PNG], { type: "image/png" }), name);
  }
  return form;
}

// Signs in as a new member and publishes a recipe with one main photo.
async function publish(extra = {}) {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { main_image: "m.png", ...extra }) });
  return { user, c, res };
}

const storeImage = (name, ownerId, { sizeBytes = PNG.length, type = "image/png", ageDays = 0 } = {}) =>
  db.query(
    `INSERT INTO images (name, content_type, data, size_bytes, owner_id, created_at)
     VALUES ($1, $2, $3, $4, $5, NOW() - make_interval(days => $6))`,
    [name, type, PNG, sizeBytes, ownerId, ageDays],
  );

test("IM-01 an uploaded photo is stored in the database, owned by the uploader, and served with safe headers", async () => {
  const { user, res } = await publish();
  assert.equal(res.status, 303);
  const { rows: [recipe] } = await db.query("SELECT main_image FROM recipes WHERE user_id = $1", [user.user_id]);
  const { rows: [image] } = await db.query("SELECT * FROM images WHERE name = $1", [recipe.main_image]);
  assert.equal(image.owner_id, user.user_id);
  assert.equal(image.content_type, "image/png");
  assert.equal(image.size_bytes, image.data.length);

  const served = await client().get(`/uploads/${recipe.main_image}`);
  assert.equal(served.status, 200);
  assert.equal(served.headers.get("content-type"), "image/png");
  assert.match(served.headers.get("content-security-policy"), /default-src 'none'.*sandbox/);
  assert.equal(served.headers.get("x-content-type-options"), "nosniff");
  assert.equal(served.headers.get("etag"), `"${recipe.main_image}"`);
  assert.match(served.headers.get("cache-control"), /public, max-age=604800/);
});

test("IM-02 a browser that already has the photo gets a 304 (also for a weak ETag)", async () => {
  const user = await createUser();
  const name = "11111111-1111-4111-8111-111111111111.png";
  await storeImage(name, user.user_id);
  for (const header of [`"${name}"`, `W/"${name}"`, `"other", "${name}"`]) {
    const res = await client().get(`/uploads/${name}`, { headers: { "If-None-Match": header } });
    assert.equal(res.status, 304, header);
    assert.equal(res.text, "");
  }
  const different = await client().get(`/uploads/${name}`, { headers: { "If-None-Match": '"something-else"' } });
  assert.equal(different.status, 200);
});

test("IM-03 only server-made names are looked up, and only image types are served", async () => {
  const user = await createUser();
  const unknown = "22222222-2222-4222-8222-222222222222.png";
  assert.equal((await client().get(`/uploads/${unknown}`)).status, 404, "well-formed name that isn't stored");
  for (const name of ["..%2Findex.js", "notes.txt", "x.png", "%00.png"]) {
    assert.equal((await client().get(`/uploads/${name}`)).status, 404, name);
  }
  // Even a row with a dangerous type (it can't be created through the app) is never served.
  const sneaky = "33333333-3333-4333-8333-333333333333.png";
  await storeImage(sneaky, user.user_id, { type: "text/html" });
  assert.equal((await client().get(`/uploads/${sneaky}`)).status, 404);
});

test("IM-04 deleting a recipe removes its photos from the database", async () => {
  const { c, res } = await publish({ extra_images: ["a.png", "b.png"] });
  assert.equal(res.status, 303);
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM images");
  assert.equal(n, 3);
  const deleted = await c.post(`/recipes/${res.location.split("/").pop()}/delete`, { _csrf: c.csrf() });
  assert.equal(deleted.status, 303);
  const { rows: [{ n: left }] } = await db.query("SELECT COUNT(*)::int AS n FROM images");
  assert.equal(left, 0);
});

test("IM-05 deleting an account removes the photos it owns", async () => {
  const user = await createUser();
  await storeImage("44444444-4444-4444-8444-444444444444.png", user.user_id);
  await db.query("DELETE FROM users WHERE user_id = $1", [user.user_id]);
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM images");
  assert.equal(n, 0);
});

test("IM-06 an account that has used up its photo storage is refused, with a friendly message, and nothing is saved", async () => {
  await saveSetting("maxUserImageMb", 1, null);
  const user = await createUser();
  const c = client();
  await c.login(user);
  await storeImage("55555555-5555-4555-8555-555555555555.png", user.user_id, { sizeBytes: 1 * MB - 10 });
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { main_image: "m.png" }) });
  assert.equal(res.status, 400);
  assert.match(res.text, /your photo space has 0 KB left/, "says how much is left");
  assert.match(res.text, /1 MB per account, 1024 KB used/, "and how much is used of the allowance");
  assert.match(res.text, /Nothing was saved/);
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM images");
  assert.equal(n, 1, "the new photo was not stored");
  const { rows: [{ r }] } = await db.query("SELECT COUNT(*)::int AS r FROM recipes");
  assert.equal(r, 0);
});

test("IM-07 when the whole site's photo allowance is used up, nobody can add photos", async () => {
  await saveSetting("maxTotalImageMb", 20, null);
  const other = await createUser();
  await storeImage("66666666-6666-4666-8666-666666666666.png", other.user_id, { sizeBytes: 20 * MB });
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { main_image: "m.png" }) });
  assert.equal(res.status, 400);
  assert.match(res.text, /run out of room/);
});

test("IM-08 housekeeping removes photos no recipe uses (after a day), and keeps the rest", async () => {
  const user = await createUser();
  const used = "77777777-7777-4777-8777-777777777771.png";
  const usedExtra = "77777777-7777-4777-8777-777777777772.png";
  const orphanOld = "77777777-7777-4777-8777-777777777773.png";
  const orphanNew = "77777777-7777-4777-8777-777777777774.png";
  const recipe = await createRecipe(user.user_id);
  await db.query("UPDATE recipes SET main_image = $1, extra_images = ARRAY[$2]::text[] WHERE recipe_id = $3", [used, usedExtra, recipe.recipe_id]);
  await storeImage(used, user.user_id, { ageDays: 5 });
  await storeImage(usedExtra, user.user_id, { ageDays: 5 });
  await storeImage(orphanOld, user.user_id, { ageDays: 2 });
  await storeImage(orphanNew, user.user_id, { ageDays: 0 });
  const results = await runMaintenance();
  assert.equal(results.orphanImages, 1);
  const { rows } = await db.query("SELECT name FROM images ORDER BY name");
  assert.deepEqual(rows.map(r => r.name), [used, usedExtra, orphanNew]);
});
