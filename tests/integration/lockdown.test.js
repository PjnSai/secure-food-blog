// The lockdown switch (Admin > Settings > "Signed-out visitors may browse"),
// through the real app. With it off, anyone who is not signed in sees a
// "Sign in to browse" page instead of the public pages and photos, whether
// or not rate limiting is on; sign-in, sign-up, the legal pages, the
// stylesheet and members all carry on. These tests use the app's default
// test mode (rate limits off) to show the switch does not depend on a limit
// being reached; LD-05 repeats the core of it with limits ON.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";
import { saveSetting, clearSetting, isOn } from "../../utils/settings.js";
import { clearPageCache } from "../../middleware/pageCache.js";
import { resetVisitors } from "../../utils/visitors.js";
import { resetAuditCap } from "../../utils/audit.js";
import { limits } from "../../middleware/rateLimit.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
  await resetDb();
  await clearSetting("previewOpen");
  clearPageCache(); resetVisitors(); resetAuditCap();
});
afterEach(async () => { await clearSetting("previewOpen"); });

const client = () => new Client(server.base);
const FREE_PAGES = ["/login", "/signup", "/privacy", "/terms", "/about", "/forgot-password"];

test("LD-01 with signed-out browsing off, the home page, browse, search, a recipe and a profile show only 'Sign in to browse'", async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id);
  await clearPageCache();
  const warm = client();
  for (const path of ["/", "/browse", `/recipes/${recipe.recipe_id}`]) assert.equal((await warm.get(path)).status, 200, `${path} works while the switch is on`);
  await saveSetting("previewOpen", 0, null);
  assert.equal(isOn("previewOpen"), false);
  for (const path of ["/", "/browse", "/browse?q=egg", `/recipes/${recipe.recipe_id}`, `/u/${author.handle}`]) {
    const res = await client().get(path);
    assert.equal(res.status, 503, path);
    assert.match(res.text, /Sign in to browse/);
    assert.match(res.text, /switched off for the moment/);
    assert.match(res.text, /href="\/login"/, "offers sign-in");
    assert.match(res.text, /href="\/signup"/, "offers sign-up while sign-ups are open");
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.ok(Number(res.headers.get("retry-after")) > 0);
    assert.doesNotMatch(res.text, /Test recipe/, "none of the recipe content is sent");
  }
  assert.equal((await warm.get("/browse")).status, 503, "a page that was cached while the switch was on is not served from the cache");
});

test("LD-02 the sign-in, sign-up and legal pages and the stylesheet stay open, so people can still get in", async () => {
  await saveSetting("previewOpen", 0, null);
  for (const path of FREE_PAGES) assert.equal((await client().get(path)).status, 200, path);
  assert.equal((await client().get("/styles/main.css")).status, 200);
  assert.equal((await client().get("/healthz")).status, 200);
  assert.equal((await client().get("/robots.txt")).status, 200);
});

test("LD-03 members and admins browse as normal while it is off, and a visitor with only a session cookie is refused", async () => {
  const member = await createUser();
  const admin = await createUser({ role: "admin" });
  const m = client(); await m.login(member);
  const a = client(); await a.login(admin);
  const visitor = client(); await visitor.get("/login"); // has a real session cookie, but is not signed in
  await saveSetting("previewOpen", 0, null);
  assert.equal((await m.get("/browse")).status, 200, "a signed-in member");
  assert.equal((await a.get("/browse")).status, 200, "a signed-in admin");
  const refused = await visitor.get("/browse");
  assert.equal(refused.status, 503, "a signed-out visitor with a session cookie is not let through by having one");
  assert.match(refused.text, /Sign in to browse/);
  const forged = await fetch(`${server.base}/browse`, { headers: { Cookie: "foodblog.sid=s%3Aabc.def", "User-Agent": "x" } });
  assert.equal(forged.status, 503, "a made-up cookie is no better");
  assert.equal((await visitor.get("/login")).status, 200);
});

test("LD-04 photos are for members only while it is off; turning it back on restores everything", async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id);
  const member = await createUser();
  const m = client(); await m.login(member);
  const photo = who => fetch(`${server.base}/uploads/${recipe.main_image}`, who ? { headers: { Cookie: who.cookieHeader(), "User-Agent": who.userAgent } } : {});
  await m.get("/browse"); // known as signed in
  await saveSetting("previewOpen", 0, null);
  const blocked = await photo(null);
  assert.equal(blocked.status, 503);
  assert.match(blocked.headers.get("content-type"), /image\/svg\+xml/, "a stand-in picture, not an error page, so pages that embed it still look sensible");
  assert.equal(blocked.headers.get("cache-control"), "no-store");
  assert.equal((await photo(m)).status, 404, "a member's request reaches the photo lookup (the stand-in photo has no row, so 404)");
  await clearSetting("previewOpen");
  assert.equal(isOn("previewOpen"), true);
  assert.equal((await client().get("/browse")).status, 200);
  assert.notEqual((await photo(null)).status, 503, "photos are served to signed-out visitors again");
});

test("LD-05 with rate limits ON the switch still closes the public pages for signed-out visitors, and the preview limits do not reopen them", async () => {
  process.env.RATE_LIMIT = "";
  try {
    for (const middleware of Object.values(limits)) middleware.limiter.hits.clear();
    resetVisitors();
    await saveSetting("previewOpen", 0, null);
    for (let i = 0; i < 3; i++) assert.equal((await client().get("/browse")).status, 503);
    assert.equal((await client().get("/login")).status, 200);
    await clearSetting("previewOpen");
    assert.equal((await client().get("/browse")).status, 200, "and the preview counts again from zero");
  } finally {
    process.env.RATE_LIMIT = "off";
  }
});

test("LD-06 the switch is on the admin Settings page, can be changed there, and the change is recorded", async () => {
  const admin = await createUser({ role: "admin" });
  const a = client(); await a.login(admin);
  const page = await a.get("/admin/settings");
  assert.equal(page.status, 200);
  assert.match(page.text, /Signed-out visitors may browse/);
  assert.match(page.text, /name="key" value="previewOpen"/);
  const started = new Date();
  const res = await a.post("/admin/settings", { _csrf: a.csrf(), key: "previewOpen", value: "0", currentPassword: admin.password });
  assert.ok([200, 302, 303].includes(res.status), `status ${res.status}`);
  assert.equal(isOn("previewOpen"), false);
  assert.equal((await client().get("/browse")).status, 503);
  const logged = await db.query("SELECT 1 FROM audit_log WHERE action = 'settings.changed' AND created_at >= $1", [started]);
  assert.ok(logged.rows.length >= 1, "an admin changing it is logged");
});
