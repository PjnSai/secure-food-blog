// Bot controls through the real app over HTTP, with rate limiting ON (the
// daily ceiling is skipped when it is off). tests/unit/bot-control.test.js
// proves each piece with stand-in requests; this file proves the pieces are
// wired into the app in the right order: crawlers are refused before any
// work, a cached page is served without the database, signed-in people are
// never served or stored in the shared cache, and the daily ceiling refuses
// only signed-out public pages. "Without the database" is shown by changing
// the rows directly in SQL and seeing that the cached page does not change.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";
import { limits } from "../../middleware/rateLimit.js";
import { config } from "../../config.js";
import { clearPageCache, pageCacheSize } from "../../middleware/pageCache.js";
import { resetAnonymousBudget, anonymousBudgetStats } from "../../utils/anonymousBudget.js";
import { resetAuditCap } from "../../utils/audit.js";

import { resetVisitors } from "../../utils/visitors.js";

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
const savedLimits = { ...config.limits };
beforeEach(async () => {
  resetVisitors(); // browsing allowances start at zero too (they have their own tests in visitors.test.js)
  await resetDb();
  for (const middleware of Object.values(limits)) middleware.limiter.hits.clear();
  resetAnonymousBudget(); clearPageCache(); resetAuditCap();
});
afterEach(() => { Object.assign(config.limits, savedLimits); config.allowIndexing = false; });

const client = (userAgent) => new Client(server.base, userAgent ? { userAgent } : {});
const hit = res => res.headers.get("x-page-cache") === "hit";

test("BT-01 robots.txt disallows everything, and every page, file and error says noindex", async () => {
  const robots = await client().get("/robots.txt");
  assert.equal(robots.text, "User-agent: *\nDisallow: /\n");
  for (const path of ["/", "/browse", "/about", "/styles/main.css", "/no-such-page", "/robots.txt"]) {
    const res = await client().get(path);
    assert.match(res.headers.get("x-robots-tag"), /noindex/, path);
    assert.match(res.headers.get("x-robots-tag"), /nofollow/, path);
  }
});

test("BT-02 with ALLOW_INDEXING on, pages are no longer marked noindex and robots.txt opens the public pages", async () => {
  config.allowIndexing = true;
  assert.equal((await client().get("/")).headers.get("x-robots-tag"), null);
  const robots = await client().get("/robots.txt");
  assert.match(robots.text, /Disallow: \/admin/);
  assert.doesNotMatch(robots.text, /Disallow: \/\n/);
});

test("BT-03 a named scraper gets 403 on every page and photo, but can still read robots.txt, security.txt and /healthz", async () => {
  const bot = client("Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)");
  for (const path of ["/", "/browse", "/browse?q=egg", `/recipes/00000000-0000-4000-8000-000000000001`, "/uploads/00000000-0000-4000-8000-000000000000.jpg", "/styles/main.css", "/login", "/privacy"]) {
    const res = await bot.get(path);
    assert.equal(res.status, 403, path);
    assert.equal(res.headers.get("cache-control"), "no-store");
  }
  assert.equal((await bot.get("/robots.txt")).status, 200);
  assert.equal((await bot.get("/healthz")).status, 200);
  assert.equal((await bot.get("/.well-known/security.txt")).status === 403, false, "security.txt is not refused");
});

test("BT-04 a scraper's request creates no session row and no audit row, so it costs the database nothing", async () => {
  const before = await db.query(`SELECT (SELECT COUNT(*) FROM "session") AS sessions, (SELECT COUNT(*) FROM audit_log) AS audits`);
  const bot = client("AhrefsBot/7.0");
  for (let i = 0; i < 5; i++) { await bot.get("/signup"); await bot.post("/login", { email: "a@example.test", password: "x" }); }
  const after = await db.query(`SELECT (SELECT COUNT(*) FROM "session") AS sessions, (SELECT COUNT(*) FROM audit_log) AS audits`);
  assert.deepEqual(after.rows[0], before.rows[0]);
});

test("BT-05 search engines are refused while indexing is off and welcome when it is on; browsers and link previews always pass", async () => {
  assert.equal((await client("Mozilla/5.0 (compatible; Googlebot/2.1)").get("/")).status, 403);
  for (const ua of ["LinkedInBot/1.0", "Slackbot-LinkExpanding 1.0", "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0"]) {
    assert.equal((await client(ua).get("/")).status, 200, ua);
  }
  config.allowIndexing = true;
  assert.equal((await client("Mozilla/5.0 (compatible; Googlebot/2.1)").get("/")).status, 200);
  assert.equal((await client("GPTBot/1.1").get("/")).status, 403, "AI scrapers stay refused");
});

// ---------------------------------------------------------------- page cache

async function withCache(run) {
  config.limits.pageCacheSec = 60;
  config.limits.pageCacheEntries = 50;
  return run();
}

test("BT-06 a signed-out page is served from memory: changing the rows in SQL does not change it until the cache is emptied", () => withCache(async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id, { title: "Cached lentil soup" });
  const first = await client().get("/");
  assert.equal(hit(first), false);
  assert.match(first.text, /Cached lentil soup/);
  await db.query("DELETE FROM recipes WHERE recipe_id = $1", [recipe.recipe_id]);
  const second = await client().get("/");
  assert.equal(hit(second), true);
  assert.match(second.text, /Cached lentil soup/, "still the old page: the database was not asked");
  clearPageCache();
  assert.doesNotMatch((await client().get("/")).text, /Cached lentil soup/);
}));

test("BT-07 the cached copy is a complete, correct page for a signed-out visitor, and 304s still work", () => withCache(async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id, { title: "Page for everyone" });
  await client().get(`/recipes/${recipe.recipe_id}`);
  const second = await client().get(`/recipes/${recipe.recipe_id}`);
  assert.equal(hit(second), true);
  assert.match(second.text, /Page for everyone/);
  assert.match(second.text, /href="\/login"/, "signed-out navigation");
  assert.doesNotMatch(second.text, /name="_csrf"/, "no form token is ever cached");
  assert.equal(second.headers.get("set-cookie"), null, "a cached page sets no cookie");
  assert.match(second.headers.get("content-security-policy"), /frame-ancestors 'none'/, "security headers apply to cached pages too");
  const etag = second.headers.get("etag");
  // Like a browser revalidating (fetch would otherwise add "Cache-Control: no-cache", which forces a full reply).
  const conditional = await client().get(`/recipes/${recipe.recipe_id}`, { headers: { "If-None-Match": etag, "Cache-Control": "max-age=0" } });
  assert.equal(conditional.status, 304);
}));

test("BT-08 a signed-in member is never served the shared page and never fills it", () => withCache(async () => {
  const member = await createUser();
  const c = client();
  await c.login(member);
  clearPageCache();
  const own = await c.get("/");
  assert.equal(hit(own), false);
  assert.match(own.text, /Sign out/);
  assert.equal(pageCacheSize(), 0, "a signed-in page is not stored");
  await client().get("/");
  assert.equal(pageCacheSize(), 1);
  const again = await c.get("/");
  assert.equal(hit(again), false, "a cached signed-out page is not shown to a signed-in member");
  assert.match(again.text, /Sign out/);
}));

test("BT-09 a visitor holding a (valid or fake) session cookie bypasses the cache, so fake cookies can't dodge the daily ceiling", () => withCache(async () => {
  await client().get("/");
  const fake = client();
  fake.cookies.set("foodblog.sid", "s%3Anot-a-real-session.signature");
  const res = await fake.get("/");
  assert.equal(hit(res), false);
  assert.equal(res.status, 200);
  assert.ok(anonymousBudgetStats().views >= 1, "the fake-cookie request was counted against the budget");
}));

test("BT-10 searches, errors and unknown parameters: searches and 404s are never cached; ?x=1 and ?x=2 share one entry", () => withCache(async () => {
  await client().get("/browse?q=egg"); await client().get("/browse?q=egg");
  assert.equal(pageCacheSize(), 0, "searches are not cached");
  const missing = "/recipes/00000000-0000-4000-8000-0000000000aa";
  assert.equal((await client().get(missing)).status, 404);
  assert.equal(hit(await client().get(missing)), false);
  assert.equal(pageCacheSize(), 0, "404 pages are not cached");
  await client().get("/?x=1");
  assert.equal(hit(await client().get("/?x=2&utm=foo")), true);
  assert.equal(pageCacheSize(), 1);
}));

test("BT-11 a signed-in person's successful change (deleting their recipe) empties the cache, so a removed recipe stops being served at once", () => withCache(async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id, { title: "About to be deleted" });
  const c = client();
  await c.login(author);
  await client().get(`/recipes/${recipe.recipe_id}`);
  assert.equal(hit(await client().get(`/recipes/${recipe.recipe_id}`)), true, "warm");
  await c.get(`/recipes/${recipe.recipe_id}`);
  const deleted = await c.post(`/recipes/${recipe.recipe_id}/delete`, { _csrf: c.csrf() });
  assert.equal(deleted.status, 303);
  const after = await client().get(`/recipes/${recipe.recipe_id}`);
  assert.equal(after.status, 404);
}));

test("BT-12 a bot posting forms (rejected or anonymous) cannot empty the cache", () => withCache(async () => {
  await client().get("/");
  const bot = client();
  await bot.get("/login");
  await bot.post("/login", { _csrf: bot.csrf(), email: "nobody@example.test", password: "wrong wrong wrong" });
  await bot.post("/login", { _csrf: "forged", email: "nobody@example.test", password: "x" });
  assert.equal(hit(await client().get("/")), true);
}));

test("BT-13 cache hits still count against the per-address limit", () => withCache(async () => {
  await client().get("/");
  const codes = [];
  for (let i = 0; i < config.limits.rateGlobalPerMin + 2; i++) codes.push((await client().get("/")).status);
  assert.equal(codes.at(-1), 429, "a flood of cached requests from one address is still refused");
}));

// ------------------------------------------------------- daily ceiling

test("BT-14 once the daily budget is used, signed-out public pages get a calm 503 with the time to midnight, and nothing is queried", async () => {
  const startedAt = new Date(Date.now() - 1000); // the audit log is append-only and is not cleared between tests
  config.limits.anonPagesPerDay = 200; // the smallest allowed; the budget is set directly below
  const { takeAnonymousView } = await import("../../utils/anonymousBudget.js");
  for (let i = 0; i < 200; i++) takeAnonymousView({ maxViews: 200, maxAwakeMinutes: 1440 });
  for (const path of ["/", "/browse", "/recipes/00000000-0000-4000-8000-0000000000aa", "/u/someone"]) {
    const res = await client().get(path);
    assert.equal(res.status, 503, path);
    assert.match(res.text, /Busy today/);
    assert.ok(Number(res.headers.get("retry-after")) > 0 && Number(res.headers.get("retry-after")) <= 86_400);
    assert.equal(res.headers.get("cache-control"), "no-store");
  }
  await new Promise(resolve => setTimeout(resolve, 300)); // the audit row is written in the background
  const flagged = await db.query("SELECT 1 FROM audit_log WHERE action = 'anonymous.budget_reached' AND created_at >= $1", [startedAt]);
  assert.equal(flagged.rowCount, 1, "reported once, not once per refused page");
});

test("BT-15 the ceiling never blocks sign-in, sign-up, legal pages, members or cached pages", async () => {
  config.limits.pageCacheSec = 60;
  const member = await createUser();
  const warm = client();
  await warm.get("/");
  const signedIn = client();
  await signedIn.login(member);
  const { takeAnonymousView } = await import("../../utils/anonymousBudget.js");
  for (let i = 0; i < 200; i++) takeAnonymousView({ maxViews: 200, maxAwakeMinutes: 1440 });
  config.limits.anonPagesPerDay = 200;
  assert.equal((await client().get("/")).status, 200, "the cached home page is still served");
  assert.equal(hit(await client().get("/")), true);
  assert.equal((await client().get("/browse")).status, 503, "an uncached page is refused");
  for (const path of ["/login", "/signup", "/privacy", "/terms", "/about", "/forgot-password"]) {
    assert.equal((await client().get(path)).status, 200, path);
  }
  assert.equal((await signedIn.get("/browse")).status, 200, "a signed-in member is unaffected");
  assert.equal((await signedIn.get("/")).status, 200);
});

test("BT-16 the ceiling can be raised by the limit setting, so an admin can reopen the site for the day", async () => {
  config.limits.anonPagesPerDay = 200;
  const { takeAnonymousView } = await import("../../utils/anonymousBudget.js");
  for (let i = 0; i < 200; i++) takeAnonymousView({ maxViews: 200, maxAwakeMinutes: 1440 });
  assert.equal((await client().get("/browse")).status, 503);
  config.limits.anonPagesPerDay = 500;
  assert.equal((await client().get("/browse")).status, 200);
});

test("BT-17 a cached page costs zero database queries (not even the settings or session lookups), while an uncached one does", () => withCache(async () => {
  config.limits.settingsRefreshSec = 0; // every uncached request would re-read the settings
  const author = await createUser();
  const recipe = await createRecipe(author.user_id);
  await client().get(`/recipes/${recipe.recipe_id}`); // builds and stores the page
  await new Promise(resolve => setTimeout(resolve, 100)); // let background work from that request finish
  let queries = 0;
  const realQuery = db.query, realConnect = db.connect;
  db.query = (...args) => { queries += 1; return realQuery.apply(db, args); };
  db.connect = (...args) => { queries += 1; return realConnect.apply(db, args); };
  try {
    for (let i = 0; i < 5; i++) assert.equal(hit(await client().get(`/recipes/${recipe.recipe_id}`)), true);
    assert.equal(queries, 0, "five cached views, no queries");
    await client().get("/browse?q=something"); // not cacheable
    assert.ok(queries > 0, "the spy does see queries from an uncached page");
  } finally {
    db.query = realQuery; db.connect = realConnect;
  }
}));

test("BT-18 when an admin switches sign-ups off, cached pages stop showing the Sign up link at once", () => withCache(async () => {
  const admin = await createUser({ role: "admin" });
  const cachedHome = async () => client().get("/");
  await cachedHome();
  const warm = await cachedHome();
  assert.equal(hit(warm), true);
  assert.match(warm.text, /href="\/signup"/);
  const a = client();
  await a.login(admin);
  await a.get("/admin/settings");
  const saved = await a.post("/admin/settings", { _csrf: a.csrf(), key: "signupsOpen", value: "0", currentPassword: admin.password });
  assert.equal(saved.status, 303);
  const after = await cachedHome();
  assert.equal(hit(after), false, "the admin's change emptied the cache");
  assert.doesNotMatch(after.text, /href="\/signup"/);
}));

test("BT-21 one address that uses its own daily allowance is paused alone: it gets a friendly 429, the site budget keeps room, members and sign-in still work", async () => {
  config.limits.anonPagesPerAddressDay = 3; // the smallest allowed is 20; set directly to keep the test short
  const member = await createUser();
  const signedIn = client();
  await signedIn.login(member);
  for (let i = 0; i < 3; i++) assert.equal((await client().get("/browse")).status, 200, `view ${i + 1}`);
  const refused = await client().get("/browse");
  assert.equal(refused.status, 429);
  assert.match(refused.text, /Taking a break/);
  assert.match(refused.text, /midnight UTC/);
  assert.ok(Number(refused.headers.get("retry-after")) > 0);
  assert.equal(refused.headers.get("cache-control"), "no-store");
  assert.equal(anonymousBudgetStats().views, 3, "the refused views were not counted against the whole site");
  assert.ok(anonymousBudgetStats().views < config.limits.anonPagesPerDay, "the site-wide budget still has room for everyone else");
  assert.equal((await client().get("/login")).status, 200, "sign-in is never paused");
  assert.equal((await signedIn.get("/browse")).status, 200, "a signed-in member is unaffected");
});
