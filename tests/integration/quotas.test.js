// Free-tier quota protection and housekeeping (4 Dec 2026 audit).
// Each test drives the real app over HTTP, or runs the real housekeeping
// against the real database, and checks what was sent, refused, kept or
// removed. Limits are ON for this file (it runs in its own process).
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client, waitForMail } from "./helpers.js";
import { config } from "../../config.js";
import { ipBucket, RateLimiter } from "../../utils/rateLimiter.js";
import { recordSent, outboundStats, resetOutboundBudget, loadOutboundTotal } from "../../utils/outboundBudget.js";
import { resetDbAwake, restoreAwakeMinutes, awakeMinutesToday } from "../../utils/dbAwake.js";
import { saveQuotaState, loadQuotaState, forgetLimiterRestore } from "../../utils/quotaState.js";
import { runMaintenance } from "../../utils/maintenance.js";
import { checkStorage, setStorageState } from "../../utils/storageGuard.js";
import { resetAnonymousBudget } from "../../utils/anonymousBudget.js";
import { clearPageCache } from "../../middleware/pageCache.js";
import { resetAdminAlerts } from "../../utils/audit.js";
import { outbox } from "../../utils/mailer.js";
import { limits } from "../../middleware/rateLimit.js";

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
  await resetDb();
  resetOutboundBudget();
  resetDbAwake();
  resetAnonymousBudget();
  clearPageCache();
  setStorageState({ full: false });
  resetAdminAlerts();
  for (const limiter of RateLimiter.saved().values()) limiter.hits.clear();
  for (const middleware of Object.values(limits)) middleware.limiter?.hits.clear();
});

const client = () => new Client(server.base);
const MB = 1024 * 1024;
// The test client connects from 127.0.0.1 (sometimes seen as ::ffff:127.0.0.1).
const LOCAL = ipBucket("127.0.0.1");
const withLimits = async (values, fn) => {
  const saved = {};
  for (const key of Object.keys(values)) saved[key] = config.limits[key];
  Object.assign(config.limits, values);
  try { return await fn(); } finally { Object.assign(config.limits, saved); }
};

// ------------------------------------------------------------ outbound data (Render 5 GB a month)

test("QT-01 every reply's bytes are counted, refusals included", async () => {
  const before = outboundStats().mbToday;
  const page = await client().get("/about");
  assert.equal(page.status, 200);
  const grew = (outboundStats().mbToday - before) * MB;
  assert.ok(grew >= Buffer.byteLength(page.text), `counted ${grew} bytes for a ${Buffer.byteLength(page.text)}-byte page`);
  const css = await fetch(`${server.base}/styles/main.css`);
  const cssBytes = (await css.arrayBuffer()).byteLength;
  assert.ok((outboundStats().mbToday - before) * MB >= Buffer.byteLength(page.text) + cssBytes, "static files count too");
});

test("QT-02 one address at twice its daily data share gets one short notice, then closed connections; /healthz still answers", async () => {
  recordSent(LOCAL, (2 * config.limits.outMbPerAddressDay + 1) * MB);
  const first = await client().get("/");
  assert.equal(first.status, 429);
  assert.match(first.headers.get("content-type"), /text\/plain/);
  assert.match(first.text, /used its share of the site for today/);
  assert.ok(Number(first.headers.get("retry-after")) > 0);
  assert.ok(Buffer.byteLength(first.text) < 300, "the notice itself is tiny");
  await assert.rejects(fetch(`${server.base}/browse`), "a second request in the same minute gets no reply at all");
  assert.equal((await fetch(`${server.base}/healthz`)).status, 200, "the host's health check is never refused");
});

test("QT-12 an address past its daily data share (people sharing a network) can still read pages; only its photos become the small placeholder", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  recordSent(LOCAL, (config.limits.outMbPerAddressDay + 1) * MB);
  assert.equal((await client().get(`/recipes/${recipe.recipe_id}`)).status, 200, "pages still work");
  const photo = await fetch(`${server.base}/uploads/${recipe.main_image}`);
  assert.match(photo.headers.get("content-type"), /image\/svg\+xml/);
  assert.match(await photo.text(), /Photo back soon/);
  assert.equal(photo.headers.get("cache-control"), "no-store", "the real photo comes back tomorrow, not a cached placeholder");
});

test("QT-03 near the day's data budget only people with a session get in, and anyone can still reach the sign-in page", async () => {
  const member = await createUser();
  const c = client();
  await c.login(member);
  recordSent("203.0.113.9", Math.ceil(config.limits.outMbPerDay * config.limits.outSignedOutPct / 100) * MB);
  const anon = await client().get("/browse");
  assert.equal(anon.status, 503);
  assert.match(anon.text, /signed-in members only/);
  assert.equal((await client().get("/login")).status, 200, "members can still sign in");
  assert.equal((await c.get("/account")).status, 200, "a signed-in member carries on");
});

test("QT-04 at the full daily data budget everyone is paused with a calm notice until midnight UTC", async () => {
  const started = new Date();
  const member = await createUser();
  const c = client();
  await c.login(member);
  recordSent("203.0.113.10", config.limits.outMbPerDay * MB);
  const res = await c.get("/account");
  assert.equal(res.status, 503);
  assert.match(res.text, /free data allowance for today/);
  assert.ok(Number(res.headers.get("retry-after")) <= 24 * 3600);
  await assert.rejects(c.get("/"), "a second request in the same minute gets no reply");
  let rows = [];
  for (let i = 0; i < 40 && !rows.length; i++) {
    await new Promise(r => setTimeout(r, 50));
    ({ rows } = await db.query("SELECT 1 FROM audit_log WHERE action = 'bandwidth.budget_reached' AND flagged AND created_at >= $1", [started]));
  }
  assert.equal(rows.length, 1, "reported once, flagged for admins");
});

test("QT-05 the day's data total survives a restart (saved in daily_counters, read back)", async () => {
  recordSent("203.0.113.11", 30 * MB);
  await saveQuotaState();
  const { rows: [saved] } = await db.query("SELECT count FROM daily_counters WHERE name = 'out_kb'");
  assert.ok(saved.count >= 30 * 1024);
  resetOutboundBudget({ restart: true });
  assert.ok(outboundStats().mbToday < 1, "a fresh process starts from zero in memory");
  await loadOutboundTotal();
  assert.ok(outboundStats().mbToday >= 30, "and picks up today's saved total");
});

// ------------------------------------------------------------ database time (Neon 100 CU-hours a month)

test("QT-06 once today's database time is used, pages that would wake it are paused; health check, styles and an awake database still work", async () => {
  await withLimits({ dbAwakeMinutesPerDay: 60 }, async () => {
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(55); // as if read back after a restart: 55 of 60 minutes used
    const page = await client().get("/browse");
    assert.equal(page.status, 503);
    assert.match(page.text, /used its database time for today/);
    assert.equal((await fetch(`${server.base}/healthz`)).status, 200);
    assert.equal((await fetch(`${server.base}/styles/main.css`)).status, 200, "static files don't need the database");
    await db.query("SELECT 1"); // the database is awake now (someone was mid-way through)
    assert.equal((await client().get("/about")).status, 200, "requests while it is already awake are never cut off");
  });
});

test("QT-07 database time counts the 5 minutes after each query, and survives a restart", async () => {
  resetDbAwake();
  await db.query("SELECT 1");
  assert.equal(awakeMinutesToday(), 10, "this slot and the next (Neon stays up ~5 minutes)");
  await saveQuotaState();
  resetDbAwake({ restart: true });
  await loadQuotaState();
  assert.ok(awakeMinutesToday() >= 10, "the saved minutes are added back after a restart");
});

// ------------------------------------------------------------ rate limits across restarts

test("QT-08 long-window rate limits survive a restart; tampered saved rows can't loosen them", async () => {
  const signup = RateLimiter.saved().get("signup");
  for (let i = 0; i < config.limits.rateSignupPerHour; i++) signup.hit("signup:198.51.100.7");
  assert.ok(signup.isBlocked("signup:198.51.100.7"));
  await saveQuotaState();
  signup.hits.clear();                       // the process restarts
  forgetLimiterRestore();
  await loadQuotaState();
  assert.ok(signup.isBlocked("signup:198.51.100.7"), "still blocked after the restart");
  // Junk, expired, and too-far-in-the-future rows are ignored.
  const login = RateLimiter.saved().get("login");
  await db.query("INSERT INTO limiter_state (id, entries) VALUES ('login', $1)", [JSON.stringify([
    "junk", ["k1", -5, Date.now() + 1000], ["k2", 3, Date.now() - 1000], ["k3", 3, Date.now() + 10 * 24 * 3600_000], ["k4", 2, Date.now() + 60_000],
  ])]);
  login.hits.clear();
  forgetLimiterRestore();
  await loadQuotaState();
  assert.deepEqual([...login.hits.keys()], ["k4"]);
  assert.ok(RateLimiter.saved().size >= 15, "every long-window limiter is registered");
});

// ------------------------------------------------------------ garbage collector

test("QT-09 housekeeping removes exactly what has expired, and keeps everything else", async () => {
  const keepMember = await createUser();
  const author = await createUser();
  // Unconfirmed sign-ups: link dead for over a day (removed) vs a fresh link (kept).
  const deadLink = await createUser({ verified: false });
  const liveLink = await createUser({ verified: false });
  await db.query("UPDATE users SET created_at = NOW() - INTERVAL '3 days', verify_expires = NOW() - INTERVAL '2 days' WHERE user_id = $1", [deadLink.user_id]);
  await db.query("UPDATE users SET created_at = NOW() - INTERVAL '3 days', verify_expires = NOW() + INTERVAL '20 hours' WHERE user_id = $1", [liveLink.user_id]);
  // Deletion requests: member past the grace period (erased, emailed), member within it and an admin (kept).
  const leaver = await createUser();
  const recent = await createUser();
  const admin = await createUser({ role: "admin" });
  await db.query("UPDATE users SET deletion_requested_at = NOW() - INTERVAL '31 days' WHERE user_id IN ($1, $2)", [leaver.user_id, admin.user_id]);
  await db.query("UPDATE users SET deletion_requested_at = NOW() - INTERVAL '5 days' WHERE user_id = $1", [recent.user_id]);
  await db.query("INSERT INTO images (name, content_type, data, size_bytes, owner_id) VALUES ('11111111-1111-4111-8111-111111111111.png', 'image/png', '\\x00', 1, $1)", [leaver.user_id]);
  // Reports: closed and old (removed), closed and recent (kept), open on a deleted recipe (removed), open on a live one (kept).
  const live = await createRecipe(author.user_id);
  const gone = await createRecipe(author.user_id);
  const report = (target, status, age) => db.query(
    `INSERT INTO reports (reporter_id, target_type, target_id, reason, status, created_at, resolved_at)
     VALUES ($1, 'recipe', $2, 'spam spam', $3::text, NOW() - $4::interval, CASE WHEN $3::text = 'open' THEN NULL ELSE NOW() - $4::interval END)`,
    [keepMember.user_id, target, status, age]);
  await report(live.recipe_id, "dismissed", "100 days");
  await report(live.recipe_id, "actioned", "10 days");
  await report(gone.recipe_id, "open", "1 day");
  await report(live.recipe_id, "open", "1 day");
  await db.query("DELETE FROM recipes WHERE recipe_id = $1", [gone.recipe_id]);
  // Two-admin requests: decided long ago (removed), pending (kept).
  const admin2 = await createUser({ role: "admin" });
  await db.query(`INSERT INTO admin_requests (action, target_user_id, requested_by, reason, status, decided_by, decided_at, created_at, expires_at)
     VALUES ('grant_admin', $1, $2, 'old one', 'rejected', $3, NOW() - INTERVAL '100 days', NOW() - INTERVAL '101 days', NOW() - INTERVAL '98 days')`,
  [keepMember.user_id, admin.user_id, admin2.user_id]);
  await db.query("INSERT INTO admin_requests (action, target_user_id, requested_by, reason) VALUES ('grant_admin', $1, $2, 'current')", [author.user_id, admin.user_id]);
  // Photos not attached to a recipe: 3 hours old (removed), 30 minutes old (kept: may be mid-save).
  await db.query(`INSERT INTO images (name, content_type, data, size_bytes, owner_id, created_at) VALUES
     ('22222222-2222-4222-8222-222222222222.png', 'image/png', '\\x00', 1, $1, NOW() - INTERVAL '3 hours'),
     ('33333333-3333-4333-8333-333333333333.png', 'image/png', '\\x00', 1, $1, NOW() - INTERVAL '30 minutes')`, [author.user_id]);
  // Old counters and saved limiter rows.
  await db.query("INSERT INTO daily_counters (day, name, count) VALUES (CURRENT_DATE - 10, 'email', 5), (CURRENT_DATE, 'email', 1)");
  await db.query("INSERT INTO limiter_state (id, entries, saved_at) VALUES ('old', '[]', NOW() - INTERVAL '2 days')");

  const started = Date.now();
  const results = await runMaintenance();

  const users = new Set((await db.query("SELECT user_id FROM users")).rows.map(r => r.user_id));
  assert.ok(!users.has(deadLink.user_id), "unconfirmed, link long dead: removed");
  assert.ok(users.has(liveLink.user_id), "unconfirmed, link still valid: kept");
  assert.ok(!users.has(leaver.user_id), "deletion asked 31 days ago: erased");
  assert.ok(users.has(recent.user_id), "deletion asked 5 days ago: kept for now");
  assert.ok(users.has(admin.user_id), "admins are never erased automatically");
  assert.equal(results.requestedDeletions, 1);
  await waitForMail(leaver.email, /account has been deleted/, { after: started });
  assert.equal((await db.query("SELECT 1 FROM images WHERE owner_id IS NULL OR name LIKE '1111%'")).rows.length, 0, "their photos went with them");
  assert.equal((await db.query("SELECT 1 FROM audit_log WHERE action = 'account.deleted_on_request' AND target_id = $1", [leaver.user_id])).rows.length, 1);

  const reports = (await db.query("SELECT status, target_id FROM reports ORDER BY status")).rows;
  assert.deepEqual(reports.map(r => r.status).sort(), ["actioned", "open"], "old closed and orphaned open reports removed");
  assert.equal(reports.find(r => r.status === "open").target_id, live.recipe_id);
  assert.deepEqual((await db.query("SELECT reason FROM admin_requests")).rows.map(r => r.reason), ["current"]);
  assert.deepEqual((await db.query("SELECT name FROM images ORDER BY name")).rows.map(r => r.name), ["33333333-3333-4333-8333-333333333333.png"]);
  assert.equal((await db.query("SELECT 1 FROM daily_counters WHERE day < CURRENT_DATE - 3")).rows.length, 0);
  assert.equal((await db.query("SELECT 1 FROM limiter_state WHERE id = 'old'")).rows.length, 0);
  assert.ok(results.storage && results.storage.mb > 0, "the database size was measured");
});

// ------------------------------------------------------------ database size guard

test("QT-10 a nearly full database pauses sign-ups, new recipes and comments (with the usual notices) and emails admins once; reading and signing in still work", async () => {
  const admin = await createUser({ role: "admin" });
  const member = await createUser();
  const recipe = await createRecipe(member.user_id);
  await withLimits({ dbSizeMb: 1 }, async () => {
    const state = await checkStorage();
    assert.equal(state.full, true);
    await waitForMail(admin.email, /Database nearly full/);
    await checkStorage();
    assert.equal(outbox.filter(m => m.to === admin.email && /Database nearly full/.test(m.subject)).length, 1, "one email a day, not one per check");
    const c = client();
    const signup = await c.get("/signup");
    assert.match(signup.text, /New accounts aren't being accepted/);
    assert.doesNotMatch(signup.text, /name="password"/);
    await c.login(member);
    const form = await c.get("/recipes/new");
    assert.equal(form.status, 503);
    assert.match(form.text, /New recipes are paused/, "said before anyone types a recipe");
    await c.get(`/recipes/${recipe.recipe_id}`);
    await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "Lovely" });
    assert.match((await c.get(`/recipes/${recipe.recipe_id}`)).text, /Comments are paused/);
    assert.equal((await db.query("SELECT 1 FROM comments")).rows.length, 0);
    assert.equal((await c.get(`/recipes/${recipe.recipe_id}`)).status, 200, "reading still works");
  });
  await checkStorage();
  assert.equal((await client().get("/signup")).text.includes('name="password"'), true, "growth resumes once there is room");
});

// ------------------------------------------------------------ search index

test("QT-11 search uses the trigram indexes, and an ingredient search never matches across two ingredients", async () => {
  const user = await createUser();
  await createRecipe(user.user_id, { title: "Lemon cake", ingredients: ["2 lemons", "flour"] });
  const c = client();
  assert.match((await c.get("/browse?q=lemons")).text, /Lemon cake/);
  assert.doesNotMatch((await c.get("/browse?q=lemons%1Fflour")).text, /Lemon cake/, "the separator can't be typed into a search");
  assert.match((await c.get("/browse?q=No%20recipes")).text, /No recipes found/);
  const client2 = await db.connect();
  try {
    await client2.query("BEGIN");
    await client2.query("SET LOCAL enable_seqscan = off");
    const { rows } = await client2.query(
      "EXPLAIN SELECT 1 FROM recipes r WHERE r.title ILIKE $1 OR r.description ILIKE $1 OR recipe_ingredients_text(r.ingredients) ILIKE $1", ["%lemon%"]);
    const plan = rows.map(r => r["QUERY PLAN"]).join("\n");
    assert.match(plan, /recipes_title_trgm_idx/);
    assert.match(plan, /recipes_ingredients_trgm_idx/);
    await client2.query("ROLLBACK");
  } finally {
    client2.release();
  }
});
