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
import { resetPace, loadPace, allowance, periodOf, paceAllowance, weeklyAllowance } from "../../utils/monthlyPace.js";

import { resetVisitors } from "../../utils/visitors.js";

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
  resetVisitors(); // browsing allowances start at zero too (they have their own tests in visitors.test.js)
  await resetDb();
  resetOutboundBudget();
  resetDbAwake();
  resetAnonymousBudget();
  clearPageCache();
  setStorageState({ full: false });
  resetAdminAlerts();
  for (const limiter of RateLimiter.saved().values()) limiter.hits.clear();
  for (const middleware of Object.values(limits)) middleware.limiter?.hits.clear();
  // Most tests check one day's share on its own; carry-over has its own tests (QT-13).
  config.limits.carryMaxDays = 1;
  config.limits.carryMode = 1;
  resetPace();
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
  });
  // Someone mid-way isn't cut off: while the database is already awake, a
  // stage only applies once the current few minutes are used.
  await withLimits({ dbAwakeMinutesPerDay: 100 }, async () => {
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(82); // waking it now would pass the members' 90%
    assert.equal((await client().get("/about")).status, 503);
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(82);
    await db.query("SELECT 1"); // awake now: 92 minutes counted
    assert.equal((await client().get("/about")).status, 200, "requests while it is already awake carry on for the current few minutes");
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

test("QT-20 saved rate-limit rows hold no IP addresses or account ids, yet the counts still apply after a restart", async () => {
  const signup = RateLimiter.saved().get("signup");
  const ip = "203.0.113.77";
  for (let i = 0; i < config.limits.rateSignupPerHour; i++) signup.hit(`signup:${ip}`);
  await saveQuotaState();
  const { rows } = await db.query("SELECT id, entries::text AS text FROM limiter_state");
  assert.ok(rows.length > 0);
  for (const row of rows) {
    assert.doesNotMatch(row.text, /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/, `no IPv4 address in ${row.id}`);
    assert.doesNotMatch(row.text, /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-/, `no account id in ${row.id}`);
  }
  assert.ok(rows.find(r => r.id === "signup").text.includes('"h:'), "keys are stored hashed");
  signup.hits.clear(); // restart
  signup.restored.clear();
  forgetLimiterRestore();
  await loadQuotaState();
  assert.equal(signup.hits.size, 0, "nothing is matched until the key is seen again");
  assert.ok(signup.isBlocked(`signup:${ip}`), "the saved count applies to that address");
  assert.ok(!signup.isBlocked("signup:203.0.113.78"), "and to no other");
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

// ------------------------------------------------------------ carry-over and the admins-only stage

const DAY_MS = 24 * 60 * 60_000;
const isoDay = n => new Date(n * DAY_MS).toISOString().slice(0, 10);

test("QT-13 unused days of a monthly allowance carry over (read from this period's saved rows only), up to carryMaxDays shares in one day, in each carry mode", async () => {
  config.limits.carryMaxDays = 3;
  config.limits.carryMode = 2; // pot
  const today = Math.floor(Date.now() / DAY_MS);
  const period = periodOf(today, config.limits.renderResetDay);
  const dailyKb = config.limits.outMbPerDay * 1024;
  // Used before today in this period, plus a big row from before the period that must be ignored.
  let usedBefore = 0;
  if (period.elapsed > 1) {
    usedBefore = Math.round(dailyKb * 0.4);
    await db.query("INSERT INTO daily_counters (day, name, count) VALUES ($1::date, 'out_kb', $2)", [isoDay(today - 1), usedBefore]);
  }
  await db.query("INSERT INTO daily_counters (day, name, count) VALUES ($1::date, 'out_kb', $2)", [isoDay(period.start - 1), dailyKb * 20]);
  resetPace();
  await loadPace();
  const expected = paceAllowance({ daily: dailyKb, elapsed: period.elapsed, usedBefore, carryMaxDays: 3 });
  assert.equal(allowance("out"), expected);
  assert.ok(allowance("out") <= dailyKb * 3, "never more than 3 days' worth in one day");
  if (period.elapsed >= 4) assert.equal(allowance("out"), dailyKb * 3, "quiet days earned the full ceiling");
  // Weekly spread (the default) reads the same rows day by day.
  config.limits.carryMode = 1;
  const days = Array(period.elapsed - 1).fill(0);
  if (period.elapsed > 1) days[days.length - 1] = usedBefore;
  assert.equal(allowance("out"), weeklyAllowance({ daily: dailyKb, usedByDay: days, carryMaxDays: 3, spreadDays: config.limits.carrySpreadDays }));
  // Rest of the month (mode 3) reads the same rows.
  config.limits.carryMode = 3;
  assert.equal(allowance("out"), weeklyAllowance({ daily: dailyKb, usedByDay: days, carryMaxDays: 3, spreadOver: "rest", periodLength: period.length }));
  // Off: every day gets the plain share.
  config.limits.carryMode = 0;
  assert.equal(allowance("out"), dailyKb);
  config.limits.carryMode = 2;
  // A day past the ceiling is refused even with savings left.
  recordSent("203.0.113.40", dailyKb * 3 * 1024);
  assert.equal((await client().get("/about")).status, 503);
});

test("QT-14 past budgetMembersPct of the day's data only admins can use the site; members see a calm notice and signing in stays open", async () => {
  const member = await createUser();
  const admin = await createUser({ role: "admin" });
  const m = client();
  const a = client();
  await m.login(member);
  await a.login(admin);
  recordSent("203.0.113.41", Math.ceil(config.limits.outMbPerDay * config.limits.budgetMembersPct / 100 * MB) + MB);
  const blocked = await m.get("/account");
  assert.equal(blocked.status, 503);
  assert.match(blocked.text, /Resting until midnight/);
  assert.ok(Number(blocked.headers.get("retry-after")) > 0);
  assert.equal((await a.get("/admin")).status, 200, "an admin carries on");
  assert.equal((await a.get("/browse")).status, 200);
  assert.equal((await client().get("/login")).status, 200, "the sign-in page stays open so an admin can get in");
  const anon = await client().get("/browse");
  assert.equal(anon.status, 503, "signed-out visitors are refused");
});

test("QT-15 past budgetMembersPct of the day's database time only admins get through; at 100% everyone waits", async () => {
  const member = await createUser();
  const admin = await createUser({ role: "admin" });
  const m = client();
  const a = client();
  await m.login(member);
  await a.login(admin);
  await withLimits({ dbAwakeMinutesPerDay: 100 }, async () => {
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(85); // 85 of 100: the next 5-minute slot passes 90%
    const blocked = await m.get("/account");
    assert.equal(blocked.status, 503);
    assert.match(blocked.text, /Resting until midnight/);
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(85);
    assert.equal((await a.get("/admin")).status, 200, "an admin carries on");
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(100);
    assert.equal((await a.get("/admin")).status, 503, "at 100% even admins wait, so the month stays safe");
  });
});

test("QT-16 steady traffic can't keep the database awake past the day's allowance (each query marks the next slot too)", async () => {
  await withLimits({ dbAwakeMinutesPerDay: 60 }, async () => {
    resetDbAwake({ restart: true });
    restoreAwakeMinutes(60);
    await db.query("SELECT 1"); // awake now: this slot and the next are counted (70 minutes)
    const res = await client().get("/about");
    assert.equal(res.status, 503, "past the allowance plus the current few minutes, pages that need the database stop");
  });
});

test("QT-17 the admin dashboard shows today's use of every free-plan budget, with the monthly ones' carry-over", async () => {
  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.login(admin);
  recordSent("203.0.113.42", 3 * MB);
  const page = await a.get("/admin");
  assert.equal(page.status, 200);
  for (const label of [/Today&#39;s usage|Today's usage/, /Data sent to visitors/, /Database awake time/, /Photos read from the database/,
    /Emails sent/, /Sign-ups/, /Signed-out pages built from the database/, /Database size/, /Photo storage/, /resets \d{4}-\d{2}-\d{2}/]) {
    assert.match(page.text, label);
  }
  const member = await createUser();
  const m = client();
  await m.login(member);
  assert.equal((await m.get("/admin")).status, 403, "members can't see it");
});

test("QT-18 housekeeping keeps the monthly budgets' daily rows for 40 days (for carry-over) and other counters only 3", async () => {
  const today = Math.floor(Date.now() / DAY_MS);
  for (const [days, name] of [[10, "out_kb"], [10, "awake_min"], [10, "photo_kb"], [10, "email"], [45, "out_kb"]]) {
    await db.query("INSERT INTO daily_counters (day, name, count) VALUES ($1::date, $2, 1)", [isoDay(today - days), name]);
  }
  await runMaintenance();
  const { rows } = await db.query("SELECT name, (CURRENT_DATE - day) AS age FROM daily_counters WHERE day < CURRENT_DATE - 3 ORDER BY name");
  assert.deepEqual(rows.map(r => `${r.name}:${r.age}`).sort(), ["awake_min:10", "out_kb:10", "photo_kb:10"]);
});

test("QT-19 each carry mode gives its own allowance once a week has ended (the reset day is set so today is about day 10)", async () => {
  const today = Math.floor(Date.now() / DAY_MS);
  const dom = new Date((today - 9) * DAY_MS).getUTCDate();
  config.limits.renderResetDay = Math.min(dom, 28);
  config.limits.carryMaxDays = 7; // high enough that no mode hits the ceiling
  const period = periodOf(today, config.limits.renderResetDay);
  assert.ok(period.elapsed >= 8, "a week has ended");
  const dailyKb = config.limits.outMbPerDay * 1024;
  await db.query("INSERT INTO daily_counters (day, name, count) VALUES ($1::date, 'out_kb', $2)", [isoDay(period.start), dailyKb]);
  resetPace();
  await loadPace();
  const days = Array(period.elapsed - 1).fill(0);
  days[0] = dailyKb;
  const results = {};
  for (const [mode, expected] of [
    [1, weeklyAllowance({ daily: dailyKb, usedByDay: days, carryMaxDays: 7, spreadDays: config.limits.carrySpreadDays })],
    [3, weeklyAllowance({ daily: dailyKb, usedByDay: days, carryMaxDays: 7, spreadOver: "rest", periodLength: period.length })],
    [2, paceAllowance({ daily: dailyKb, elapsed: period.elapsed, usedBefore: dailyKb, carryMaxDays: 7 })],
    [0, dailyKb],
  ]) {
    config.limits.carryMode = mode;
    results[mode] = allowance("out");
    assert.equal(results[mode], expected, `mode ${mode}`);
  }
  assert.notEqual(results[1], results[3], "weekly spread and rest-of-month differ once a week has ended");
  config.limits.renderResetDay = 1;
});
