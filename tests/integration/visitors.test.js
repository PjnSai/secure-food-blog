// Browsing allowances through the real app, with rate limiting ON
// (utils/visitors.js, middleware/visitorLimits.js). Signed-out visitors get
// a short preview counted by address; members are counted by account.
// Each test starts with every counter at zero, and lowers a limit only where
// the real value would need hundreds of requests (the real values are
// checked by LC-20 and LC-24).
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";
import { limits } from "../../middleware/rateLimit.js";
import { config } from "../../config.js";
import { clearPageCache } from "../../middleware/pageCache.js";
import { resetAnonymousBudget } from "../../utils/anonymousBudget.js";
import { resetAuditCap } from "../../utils/audit.js";
import { recordSent, resetOutboundBudget } from "../../utils/outboundBudget.js";
import {
  resetVisitors, previewPagesHour, previewPagesDay, recordVisitorBytes, memberPagesDay,
} from "../../utils/visitors.js";
import { resetPace } from "../../utils/monthlyPace.js";
import { saveQuotaState, forgetLimiterRestore, loadQuotaState } from "../../utils/quotaState.js";
import { NOTICE_MARKER } from "../../middleware/visitorLimits.js";

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
const savedLimits = { ...config.limits };
beforeEach(async () => {
  await resetDb();
  for (const middleware of Object.values(limits)) middleware.limiter.hits.clear();
  resetVisitors(); resetAnonymousBudget(); clearPageCache(); resetAuditCap(); resetOutboundBudget();
  // One day's data share on its own (carry-over has its own tests, QT-13).
  config.limits.carryMaxDays = 1;
  resetPace();
});
afterEach(() => { Object.assign(config.limits, savedLimits); });

const client = () => new Client(server.base);
const L = () => config.limits;
const LOCAL = "127.0.0.1";
const MB = 1024 * 1024;
const PHOTO = "11111111-1111-4111-8111-111111111111.jpg";

test("VL-01 a signed-out visitor gets previewPagesPerHour pages (cached ones count too), then the 'free preview used' page; sign-in, sign-up and legal pages stay open", async () => {
  config.limits.pageCacheSec = 60; // the cache on, as deployed
  const c = client();
  const codes = [];
  for (let i = 0; i < L().previewPagesPerHour; i++) codes.push((await c.get("/browse")).status);
  assert.ok(codes.every(s => s === 200), `all ${L().previewPagesPerHour} preview pages work: ${codes}`);
  const refused = await c.get("/");
  assert.equal(refused.status, 429);
  assert.match(refused.text, /used the free preview for this hour/);
  assert.match(refused.text, /href="\/signup"/, "offers to create an account");
  assert.match(refused.text, /href="\/login"/, "offers to sign in");
  assert.match(refused.text, /comes back in about \d+ minutes? \(\d\d:\d\d UTC\)/, "says when it comes back");
  assert.ok(Number(refused.headers.get("retry-after")) > 0 && Number(refused.headers.get("retry-after")) <= 3600);
  assert.equal(refused.headers.get("cache-control"), "no-store");
  assert.equal(refused.headers.get("x-page-cache"), null, "the refusal is not a cached page");
  for (const path of ["/login", "/signup", "/privacy", "/terms", "/about", "/forgot-password"]) {
    assert.equal((await c.get(path)).status, 200, `${path} is never part of the preview`);
  }
});

test("VL-02 a refused page is not counted, and once the hour has passed the day limit (previewPagesPerDay) takes over", async () => {
  const started = new Date();
  const c = client();
  for (let i = 0; i < L().previewPagesPerHour; i++) await c.get("/browse");
  for (let i = 0; i < 5; i++) assert.equal((await c.get("/browse")).status, 429);
  assert.equal(previewPagesHour.used(LOCAL), L().previewPagesPerHour, "refused requests did not add to the count");
  assert.equal(previewPagesDay.used(LOCAL), L().previewPagesPerHour, "nor to the day's count");
  // An hour later (the hour counter expires; the day counter does not).
  let served = L().previewPagesPerHour;
  while (served < L().previewPagesPerDay) {
    previewPagesHour.hits.clear();
    const status = (await c.get("/browse")).status;
    assert.equal(status, 200, `page ${served + 1} of the day`);
    served += 1;
  }
  previewPagesHour.hits.clear();
  const refused = await c.get("/browse");
  assert.equal(refused.status, 429);
  assert.match(refused.text, /used the free preview for today/);
  for (let i = 0; i < 3; i++) assert.equal((await c.get("/browse")).status, 429);
  let rows = [];
  for (let i = 0; i < 40 && !rows.length; i++) {
    await new Promise(r => setTimeout(r, 50));
    ({ rows } = await db.query("SELECT 1 FROM audit_log WHERE action = 'preview.day_used' AND created_at >= $1", [started]));
  }
  await new Promise(r => setTimeout(r, 200));
  ({ rows } = await db.query("SELECT 1 FROM audit_log WHERE action = 'preview.day_used' AND created_at >= $1", [started]));
  assert.equal(rows.length, 1, "a visitor using up a whole day's preview is recorded once, however often they come back");
});

test("VL-03 near the end of the preview a small notice says how many pages are left, also on a cached page; the marker never shows", async () => {
  config.limits.pageCacheSec = 60;
  const c = client();
  const notice = /class="visitor-notice"[^>]*>Free preview: (\d+) pages? left this hour/;
  const firstUnder = Math.ceil(L().previewPagesPerHour * L().usageNoticePct / 100);
  for (let i = 1; i <= L().previewPagesPerHour; i++) {
    const page = await c.get("/browse");
    assert.ok(!page.text.includes(NOTICE_MARKER), "the marker is always replaced");
    if (i < firstUnder) assert.doesNotMatch(page.text, notice, `page ${i}: no notice yet`);
    else {
      const m = page.text.match(notice);
      assert.ok(m, `page ${i}: notice shown (cache ${page.headers.get("x-page-cache")})`);
      assert.equal(Number(m[1]), L().previewPagesPerHour - i);
    }
  }
  assert.ok((await c.get("/browse?page=2")).status === 429, "and then the preview page");
});

test("VL-04 a made-up session cookie is treated as no cookie, and a real signed-out (form) session is counted the same way", async () => {
  const forged = client();
  forged.cookies.set("foodblog.sid", "s%3Afake.notavalidsignature");
  for (let i = 0; i < L().previewPagesPerHour; i++) assert.equal((await forged.get("/browse")).status, 200);
  assert.equal((await forged.get("/browse")).status, 429, "the forged cookie didn't escape the preview");
  resetVisitors();
  const form = client();
  await form.get("/login"); // a form cookie, no session
  assert.ok(form.cookies.get("sfb.form"), "the visitor has a form cookie");
  assert.equal(form.cookies.get("foodblog.sid"), undefined, "and no session");
  for (let i = 0; i < L().previewPagesPerHour; i++) assert.equal((await form.get("/browse")).status, 200);
  assert.equal((await form.get("/browse")).status, 429, "a signed-out session is still a signed-out visitor");
});

test("VL-05 members are never counted by the preview; their own per-minute, hourly and daily page limits apply by account, and admins skip the hourly and daily ones", async () => {
  const member = await createUser();
  const c = client();
  await c.login(member);
  for (let i = 0; i < L().previewPagesPerHour + 5; i++) assert.equal((await c.get("/browse")).status, 200);
  assert.equal(previewPagesHour.used(LOCAL), 0, "a member's pages don't use the address's preview");

  config.limits.memberPagesPerHour = 60; // the lowest allowed value (real: 120)
  config.limits.memberPagesPerMin = 1000;
  config.limits.rateGlobalPerMin = 600; // so the per-address limit isn't what refuses
  resetVisitors();
  await c.get("/browse"); // remembered as a member again after the reset
  let refused = null;
  for (let i = 0; i < 100 && !refused; i++) {
    const res = await c.get("/browse");
    if (res.status === 429) refused = { at: i + 2, res };
  }
  assert.ok(refused, "an hourly limit exists");
  assert.equal(refused.at, 61, "refused on page 61 of the hour");
  assert.match(refused.res.text, /Browsing limit reached/);
  assert.match(refused.res.text, /this hour/);
  for (let i = 0; i < 5; i++) assert.equal((await c.get("/browse")).status, 429);
  await new Promise(r => setTimeout(r, 200));
  const audited = await db.query("SELECT 1 FROM audit_log WHERE action = 'member.page_limit' AND actor_id = $1", [member.user_id]);
  assert.equal(audited.rows.length, 1, "recorded once, not once per refused page");

  const other = await createUser();
  const c2 = client();
  await c2.login(other);
  assert.equal((await c2.get("/browse")).status, 200, "another member on the same address is unaffected (counted by account)");

  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.login(admin);
  for (let i = 0; i < 70; i++) assert.equal((await a.get("/browse")).status, 200, `admin page ${i + 1}`);
});

test("VL-06 the per-minute member limit (memberPagesPerMin) slows a member down with a short wait", async () => {
  const member = await createUser();
  const c = client();
  await c.login(member);
  config.limits.memberPagesPerMin = 20; // the lowest allowed value, which is also the real one
  config.limits.rateGlobalPerMin = 600; // so the per-address limit isn't what refuses
  resetVisitors();
  const codes = [];
  for (let i = 0; i < 21; i++) codes.push((await c.get("/feed")).status);
  assert.ok(codes.slice(0, 20).every(s => s === 200), codes.join());
  assert.equal(codes[20], 429);
});

test("VL-07 photos per hour: a signed-out address gets previewPhotosPerHour, then the placeholder; a member is counted by account; revalidations (304) are free", async () => {
  config.limits.previewPhotosPerHour = 30; // lowest allowed (real: 80)
  config.limits.ratePhotosPerMin = 600;
  const c = client();
  const codes = [];
  for (let i = 0; i < 30; i++) codes.push((await fetch(`${server.base}/uploads/${PHOTO}`)).status);
  assert.ok(codes.every(s => s === 404), "counted while there is no such photo too");
  const refused = await fetch(`${server.base}/uploads/${PHOTO}`);
  assert.equal(refused.status, 429);
  assert.match(refused.headers.get("content-type"), /image\/svg\+xml/);
  assert.equal(refused.headers.get("cache-control"), "no-store");
  const revalidate = await fetch(`${server.base}/uploads/${PHOTO}`, { headers: { "If-None-Match": `"${PHOTO}"` } });
  assert.equal(revalidate.status, 304, "a browser that already has the photo isn't charged");

  const member = await createUser();
  const m = client();
  await m.login(member);
  const mine = await fetch(`${server.base}/uploads/${PHOTO}`, { headers: { Cookie: m.cookieHeader(), "User-Agent": m.userAgent } });
  assert.equal(mine.status, 404, "the member has their own allowance on the same address");
});

test("VL-08 searches per hour: signed-out visitors by address, members by account", async () => {
  config.limits.previewSearchesPerHour = 3; // lowest allowed (real: 5)
  config.limits.memberSearchesPerHour = 10;  // lowest allowed (real: 20)
  config.limits.rateSearchPerMin = 60;       // so the per-minute address limit isn't what refuses
  const c = client();
  for (let i = 0; i < 3; i++) assert.equal((await c.get(`/browse?q=egg${i}`)).status, 200);
  const refused = await c.get("/browse?q=egg9");
  assert.equal(refused.status, 429);
  assert.match(refused.text, /Signed-out visitors can run 3 searches an hour/);
  const member = await createUser();
  const m = client();
  await m.login(member);
  for (let i = 0; i < 10; i++) assert.equal((await m.get(`/browse?q=soup${i}`)).status, 200);
  const memberRefused = await m.get("/browse?q=soup99");
  assert.equal(memberRefused.status, 429);
  assert.match(memberRefused.text, /You can run 10 searches an hour/);
});

test("VL-09 data per day: past previewMbPerDay a signed-out address gets photo placeholders; past memberMbPerDay so does that member, and nobody else", async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id);
  recordVisitorBytes({ address: LOCAL, bytes: (L().previewMbPerDay + 0.1) * MB });
  const anonPhoto = await fetch(`${server.base}/uploads/${recipe.main_image}`);
  assert.match(anonPhoto.headers.get("content-type"), /image\/svg\+xml/, "signed-out: placeholder");
  assert.equal((await client().get(`/recipes/${recipe.recipe_id}`)).status, 200, "the page itself still works");

  const member = await createUser();
  const m = client();
  await m.login(member);
  const photoAs = who => fetch(`${server.base}/uploads/${recipe.main_image}`, { headers: { Cookie: who.cookieHeader(), "User-Agent": who.userAgent } });
  assert.equal((await photoAs(m)).status, 404, "the member's own share is separate (the stand-in photo has no row, so 404 means it was looked up)");
  recordVisitorBytes({ userId: member.user_id, address: LOCAL, bytes: (L().memberMbPerDay + 0.1) * MB });
  assert.match((await photoAs(m)).headers.get("content-type"), /image\/svg\+xml/, "member over their share: placeholder");
  const other = await createUser();
  const o = client();
  await o.login(other);
  assert.equal((await photoAs(o)).status, 404, "another member is unaffected");
});

test("VL-10 near the end of the day's data, a made-up cookie or a signed-out session no longer gets the members' share; a signed-in member carries on", async () => {
  const member = await createUser();
  const m = client();
  await m.login(member);
  // A real signed-out session: the password was right, the code not yet given.
  const half = await createUser();
  const form = client();
  await form.get("/login");
  await form.post("/login", { _csrf: form.csrf(), email: half.email, password: half.password });
  assert.ok(form.cookies.get("foodblog.sid"), "a real session cookie");
  recordSent("203.0.113.9", Math.ceil(config.limits.outMbPerDay * config.limits.outSignedOutPct / 100) * MB);
  const forged = await fetch(`${server.base}/browse`, { headers: { Cookie: "foodblog.sid=s%3Aabc.def", "User-Agent": "x" } });
  assert.equal(forged.status, 503, "a forged cookie is no cookie");
  const anonSession = await form.get("/browse");
  assert.equal(anonSession.status, 503, "a real but signed-out session is refused once the session is read");
  assert.match(anonSession.text, /signed-in members only/);
  assert.equal((await form.get("/login")).status, 200, "signing in stays open");
  assert.equal((await m.get("/browse")).status, 200, "the member carries on");
});

test("VL-11 hourly and daily browsing counters survive a restart (saved with the other long-window limits)", async () => {
  const c = client();
  for (let i = 0; i < 4; i++) await c.get("/browse");
  memberPagesDay.hit("some-member");
  await saveQuotaState();
  resetVisitors();
  forgetLimiterRestore();
  await loadQuotaState();
  assert.equal(previewPagesHour.used(LOCAL), 4);
  assert.equal(previewPagesDay.used(LOCAL), 4);
  assert.equal(memberPagesDay.used("some-member"), 1);
});

test("VL-12 signing out takes the session off the members' list straight away", async () => {
  const member = await createUser();
  const c = client();
  await c.login(member);
  const sid = decodeURIComponent(c.cookies.get("foodblog.sid")).slice(2).split(".")[0];
  const { memberForSession } = await import("../../utils/visitors.js");
  assert.ok(memberForSession(sid), "known while signed in");
  await c.get("/");
  const token = c.csrf();
  await c.post("/logout", { _csrf: token });
  assert.equal(memberForSession(sid), null, "forgotten on sign-out");
});

test("VL-13 one account holds at most maxSessionsPerUser signed-in sessions: a new sign-in signs out the oldest, never the new one", async () => {
  config.limits.maxSessionsPerUser = 3; // lowest allowed (real: 10)
  const member = await createUser();
  const laptop = client();
  await laptop.login(member);
  // Two older sign-ins elsewhere (rows as express-session stores them).
  for (const [sid, hoursLeft] of [["old-phone", 1], ["old-tablet", 2]]) {
    await db.query(`INSERT INTO "session" (sid, sess, expire) VALUES ($1, $2, NOW() + make_interval(hours => $3))`,
      [sid, JSON.stringify({ cookie: {}, userId: member.user_id }), hoursLeft]);
  }
  const phone = client();
  await phone.login(member);
  const { rows } = await db.query(`SELECT sid FROM "session" WHERE sess->>'userId' = $1`, [member.user_id]);
  assert.equal(rows.length, 3, "three sessions kept");
  assert.ok(!rows.some(r => r.sid === "old-phone"), "the one closest to expiring (the oldest) was signed out");
  assert.ok(rows.some(r => r.sid === "old-tablet"));
  assert.equal((await phone.get("/account")).status, 200, "the new sign-in works");
  assert.equal((await laptop.get("/account")).status, 200, "the recent one too");
  const other = await createUser();
  await client().login(other);
  assert.equal((await db.query(`SELECT 1 FROM "session" WHERE sess->>'userId' = $1`, [member.user_id])).rows.length, 3, "another account's sign-in doesn't touch this one's sessions");
});

test("VL-14 after the preview, sign-up, reset, about, privacy, terms and unknown pages stay open but share their own count (previewOtherPagesPerHour); sign-in is never refused by it", async () => {
  config.limits.previewOtherPagesPerHour = 12; // the real 20 needs more requests; the same code path
  const c = client();
  for (let i = 0; i < L().previewPagesPerHour; i++) await c.get("/browse");
  assert.equal((await c.get("/")).status, 429, "the preview is used up");
  const pages = ["/signup", "/forgot-password", "/about", "/privacy", "/terms", "/no-such-page"];
  const codes = [];
  for (let i = 0; i < L().previewOtherPagesPerHour; i++) codes.push((await c.get(pages[i % pages.length])).status);
  assert.deepEqual([...new Set(codes)].sort(), [200, 404], `each opens normally until the count is reached: ${codes}`);
  const refused = await c.get("/privacy");
  assert.equal(refused.status, 429);
  assert.match(refused.text, /You can still sign in/);
  assert.match(refused.text, /href="\/login"/);
  assert.doesNotMatch(refused.text, /href="\/signup"/, "doesn't offer a page it would refuse");
  assert.ok(Number(refused.headers.get("retry-after")) > 0);
  assert.equal((await c.get("/no-such-page")).status, 429, "unknown pages are counted too (bots probing paths)");
  for (let i = 0; i < 5; i++) assert.equal((await c.get("/login")).status, 200, "sign-in stays open");
  // Members never use this count.
  const member = client();
  await member.login(await createUser());
  assert.equal((await member.get("/privacy")).status, 200);
});

test("VL-15 the day count (previewOtherPagesPerDay) takes over once the hour count is moved on", async () => {
  config.limits.previewOtherPagesPerHour = 10;
  config.limits.previewOtherPagesPerDay = 15;
  const c = client();
  for (let i = 0; i < 10; i++) assert.equal((await c.get("/terms")).status, 200);
  assert.equal((await c.get("/terms")).status, 429);
  const { previewOtherHour } = await import("../../utils/visitors.js");
  previewOtherHour.hits.clear(); // an hour later
  for (let i = 0; i < 5; i++) assert.equal((await c.get("/terms")).status, 200);
  const dayRefusal = await c.get("/terms");
  assert.equal(dayRefusal.status, 429, "the day count is reached");
  assert.ok(Number(dayRefusal.headers.get("retry-after")) > 3600, "comes back at the end of the day window");
});

test("VL-16 a signed-out address past previewStopMbPerDay gets nothing at all until midnight UTC: pages, sign-in, styles, scripts; members at the same address are not affected", async () => {
  const user = await createUser();
  const member = client();
  await member.login(user); // signed in before the address is stopped
  // Bring the address to a few KB under the stop (its sign-in above already counted).
  const { visitorBytesToday } = await import("../../utils/visitors.js");
  recordVisitorBytes({ address: LOCAL, bytes: L().previewStopMbPerDay * MB - visitorBytesToday({ address: LOCAL }) - 1000 });
  const c = client();
  const under = await c.get("/login");
  assert.equal(under.status, 200, `just under the stop: still open (${under.text.slice(0, 120)})`);
  // The first refusal says why in a few bytes; after that, for a while, the
  // connection is just closed (nothing sent at all).
  const first = await c.get("/login");
  assert.equal(first.status, 429, "sign-in refused");
  assert.match(first.text, /returns at midnight UTC/);
  assert.ok(first.text.length < 200, "the refusal is a few bytes, not a page");
  for (const path of ["/login", "/signup", "/terms", "/styles/main.css", "/js/site.js", "/browse"]) {
    await assert.rejects(c.get(path), /fetch failed/, `${path}: nothing sent`);
  }
  assert.equal((await member.get("/browse")).status, 200, "a member at the same address carries on");
});
