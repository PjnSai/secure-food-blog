// Accounts under a week old, through the real app with rate limiting ON
// (utils/visitors.js, utils/outboundBudget.js, middleware/visitorLimits.js).
// A new account gets newAccountPct of a member's page, photo, search and data
// allowances, and all new accounts together share only outNewMembersPct of
// the day's data, so accounts made in bulk by a script are worth little.
// Test members are established (30 days old) by default (helpers.createUser);
// these tests make some new on purpose. A limit is lowered only where the real
// value would need hundreds of requests, and a comment says so.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";
import { limits } from "../../middleware/rateLimit.js";
import { config } from "../../config.js";
import { clearPageCache } from "../../middleware/pageCache.js";
import { resetAnonymousBudget } from "../../utils/anonymousBudget.js";
import { resetAuditCap } from "../../utils/audit.js";
import { resetOutboundBudget } from "../../utils/outboundBudget.js";
import { resetVisitors, recordVisitorBytes, newMemberBytesToday } from "../../utils/visitors.js";
import { resetPace } from "../../utils/monthlyPace.js";
import { outbox } from "../../utils/mailer.js";

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
const savedLimits = { ...config.limits };
beforeEach(async () => {
  await resetDb();
  for (const middleware of Object.values(limits)) middleware.limiter.hits.clear();
  resetVisitors(); resetAnonymousBudget(); clearPageCache(); resetAuditCap(); resetOutboundBudget();
  config.limits.carryMaxDays = 1; // one day's data share on its own
  resetPace();
  outbox.length = 0;
});
afterEach(() => { Object.assign(config.limits, savedLimits); });

const client = () => new Client(server.base);
const L = () => config.limits;
const MB = 1024 * 1024;
const PHOTO = "11111111-1111-4111-8111-111111111111.jpg";

// Pages opened until the first refusal (a cap of 200 so a missing limit ends the loop).
async function pagesUntilRefused(c, path = "/browse") {
  let ok = 0;
  while (ok < 200) {
    const res = await c.get(path);
    if (res.status !== 200) return { ok, res };
    ok += 1;
  }
  return { ok, res: null };
}

// Signs in, then starts the allowances from zero (the sign-in itself uses a page).
async function signedIn(user) {
  const c = client();
  await c.login(user);
  resetVisitors();
  return c;
}

test("NA-01 a new account gets half the hourly page allowance, an established one all of it, with a reason shown to the new one", async () => {
  config.limits.memberPagesPerHour = 60; // lowest allowed (real: 120)
  config.limits.memberPagesPerMin = 1000; // so the per-minute limit isn't what refuses
  config.limits.rateGlobalPerMin = 600;   // nor the per-address limit
  const fresh = await signedIn(await createUser({ ageDays: 2 }));
  const first = await pagesUntilRefused(fresh);
  assert.equal(first.ok, 30, "60 x 50% = 30 pages an hour");
  assert.equal(first.res.status, 429);
  assert.match(first.res.text, /Accounts under a week old have smaller allowances/);

  const old = await signedIn(await createUser({ ageDays: 30 }));
  const second = await pagesUntilRefused(old);
  assert.equal(second.ok, 60, "an established member gets the whole 60");
  assert.doesNotMatch(second.res.text, /smaller allowances/);
});

test("NA-02 an account counts as new for exactly newAccountDays: day 6 is new, day 8 is not", async () => {
  config.limits.memberPagesPerHour = 60; // lowest allowed (real: 120)
  config.limits.memberPagesPerMin = 1000;
  config.limits.rateGlobalPerMin = 600;
  assert.equal(L().newAccountDays, 7);
  assert.equal((await pagesUntilRefused(await signedIn(await createUser({ ageDays: 6 })))).ok, 30, "6 days old: new");
  assert.equal((await pagesUntilRefused(await signedIn(await createUser({ ageDays: 8 })))).ok, 60, "8 days old: established");
  config.limits.newAccountDays = 10;
  assert.equal((await pagesUntilRefused(await signedIn(await createUser({ ageDays: 8 })))).ok, 30, "the admin setting moves the line");
});

test("NA-03 an admin is never new, even on the day the account was made", async () => {
  config.limits.memberPagesPerHour = 60;
  config.limits.memberPagesPerMin = 1000;
  config.limits.rateGlobalPerMin = 600;
  const admin = await signedIn(await createUser({ role: "admin", ageDays: 0 }));
  for (let i = 0; i < 70; i++) assert.equal((await admin.get("/browse")).status, 200, `admin page ${i + 1}`);
});

test("NA-04 photos: a new account gets half the hourly photo allowance, an established one all of it", async () => {
  config.limits.memberPhotosPerHour = 100; // lowest allowed (real: 400)
  config.limits.ratePhotosPerMin = 600;
  const photosUntilRefused = async who => {
    let ok = 0;
    while (ok < 300) {
      const res = await fetch(`${server.base}/uploads/${PHOTO}`, { headers: { Cookie: who.cookieHeader(), "User-Agent": who.userAgent } });
      if (res.status === 429) return ok;
      assert.equal(res.status, 404, "counted whether or not the photo exists");
      ok += 1;
    }
    return ok;
  };
  const fresh = await signedIn(await createUser({ ageDays: 1 }));
  await fresh.get("/browse"); // remembered as a member (and as new)
  assert.equal(await photosUntilRefused(fresh), 50);
  const old = await signedIn(await createUser({ ageDays: 40 }));
  await old.get("/browse");
  assert.equal(await photosUntilRefused(old), 100);
});

test("NA-05 searches: a new account gets half the hourly searches, and is told its own number", async () => {
  config.limits.memberSearchesPerHour = 10; // lowest allowed (real: 20)
  config.limits.rateSearchPerMin = 60;
  config.limits.rateSearchSitePerMin = 600;
  config.limits.memberPagesPerMin = 1000;
  config.limits.rateGlobalPerMin = 600;
  const fresh = await signedIn(await createUser({ ageDays: 1 }));
  let ok = 0;
  let refused = null;
  for (let i = 0; i < 30 && !refused; i++) {
    const res = await fresh.get(`/browse?q=soup${i}`);
    if (res.status === 429) refused = res; else ok += 1;
  }
  assert.equal(ok, 5, "10 x 50% = 5 searches");
  assert.match(refused.text, /You can run 5 searches an hour while your account is new/);
  const old = await signedIn(await createUser({ ageDays: 40 }));
  ok = 0;
  for (let i = 0; i < 30; i++) {
    const res = await old.get(`/browse?q=pie${i}`);
    if (res.status === 429) break;
    ok += 1;
  }
  assert.equal(ok, 10);
});

test("NA-06 daily data: a new account's photos become placeholders at half the data an established member gets", async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id);
  const photoAs = who => fetch(`${server.base}/uploads/${recipe.main_image}`, { headers: { Cookie: who.cookieHeader(), "User-Agent": who.userAgent } });
  const freshUser = await createUser({ ageDays: 1 });
  const oldUser = await createUser({ ageDays: 40 });
  const fresh = await signedIn(freshUser);
  const old = await signedIn(oldUser);
  await fresh.get("/browse"); await old.get("/browse");
  const half = L().memberMbPerDay * L().newAccountPct / 100; // 2 MB of a 4 MB share
  recordVisitorBytes({ userId: freshUser.user_id, address: "127.0.0.1", bytes: (half + 0.1) * MB, isNew: true });
  recordVisitorBytes({ userId: oldUser.user_id, address: "127.0.0.1", bytes: (half + 0.1) * MB });
  assert.match((await photoAs(fresh)).headers.get("content-type"), /image\/svg\+xml/, "new account over its half share: placeholder");
  assert.equal((await photoAs(old)).status, 404, "an established member with the same data used is still within their share (the stand-in photo has no row, so 404 means it was looked up)");
});

test("NA-07 real traffic of a new account is added to the shared new-account count; an established member's is not", async () => {
  const fresh = await signedIn(await createUser({ ageDays: 1 }));
  await fresh.get("/browse");
  const before = newMemberBytesToday();
  const res = await fresh.get("/browse");
  assert.equal(res.status, 200);
  await new Promise(r => setTimeout(r, 100));
  assert.ok(newMemberBytesToday() > before, "the page's bytes were added");
  const old = await signedIn(await createUser({ ageDays: 40 }));
  await old.get("/browse");
  const mid = newMemberBytesToday();
  await old.get("/browse");
  await new Promise(r => setTimeout(r, 100));
  assert.equal(newMemberBytesToday(), mid, "an established member's pages are not counted");
});

test("NA-08 once all new accounts together have used outNewMembersPct of the day, new accounts rest; established members, admins, signed-out visitors and sign-out are unaffected; admins are told", async () => {
  const freshUser = await createUser({ ageDays: 1 });
  const fresh = await signedIn(freshUser);
  const other = await signedIn(await createUser({ ageDays: 3 }));
  const old = await signedIn(await createUser({ ageDays: 40 }));
  const admin = await signedIn(await createUser({ role: "admin", ageDays: 0 }));
  for (const who of [fresh, other, old, admin]) await who.get("/browse"); // each is now known as signed in
  // After one explained refusal an address gets its connection dropped
  // instead (outboundBudget shouldExplain: refusals must not cost bandwidth),
  // so "refused" below means a 503 or a dropped connection.
  const refused = async (c, path) => { try { return (await c.get(path)).status === 503; } catch { return true; } };
  const share = L().outMbPerDay * L().outNewMembersPct / 100; // 30 MB of 150 MB
  recordVisitorBytes({ userId: freshUser.user_id, address: "203.0.113.5", bytes: (share - 1) * MB, isNew: true });
  assert.equal((await fresh.get("/browse")).status, 200, "just under the share");
  recordVisitorBytes({ userId: freshUser.user_id, address: "203.0.113.5", bytes: 2 * MB, isNew: true });
  const resting = await fresh.get("/browse");
  assert.equal(resting.status, 503);
  assert.match(resting.text, /New accounts have used their share of the site's free data for today/);
  assert.equal(resting.headers.get("retry-after") > 0, true);
  assert.equal(await refused(fresh, "/recipes/new"), true, "any page");
  assert.equal(await refused(other, "/browse"), true, "every new account shares the same count");

  assert.equal((await old.get("/browse")).status, 200, "an established member carries on");
  assert.equal((await admin.get("/browse")).status, 200, "an admin carries on");
  assert.equal((await client().get("/browse")).status, 200, "a signed-out visitor is not affected (they have their own share)");
  assert.equal(await refused(fresh, "/login"), false, "the sign-in pages stay open, so a new account can still sign out or sign in");

  await new Promise(r => setTimeout(r, 300));
  assert.ok(outbox.some(m => /New accounts used their share of today's data/.test(m.subject)), "admins are emailed once");
});

test("NA-09 turning the share up (outNewMembersPct 100) means new accounts are held only by the site-wide stages", async () => {
  const freshUser = await createUser({ ageDays: 1 });
  const fresh = await signedIn(freshUser);
  await fresh.get("/browse");
  config.limits.outNewMembersPct = 100;
  recordVisitorBytes({ userId: freshUser.user_id, address: "203.0.113.5", bytes: 60 * MB, isNew: true });
  assert.equal((await fresh.get("/browse")).status, 200);
});
