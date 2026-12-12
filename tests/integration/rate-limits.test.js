// Rate limiting ON, through the real routes. tests/unit/limiters.test.js
// proves each limiter counts correctly; this file proves every route that
// needs a limit is actually wired to one, using the deployed (free-tier)
// values. Every test starts with all counters at zero.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client } from "./helpers.js";
import { limits } from "../../middleware/rateLimit.js";
import { config } from "../../config.js";
import { resetAuditCap } from "../../utils/audit.js";

import { resetVisitors } from "../../utils/visitors.js";

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

const { previewSearchesPerHour, previewPagesPerHour, previewPagesPerDay } = config.limits;
const defaultPreview = { previewSearchesPerHour, previewPagesPerHour, previewPagesPerDay };
let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
  Object.assign(config.limits, defaultPreview);
  resetVisitors(); // browsing allowances start at zero too (they have their own tests in visitors.test.js)
  await resetDb();
  for (const middleware of Object.values(limits)) middleware.limiter.hits.clear();
  resetAuditCap();
});

const client = () => new Client(server.base);
const L = config.limits;

// Sends `count` requests and returns their status codes.
async function statuses(count, send) {
  const out = [];
  for (let i = 0; i < count; i++) out.push(await send(i));
  return out;
}
const allowedThenRefused = (codes, allowed) => {
  assert.ok(codes.slice(0, allowed).every(s => s !== 429), `first ${allowed} allowed: ${codes.slice(0, allowed)}`);
  assert.equal(codes[allowed], 429, `request ${allowed + 1} refused`);
};

test("RT-01 sign-in attempts per address", async () => {
  const c = client();
  await c.get("/login");
  const token = c.csrf();
  const codes = await statuses(L.rateLoginPer15Min + 1, () => c.post("/login", { _csrf: token, email: "a@example.test", password: "wrong password" }).then(r => r.status));
  allowedThenRefused(codes, L.rateLoginPer15Min);
});

test("RT-02 code entry per address", async () => {
  const c = client();
  await c.get("/login");
  const token = c.csrf();
  const codes = await statuses(L.rateCodePer15Min + 1, () => c.post("/login/verify", { _csrf: token, code: "000000" }).then(r => r.status));
  allowedThenRefused(codes, L.rateCodePer15Min);
});

test("RT-03 sign-ups per address, and the refusal tells the person when to try again", async () => {
  const c = client();
  await c.get("/signup");
  const token = c.csrf();
  let last;
  const codes = await statuses(L.rateSignupPerHour + 1, async i => {
    last = await c.post("/signup", { _csrf: token, firstName: "Ann", lastName: "Lee", email: `rt03-${i}@example.test`, password: "short", passwordConfirm: "short" });
    return last.status;
  });
  allowedThenRefused(codes, L.rateSignupPerHour);
  assert.ok(Number(last.headers.get("retry-after")) > 0);
  assert.match(last.text, /Please wait \d+ seconds/);
});

test("RT-04 password-reset requests per address", async () => {
  const c = client();
  await c.get("/forgot-password");
  const token = c.csrf();
  const codes = await statuses(L.rateResetPerHour + 1, i => c.post("/forgot-password", { _csrf: token, email: `rt04-${i}@example.test` }).then(r => r.status));
  allowedThenRefused(codes, L.rateResetPerHour);
});

test("RT-05 searches per address; browsing without a search isn't counted", async () => {
  // The signed-out preview (VL-01, VL-08) allows few pages and searches an hour. They are
  // raised to their highest allowed values here so the per-minute search limit is what
  // this test proves. beforeEach puts them back.
  Object.assign(L, { previewSearchesPerHour: 60, previewPagesPerHour: 60, previewPagesPerDay: 300 });
  const c = client();
  const codes = await statuses(L.rateSearchPerMin + 1, i => c.get(`/browse?q=soup${i}`).then(r => r.status));
  allowedThenRefused(codes, L.rateSearchPerMin);
  assert.equal((await c.get("/browse")).status, 200);
});

test("RT-06 signed-out forms cost no database row, however many visitors open them (nothing for bots to fill or use up)", async () => {
  // Old design: each visitor with a form got a session row, capped per address
  // and for the whole site, so a bot could use up the site-wide cap and stop
  // real people opening the sign-in page. Now forms use a signed form cookie.
  const pages = ["/login", "/signup", "/forgot-password"];
  const codes = await statuses(30, i => client().get(pages[i % 3]).then(r => r.status));
  assert.deepEqual([...new Set(codes)], [200], "every visitor gets the form");
  assert.equal((await db.query(`SELECT COUNT(*)::int AS n FROM "session"`)).rows[0].n, 0, "no session rows");
});

test("RT-07 writes (follow, comment, report...) per account", async () => {
  const user = await createUser();
  const cook = await createUser();
  const c = client();
  await c.login(user);
  await c.get(`/u/${cook.handle}`);
  const token = c.csrf();
  const codes = await statuses(L.rateWritePer10Min + 1, i => c.post(`/u/${cook.handle}/${i % 2 ? "unfollow" : "follow"}`, { _csrf: token }).then(r => r.status));
  allowedThenRefused(codes, L.rateWritePer10Min);
});

const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d49444154789c636000010000050001a5f645400000000049454e44ae426082", "hex");

test("RT-08 recipe saves with photos per account", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  await c.get(`/recipes/${recipe.recipe_id}/edit`);
  const token = c.csrf();
  const form = i => {
    const f = new FormData();
    for (const [k, v] of Object.entries({ _csrf: token, title: `Edit ${i}`, description: "A description long enough.", ingredients: "1 egg", steps: "Cook.", prep_time: "1", cook_time: "1", servings: "1" })) f.append(k, v);
    f.append("main_image", new Blob([PNG], { type: "image/png" }), `photo${i}.png`);
    return f;
  };
  const codes = await statuses(L.rateUploadPerHour + 1, i => c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: form(i) }).then(r => r.status));
  allowedThenRefused(codes, L.rateUploadPerHour);
});

test("RT-15 edits that send no photo (fixing a typo) don't use the hourly photo allowance", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  await c.get(`/recipes/${recipe.recipe_id}/edit`);
  const token = c.csrf();
  const form = i => {
    const f = new FormData();
    for (const [k, v] of Object.entries({ _csrf: token, title: `Typo fix ${i}`, description: "A description long enough.", ingredients: "1 egg", steps: "Cook.", prep_time: "1", cook_time: "1", servings: "1" })) f.append(k, v);
    return f;
  };
  const codes = await statuses(L.rateUploadPerHour + 3, i => c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: form(i) }).then(r => r.status));
  assert.ok(codes.every(s => s === 303), `every text-only edit saved: ${codes}`);
  const { rows: [r] } = await db.query("SELECT title FROM recipes WHERE recipe_id = $1", [recipe.recipe_id]);
  assert.equal(r.title, `Typo fix ${L.rateUploadPerHour + 2}`);
});

test("RT-16 correct sign-ins from one shared address aren't counted; wrong passwords still are", async () => {
  const users = [];
  for (let i = 0; i < L.rateLoginPer15Min + 2; i++) users.push(await createUser());
  // Many people behind one address (a university, a phone network) signing
  // in correctly, each in their own browser.
  for (const user of users) {
    const person = client();
    await person.get("/login");
    const res = await person.post("/login", { _csrf: person.csrf(), email: user.email, password: user.password });
    assert.equal(res.status, 303, "correct password step goes through");
  }
  const c = client();
  await c.get("/login");
  const token = c.csrf();
  // A refused password shows the form again with a new puzzle, which the
  // next try uses (helpers.js), as a browser would.
  const wrong = await statuses(L.rateLoginPer15Min + 1, () => c.post("/login", { _csrf: token, email: users[0].email, password: "wrong password" }).then(r => r.status));
  allowedThenRefused(wrong, L.rateLoginPer15Min);
});

test("RT-09 photo requests per address get a 429 with the small placeholder picture (no page is rendered, no broken image)", async () => {
  const name = "00000000-0000-4000-8000-000000000000.png";
  const codes = await statuses(L.ratePhotosPerMin + 1, () => fetch(`${server.base}/uploads/${name}`).then(r => r.status));
  allowedThenRefused(codes, L.ratePhotosPerMin);
  const res = await fetch(`${server.base}/uploads/${name}`);
  assert.equal(res.status, 429);
  assert.match(res.headers.get("content-type"), /image\/svg\+xml/);
  assert.match(await res.text(), /Photo back soon/);
});

test("RT-10 a flood is logged once per limiter and window, not once per request", async () => {
  // The signed-out preview (VL-01, VL-08) allows few pages and searches an hour. They are
  // raised to their highest allowed values here so the per-minute search limit is what
  // this test proves. beforeEach puts them back.
  Object.assign(L, { previewSearchesPerHour: 60, previewPagesPerHour: 60, previewPagesPerDay: 300 });
  const started = new Date();
  const c = client();
  await statuses(L.rateSearchPerMin + 15, i => c.get(`/browse?q=flood${i}`));
  let n = 0;
  for (let i = 0; i < 40 && n === 0; i++) {
    await new Promise(r => setTimeout(r, 50));
    ({ rows: [{ n }] } = await db.query(
      "SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'rate_limit.hit' AND details->>'limiter' = 'search' AND created_at >= $1", [started],
    ));
  }
  assert.equal(n, 1);
});

// ------------------------------------------------------- route inventory
// RT-01..RT-10 call real routes. These two read the route table itself, so a
// route added later without a limit, or a limiter quietly dropped from a
// route, fails a test even if nobody wrote a request for it.

const { default: app } = await import("../../index.js");

function routeTable() {
  const rows = [];
  const walk = layers => {
    for (const layer of layers) {
      if (layer.route) rows.push({ path: layer.route.path, methods: Object.keys(layer.route.methods), handlers: layer.route.stack.map(s => s.handle) });
      else if (layer.handle?.stack) walk(layer.handle.stack);
    }
  };
  walk(app.router.stack);
  return rows;
}
const appLevel = () => app.router.stack.map(l => l.handle).filter(Boolean);

// Routes that change nothing and need no limit of their own (the site-wide
// limiter still applies to them).
const POST_WITHOUT_OWN_LIMIT = new Set(["/logout"]);

test("RT-11 every state-changing route has its own rate limiter, and only POST is used", () => {
  const rows = routeTable();
  assert.ok(rows.length > 60, "the route table was read");
  const unlimited = [];
  for (const r of rows) {
    const changes = r.methods.filter(m => m !== "get" && m !== "head");
    if (!changes.length) continue;
    assert.deepEqual(changes, ["post"], `${r.path}: state changes must use POST (CSRF and Origin checks are built for it)`);
    if (POST_WITHOUT_OWN_LIMIT.has(r.path)) continue;
    if (!r.handlers.some(h => h.limiter)) unlimited.push(r.path);
  }
  assert.deepEqual(unlimited, [], "these POST routes have no limiter");
});

test("RT-12 every limiter in limits.* is wired in somewhere, and the sign-up path has all four of its limiters", () => {
  const used = new Set();
  for (const handler of [...appLevel(), ...routeTable().flatMap(r => r.handlers)]) {
    if (handler.limiter) used.add(handler.limiter);
  }
  const wrapped = [];
  for (const [name, middleware] of Object.entries(limits)) if (!used.has(middleware.limiter)) wrapped.push(name);
  // Some limiters are reached through a wrapper function (search is chosen at run time);
  // those are proven by their own route test. Only these may be missing here.
  const ALLOWED_VIA_WRAPPER = new Set(["search", "searchSite"]); // RT-05, RT-13
  assert.deepEqual(wrapped.filter(n => !ALLOWED_VIA_WRAPPER.has(n)), [], "limiters defined but never attached to a route");

  const signup = routeTable().find(r => r.path === "/signup" && r.methods.includes("post"));
  const signupLimiters = new Set(signup.handlers.filter(h => h.limiter).map(h => h.limiter));
  for (const name of ["signup", "signupDay", "signupSite", "signupSiteDay"]) {
    assert.ok(signupLimiters.has(limits[name].limiter), `POST /signup uses limits.${name}`);
  }
});

// The site-wide limiters count every address together. A single test address
// would hit its own per-address limit first, so these fill the shared counter
// the way many different addresses would, then use a fresh visitor.
test("RT-13 site-wide search limit refuses a fresh visitor once the whole site has searched too much", async () => {
  for (let i = 0; i < L.rateSearchSitePerMin; i++) assert.equal(limits.searchSite.limiter.hit("search-site:all").allowed, true);
  const res = await client().get("/browse?q=soup");
  assert.equal(res.status, 429, "a visitor who has searched nothing is still refused");
  assert.equal((await client().get("/browse")).status, 200, "browsing without a search still works");
});

test("RT-17 when the site-wide search cap is used up, established members can still search; new accounts can't", async () => {
  for (let i = 0; i < L.rateSearchSitePerMin; i++) limits.searchSite.limiter.hit("search-site:all");
  const member = client();
  await member.login(await createUser());
  assert.equal((await member.get("/browse?q=soup")).status, 200, "an established member's search goes through");
  const newbie = client();
  await newbie.login(await createUser({ ageDays: 1 }));
  assert.equal((await newbie.get("/browse?q=soup")).status, 429, "a new account shares the site-wide cap");
});

test("RT-14 refused sign-ups (bot checks, mistakes) don't use the WHOLE SITE's sign-up allowance; real ones do", async () => {
  const saved = { rateSignupPerHour: L.rateSignupPerHour, rateSignupPerDay: L.rateSignupPerDay };
  Object.assign(L, { rateSignupPerHour: 10, rateSignupPerDay: 10 }); // this test is about the site-wide count
  try { await siteCountTest(); } finally { Object.assign(L, saved); }
});

async function siteCountTest() {
  const before = { hour: limits.signupSite.limiter.used("signup-site:all"), day: limits.signupSiteDay.limiter.used("signup-site-day:all") };
  const c = client();
  await c.get("/signup");
  const good = { firstName: "Ada", lastName: "Cook", password: "purple tomato river cloud", passwordConfirm: "purple tomato river cloud", agree: "on" };
  // No browser-check answer, a filled trap, and an invalid form: none counts.
  await c.post("/signup", { _csrf: c.csrf(), ...good, email: "a@example.test", _pow: "" });
  await c.get("/signup");
  await c.post("/signup", { _csrf: c.csrf(), ...good, email: "b@example.test", website_url: "http://spam.example" });
  await c.get("/signup");
  await c.post("/signup", { _csrf: c.csrf(), ...good, email: "c@example.test", passwordConfirm: "different words here" });
  assert.equal(limits.signupSite.limiter.used("signup-site:all"), before.hour, "hourly site count unchanged");
  assert.equal(limits.signupSiteDay.limiter.used("signup-site-day:all"), before.day, "daily site count unchanged");
  // A genuine sign-up counts once on each.
  await c.get("/signup");
  const ok = await c.post("/signup", { _csrf: c.csrf(), ...good, email: "d@example.test" });
  assert.equal(ok.status, 200);
  assert.equal(limits.signupSite.limiter.used("signup-site:all"), before.hour + 1);
  assert.equal(limits.signupSiteDay.limiter.used("signup-site-day:all"), before.day + 1);
}
