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

process.env.RATE_LIMIT = ""; // limits on for this whole file (it runs in its own process)

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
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
  const c = client();
  const codes = await statuses(L.rateSearchPerMin + 1, i => c.get(`/browse?q=soup${i}`).then(r => r.status));
  allowedThenRefused(codes, L.rateSearchPerMin);
  assert.equal((await c.get("/browse")).status, 200);
});

test("RT-06 new anonymous sessions per address (each costs a database row)", async () => {
  const codes = await statuses(L.rateNewSession10Min + 1, () => client().get("/login").then(r => r.status));
  allowedThenRefused(codes, L.rateNewSession10Min);
  assert.equal((await db.query(`SELECT COUNT(*)::int AS n FROM "session"`)).rows[0].n, L.rateNewSession10Min, "no row for the refused visitor");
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
    return f;
  };
  const codes = await statuses(L.rateUploadPerHour + 1, i => c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: form(i) }).then(r => r.status));
  allowedThenRefused(codes, L.rateUploadPerHour);
});

test("RT-09 photo requests per address get a plain 429 (no page is rendered)", async () => {
  const name = "00000000-0000-4000-8000-000000000000.png";
  const codes = await statuses(L.ratePhotosPerMin + 1, () => fetch(`${server.base}/uploads/${name}`).then(r => r.status));
  allowedThenRefused(codes, L.ratePhotosPerMin);
  const res = await fetch(`${server.base}/uploads/${name}`);
  assert.match(res.headers.get("content-type"), /text\/plain/);
});

test("RT-10 a flood is logged once per limiter and window, not once per request", async () => {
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
