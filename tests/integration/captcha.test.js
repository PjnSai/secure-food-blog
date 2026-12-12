// The browser check and the signed-out form cookie through the real app and
// database (utils/captcha.js, middleware/csrf.js, routes/auth.js). These send
// the forms as a script would: with no answer, a wrong one, a reused one, or
// one solved for someone else.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, Client } from "./helpers.js";
import { outbox } from "../../utils/mailer.js";
import { resetAuditCap } from "../../utils/audit.js";
import { turnstile, setTurnstileVerifier, solvePuzzle } from "../../utils/captcha.js";
import { failedSignInsSitewide } from "../../routes/auth.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
let since = new Date();
beforeEach(async () => { await resetDb(); resetAuditCap(); outbox.length = 0; since = new Date(); });

const client = () => new Client(server.base);
const PASSWORD = "purple tomato river cloud";
const users = async () => (await db.query("SELECT COUNT(*)::int AS n FROM users")).rows[0].n;
const failures = async () => (await db.query(
  "SELECT details->>'form' AS form, details->>'reason' AS reason FROM audit_log WHERE action = 'captcha.failed' AND created_at >= $1 ORDER BY created_at", [since],
)).rows.map(r => `${r.form}:${r.reason}`);
const signupForm = (c, extra = {}) => ({
  _csrf: c.csrf(), firstName: "Nia", lastName: "Cook", email: "nia.cook@example.test",
  password: PASSWORD, passwordConfirm: PASSWORD, agree: "on", ...extra,
});

test("CP-04 sign-in without the browser check's answer is refused before the password is checked (no hash, no failed-sign-in count)", async () => {
  const user = await createUser();
  const c = client();
  await c.get("/login");
  const res = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: "wrong password here", _pow: "" });
  assert.equal(res.status, 400);
  assert.match(res.text, /security check/);
  const { rows: [row] } = await db.query("SELECT failed_attempts FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(row.failed_attempts, 0, "the password was never looked at");
  const right = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  assert.equal(right.status, 303, "with the answer from the page shown again, sign-in works");
  assert.deepEqual(await failures(), ["login:missing"]);
});

test("CP-05 sign-up and forgot password without a valid answer make no account and send no email", async () => {
  const c = client();
  await c.get("/signup");
  const res = await c.post("/signup", signupForm(c, { _pow: "" }));
  assert.equal(res.status, 400);
  assert.equal(await users(), 0);
  const user = await createUser();
  await c.get("/forgot-password");
  const reset = await c.post("/forgot-password", { _csrf: c.csrf(), email: user.email, _pow: "nonsense" });
  assert.equal(reset.status, 400);
  await new Promise(r => setTimeout(r, 200));
  assert.equal(outbox.length, 0, "no email");
  assert.deepEqual(await failures(), ["signup:missing", "reset:malformed"]);
});

test("CP-06 an answer works once, and only for the visitor whose page it came from", async () => {
  const a = client();
  await a.get("/signup");
  const answer = a.puzzleAnswer();
  const b = client();
  await b.get("/signup");
  assert.equal((await b.post("/signup", signupForm(b, { _pow: answer }))).status, 400, "someone else's answer");
  assert.equal((await a.post("/signup", signupForm(a, { _pow: answer }))).status, 200, "the visitor's own answer");
  await a.get("/signup");
  assert.equal((await a.post("/signup", signupForm(a, { _pow: answer, email: "second@example.test" }))).status, 400, "the same answer again");
  assert.equal(await users(), 1);
  assert.deepEqual(await failures(), ["signup:forged", "signup:reused"]);
});

test("CP-07 with Turnstile set up, sign-up and forgot password also need its token (checked with Cloudflare, failing closed); sign-in never does", async () => {
  const calls = [];
  let reply = { success: true, action: "signup" };
  setTurnstileVerifier(async body => { calls.push(body.response); if (reply instanceof Error) throw reply; return reply; });
  Object.assign(turnstile, { enabled: true, siteKey: "1x00000000000000000000AA" }); // Cloudflare's public test key
  try {
    const c = client();
    const page = await c.get("/signup");
    assert.match(page.text, /class="cf-turnstile"/);
    assert.equal((await c.post("/signup", signupForm(c))).status, 400, "no token");
    reply = { success: false };
    assert.equal((await c.post("/signup", signupForm(c, { "cf-turnstile-response": "bad" }))).status, 400, "token refused");
    reply = new Error("network down");
    assert.equal((await c.post("/signup", signupForm(c, { "cf-turnstile-response": "tok" }))).status, 400, "Cloudflare unreachable");
    reply = { success: true, action: "reset" };
    assert.equal((await c.post("/signup", signupForm(c, { "cf-turnstile-response": "tok" }))).status, 400, "a token made for another form");
    reply = { success: true, action: "signup" };
    assert.equal((await c.post("/signup", signupForm(c, { "cf-turnstile-response": "tok" }))).status, 200);
    assert.equal(await users(), 1);
    const user = await createUser();
    const login = client();
    const loginPage = await login.get("/login");
    assert.doesNotMatch(loginPage.text, /cf-turnstile/);
    const before = calls.length;
    assert.equal((await login.post("/login", { _csrf: login.csrf(), email: user.email, password: user.password })).status, 303);
    assert.equal(calls.length, before, "sign-in doesn't ask Cloudflare");
  } finally {
    Object.assign(turnstile, { enabled: false, siteKey: "" });
  }
});

test("CP-09 while many sign-ins are failing site-wide (an attack), sign-in asks for Turnstile too, if it's set up", async () => {
  let reply = { success: true, action: "login" };
  setTurnstileVerifier(async () => reply);
  Object.assign(turnstile, { enabled: true, siteKey: "1x00000000000000000000AA" });
  const user = await createUser();
  try {
    for (let i = 0; i <= failedSignInsSitewide.max; i++) failedSignInsSitewide.hit("all");
    const c = client();
    const page = await c.get("/login");
    assert.match(page.text, /class="cf-turnstile"[^>]*data-action="login"/);
    assert.equal((await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password })).status, 400, "no Turnstile token");
    reply = { success: false };
    assert.equal((await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password, "cf-turnstile-response": "x" })).status, 400);
    reply = { success: true, action: "login" };
    assert.equal((await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password, "cf-turnstile-response": "x" })).status, 303);
  } finally {
    Object.assign(turnstile, { enabled: false, siteKey: "" });
    failedSignInsSitewide.hits.clear();
  }
  const calm = client();
  assert.doesNotMatch((await calm.get("/login")).text, /cf-turnstile/, "on an ordinary day sign-in has no Turnstile");
});

test("FC-01 a signed-out form token only works with the form cookie it was made for; a form without either is refused", async () => {
  const user = await createUser();
  const a = client();
  await a.get("/login");
  const b = client();
  await b.get("/login");
  const tokenA = a.csrf();
  const stolen = await b.post("/login", { _csrf: tokenA, email: user.email, password: user.password });
  assert.equal(stolen.status, 403, "visitor A's token with visitor B's cookie");
  const noCookie = client();
  noCookie.lastHtml = a.lastHtml;
  noCookie.lastPuzzle = null;
  assert.equal((await noCookie.post("/login", { _csrf: tokenA, email: user.email, password: user.password, _pow: "" })).status, 403, "no form cookie");
  const forged = client();
  forged.cookies.set("sfb.form", "x".repeat(43));
  assert.equal((await forged.post("/login", { _csrf: tokenA, email: user.email, password: user.password, _pow: "" })).status, 403, "a made-up cookie");
  assert.equal((await a.post("/login", { _csrf: tokenA, email: user.email, password: user.password })).status, 303, "the right pair works");
});

test("FC-02 opening the sign-in page creates no session; a session starts only when the password is right, and solving the puzzle for nothing stores nothing", async () => {
  const user = await createUser();
  const sessions = async () => (await db.query(`SELECT COUNT(*)::int AS n FROM "session"`)).rows[0].n;
  const c = client();
  await c.get("/login");
  await c.post("/login", { _csrf: c.csrf(), email: "nobody@example.test", password: "whatever password" });
  assert.equal(await sessions(), 0, "a wrong sign-in stores nothing");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  assert.equal(await sessions(), 1, "the code step has a session");
});

test("FC-03 the page shown again after a mistake carries a fresh, solvable puzzle", async () => {
  const c = client();
  await c.get("/login");
  const first = c.lastPuzzle;
  const wrong = await c.post("/login", { _csrf: c.csrf(), email: "x@example.test", password: "whatever password" });
  const again = wrong.text.match(/data-pow="([^"]+)"/)[1];
  assert.notEqual(again, first);
  assert.ok(solvePuzzle(again));
});
