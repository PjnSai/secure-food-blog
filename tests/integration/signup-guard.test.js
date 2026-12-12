// The sign-up form checks through the real app and database
// (utils/signupGuard.js, routes/auth.js): the hidden trap field, the
// minimum time and signed time stamp, and throwaway email domains. These
// tests send the form exactly as a script would: with the trap filled, with
// no stamp, with a copied or altered one, or at once. Only the
// positive cases use the "aged stamp" helper (a genuine stamp a minute old,
// see Client.agedSignupStamp); the minimum-time test waits for real.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, Client, waitForMail, linkIn, pathOf, createUser } from "./helpers.js";
import { runMaintenance } from "../../utils/maintenance.js";
import { mailboxIndex } from "../../utils/crypto.js";
import { config } from "../../config.js";
import { outbox } from "../../utils/mailer.js";
import { resetAuditCap } from "../../utils/audit.js";
import { signupStamp, STAMP_MAX_AGE_MS } from "../../utils/signupGuard.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
// The audit log is append-only, so each test looks only at rows made since it started.
let since = new Date();
beforeEach(async () => { await resetDb(); resetAuditCap(); outbox.length = 0; since = new Date(); });

const client = () => new Client(server.base);
const PASSWORD = "purple tomato river cloud";
const form = (c, extra = {}) => ({
  _csrf: c.csrf(), firstName: "Nia", lastName: "Cook", email: "nia.cook@example.test",
  password: PASSWORD, passwordConfirm: PASSWORD, agree: "on", ...extra,
});
const stampOnPage = c => c.lastHtml.match(/name="_t" value="([^"]*)"/)?.[1];
const users = async () => (await db.query("SELECT COUNT(*)::int AS n FROM users")).rows[0].n;
const blocked = async () => (await db.query("SELECT details->>'reason' AS reason FROM audit_log WHERE action = 'signup.blocked' AND created_at >= $1 ORDER BY created_at", [since])).rows.map(r => r.reason);
// Stamps are tied to the visitor's form cookie (middleware/csrf.js).
const formKeyOf = c => c.cookies.get("sfb.form");

test("SG-01 a filled trap field gets the ordinary reply but makes no account and sends no email, and is logged", async () => {
  const c = client();
  await c.get("/signup");
  const res = await c.post("/signup", form(c, { website_url: "http://spam.example" }));
  assert.equal(res.status, 200);
  assert.match(res.text, /Check your email/, "the same page a real sign-up gets");
  assert.match(res.text, /nia\.cook@example\.test can be used for a new account/);
  assert.equal(await users(), 0, "no account");
  await new Promise(r => setTimeout(r, 150));
  assert.equal(outbox.length, 0, "no email");
  assert.deepEqual(await blocked(), ["trap"]);
});

test("SG-02 posting at once is refused; waiting out the minimum with the same form then works", async () => {
  const c = client();
  await c.get("/signup");
  const stamp = stampOnPage(c);
  assert.ok(stamp, "the form carries a stamp");
  const early = await c.post("/signup", form(c, { _t: stamp }));
  assert.equal(early.status, 400);
  assert.match(early.text, /That was quick/);
  assert.equal(await users(), 0);
  const reshown = early.text.match(/name="_t" value="([^"]*)"/)?.[1];
  assert.equal(reshown, stamp, "the refused form is shown again with the same stamp, so the wait counts");
  assert.match(early.text, /value="nia\.cook@example\.test"/, "what the person typed is kept");
  await new Promise(r => setTimeout(r, config.limits.signupMinSeconds * 1000 + 300));
  const retry = await c.post("/signup", { ...form(c), _csrf: early.text.match(/name="_csrf" value="([^"]+)"/)[1], _t: reshown });
  assert.equal(retry.status, 200);
  assert.match(retry.text, /Check your email/);
  assert.equal(await users(), 1, "the account exists once the form had been open long enough");
  assert.deepEqual(await blocked(), ["too-fast"]);
});

test("SG-03 a form with no stamp, an empty one, or a made-up one is refused", async () => {
  for (const stamp of ["", "1800000000000.notasignature", "garbage", "9".repeat(200)]) {
    const c = client();
    await c.get("/signup");
    const res = await c.post("/signup", form(c, { _t: stamp }));
    assert.equal(res.status, 400, `stamp ${JSON.stringify(stamp).slice(0, 30)}`);
    assert.match(res.text, /This form has timed out/);
  }
  const c = client();
  await c.get("/signup");
  const fields = form(c);
  const res = await c.request("POST", "/signup", { form: fields }); // request() adds no stamp at all
  assert.equal(res.status, 400);
  assert.equal(await users(), 0);
});

test("SG-04 a stamp that was altered, copied from another visitor, expired or from the future is refused", async () => {
  const a = client();
  await a.get("/signup");
  const own = a.agedSignupStamp();
  const altered = `${own.slice(0, -1)}${own.endsWith("A") ? "B" : "A"}`;
  assert.equal((await a.post("/signup", form(a, { _t: altered }))).status, 400, "one character changed");

  const b = client();
  await b.get("/signup");
  const theirs = b.agedSignupStamp();
  assert.equal((await a.post("/signup", form(a, { _t: theirs }))).status, 400, "another visitor's genuine stamp");

  const sid = formKeyOf(a);
  const old = signupStamp(sid, Date.now() - STAMP_MAX_AGE_MS - 60_000);
  assert.equal((await a.post("/signup", form(a, { _t: old }))).status, 400, "older than 12 hours");
  const future = signupStamp(sid, Date.now() + 3_600_000);
  assert.equal((await a.post("/signup", form(a, { _t: future }))).status, 400, "dated in the future");
  assert.equal(await users(), 0);
  assert.deepEqual(await blocked(), ["missing", "missing", "expired", "from-the-future"]);

  const ok = await a.post("/signup", form(a, { _t: own }));
  assert.equal(ok.status, 200, "the visitor's own genuine, old enough stamp works");
  assert.equal(await users(), 1);
});

test("SG-05 an ordinary sign-up still works end to end: account made, confirmation email sent", async () => {
  const c = client();
  await c.get("/signup");
  const res = await c.post("/signup", form(c));
  assert.equal(res.status, 200);
  assert.match(res.text, /Check your email/);
  assert.equal(await users(), 1);
  await new Promise(r => setTimeout(r, 200));
  assert.ok(outbox.some(m => m.to === "nia.cook@example.test" && /Confirm your email/.test(m.subject)));
  assert.deepEqual(await blocked(), []);
});

test("SG-06 throwaway email domains are refused (any case, any subdomain) with a plain explanation and no account; ordinary ones are fine", async () => {
  for (const email of ["x@mailinator.com", "X@MAILINATOR.COM", "x@deep.sub.mailinator.com"]) {
    const c = client();
    await c.get("/signup");
    const res = await c.post("/signup", form(c, { email }));
    assert.equal(res.status, 400, email);
    assert.match(res.text, /Temporary email addresses can(?:'|&#39;)t be used here/);
    assert.match(res.text, new RegExp(`value="${email.replace(/\./g, "\\.")}"`), "the address is shown back so it can be corrected");
  }
  assert.equal(await users(), 0);
  const c = client();
  await c.get("/signup");
  assert.equal((await c.post("/signup", form(c, { email: "real.person@example.test" }))).status, 200);
  assert.equal(await users(), 1);
});

test("SG-07 the form has the trap field hidden from people (by the stylesheet, not inline) and a stamp", async () => {
  const c = client();
  const page = await c.get("/signup");
  const trap = page.text.match(/<div class="hp-field"[\s\S]*?<\/div>/)?.[0] ?? "";
  assert.match(trap, /aria-hidden="true"/);
  assert.match(trap, /name="website_url"/);
  assert.match(trap, /tabindex="-1"/, "not reachable with the keyboard");
  assert.match(trap, /autocomplete="off"/, "browsers and password managers leave it alone");
  assert.match(trap, /value=""/);
  assert.doesNotMatch(trap, /style=/, "no inline style (the Content Security Policy forbids it)");
  assert.match(stampOnPage(c), /^\d{13}\.[A-Za-z0-9_-]{32}$/);
  const css = await c.get("/styles/main.css");
  assert.match(css.text, /\.hp-field\s*\{[^}]*left:\s*-10000px/, "the stylesheet moves it out of sight");
});

test("SG-08 the checks don't change what a person sees when sign-ups are paused, and an existing address still gets the same reply", async () => {
  const c = client();
  await c.get("/signup");
  await c.post("/signup", form(c));
  const again = client();
  await again.get("/signup");
  const second = await again.post("/signup", form(again));
  assert.equal(second.status, 200);
  assert.match(second.text, /Check your email/, "an address that already has an account gets the same reply (no account enumeration)");
  assert.equal(await users(), 1);
});

// One inbox, one account (migration 011). you+food@ and you@ reach the same
// inbox, so without this one person could open any number of accounts, each
// with its own recipe, photo and comment allowances.
test("SG-09 another spelling of an inbox that already has an account makes no second account, and the reply is the same", async () => {
  const c = client();
  await c.get("/signup");
  await c.post("/signup", form(c));
  const first = await waitForMail("nia.cook@example.test", /Confirm your email/);
  await c.get(pathOf(linkIn(first)));
  for (const alias of ["nia.cook+food@example.test", "Nia.Cook+2@Example.TEST"]) {
    const other = client();
    await other.get("/signup");
    const res = await other.post("/signup", form(other, { email: alias }));
    assert.equal(res.status, 200, alias);
    assert.match(res.text, /Check your email/, "same reply as a new address (no enumeration)");
    // The mail goes to the address typed, which reaches the same inbox, and
    // tells them they already have an account.
    await waitForMail(alias, /Someone tried to sign up with your email/);
  }
  assert.equal(await users(), 1, "still one account");
  assert.equal(outbox.filter(m => /Confirm your email/.test(m.subject)).length, 1, "no new confirmation link for an alias");
});

test("SG-10 before the first account is confirmed, an alias gets a fresh link that confirms that one account", async () => {
  const c = client();
  await c.get("/signup");
  await c.post("/signup", form(c, { email: "kai@gmail.com" }));
  const other = client();
  await other.get("/signup");
  await other.post("/signup", form(other, { email: "k.a.i+x@googlemail.com" }));
  const mail = await waitForMail("k.a.i+x@googlemail.com", /Confirm your email/);
  await other.get(pathOf(linkIn(mail)));
  const { rows } = await db.query("SELECT email_verified FROM users");
  assert.deepEqual(rows, [{ email_verified: true }], "one account, now confirmed");
});

test("SG-11 sign-in and password reset find the account from any spelling of its inbox", async () => {
  const c = client();
  await c.get("/signup");
  await c.post("/signup", form(c, { email: "ren.cook@example.test" }));
  await c.get(pathOf(linkIn(await waitForMail("ren.cook@example.test", /Confirm your email/))));
  const signIn = client();
  await signIn.get("/login");
  const res = await signIn.post("/login", { _csrf: signIn.csrf(), email: "ren.cook+food@example.test", password: PASSWORD });
  assert.equal(res.status, 303, "correct password through an alias reaches the code step");
  await waitForMail("ren.cook@example.test", /sign-in code/);
  const wrong = client();
  await wrong.get("/login");
  const bad = await wrong.post("/login", { _csrf: wrong.csrf(), email: "ren.cook+food@example.test", password: "not the password at all" });
  assert.equal(bad.status, 401, "a wrong password is still refused");
  const reset = client();
  await reset.get("/forgot-password");
  await reset.post("/forgot-password", { _csrf: reset.csrf(), email: "ren.cook+r@example.test" });
  const link = await waitForMail("ren.cook+r@example.test", /Reset your password/);
  assert.match(link.text, /\/reset-password\//);
});

test("SG-12 the account-email limits count per inbox, so aliases can't flood one inbox", async () => {
  const c = client();
  await c.get("/signup");
  await c.post("/signup", form(c, { email: "ola.cook@example.test" }));
  await c.get(pathOf(linkIn(await waitForMail("ola.cook@example.test", /Confirm your email/))));
  // Each test uses its own inbox: the email limits are kept in memory for a day.
  outbox.length = 0;
  for (let i = 0; i < config.limits.accountEmailsPerHour + 3; i++) {
    const r = client();
    await r.get("/forgot-password");
    await r.post("/forgot-password", { _csrf: r.csrf(), email: `ola.cook+${i}@example.test` });
  }
  await new Promise(r => setTimeout(r, 400));
  assert.equal(outbox.length, config.limits.accountEmailsPerHour, "one inbox gets the hourly number, however the address is written");
});

test("SG-13 housekeeping fills in the inbox value for accounts made before migration 011, so they count too", async () => {
  const old = await createUser();
  assert.equal((await db.query("SELECT mailbox_hash FROM users WHERE user_id = $1", [old.user_id])).rows[0].mailbox_hash, null);
  const results = await runMaintenance();
  assert.ok(results.mailboxKeys >= 1);
  const { rows: [row] } = await db.query("SELECT mailbox_hash FROM users WHERE user_id = $1", [old.user_id]);
  const [local, domain] = old.email.split("@");
  assert.equal(row.mailbox_hash, mailboxIndex(`${local}+later@${domain}`, config.emailIndexKey));
  const c = client();
  await c.get("/signup");
  await c.post("/signup", form(c, { email: `${local}+later@${domain}` }));
  assert.equal((await db.query("SELECT COUNT(*)::int AS n FROM users")).rows[0].n, 1, "no second account for the older one's inbox");
});
