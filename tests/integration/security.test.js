// System security tests: real HTTP requests against the running app and a
// real (test) PostgreSQL database. Each test maps to a row in
// docs/testing/security-test-plan.md.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { config } from "../../config.js";
import { hashCode } from "../../utils/passwords.js";
import {
  db, startServer, resetDb, createUser, createRecipe, Client, sessionCookie, textOnly, nextCode,
} from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);

const client = () => new Client(server.base);

// ------------------------------------------------------------ headers / clickjacking

test("ST-01 security headers are sent on every page", async () => {
  const res = await client().get("/");
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.match(res.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.match(res.headers.get("content-security-policy"), /script-src 'self'/);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("x-powered-by"), null);
});

test("ST-02 anonymous browsing does not create sessions", async () => {
  const c = client();
  await c.get("/");
  await c.get("/browse?q=egg");
  assert.equal(sessionCookie(c), undefined);
});

// ------------------------------------------------------------ account enumeration

test("ST-03 login: unknown email and wrong password give identical responses", async () => {
  const user = await createUser();
  const a = client();
  await a.get("/login");
  const unknown = await a.post("/login", { _csrf: a.csrf(), email: "nobody@example.test", password: "whatever password" });
  const b = client();
  await b.get("/login");
  const wrong = await b.post("/login", { _csrf: b.csrf(), email: user.email, password: "wrong password here" });
  assert.equal(unknown.status, 401);
  assert.equal(wrong.status, 401);
  assert.equal(textOnly(unknown.text), textOnly(wrong.text));
});

test("ST-04 login: response time does not reveal whether an account exists", async () => {
  const user = await createUser();
  const time = async email => {
    const c = client();
    await c.get("/login");
    const start = performance.now();
    await c.post("/login", { _csrf: c.csrf(), email, password: "wrong password here" });
    return performance.now() - start;
  };
  const known = [], unknown = [];
  // Interleaved samples, compared by median (robust to one slow outlier).
  // The account isn't paused during the test: 8 wrong passwords would pause
  // it after maxFailedLogins, so the counter is cleared between samples.
  for (let i = 0; i < 8; i++) {
    await db.query("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1", [user.user_id]);
    known.push(await time(user.email));
    unknown.push(await time(`missing${i}@example.test`));
  }
  const median = list => [...list].sort((a, b) => a - b)[Math.floor(list.length / 2)];
  const ratio = median(known) / median(unknown);
  assert.ok(ratio > 0.67 && ratio < 1.5, `timing ratio ${ratio.toFixed(2)} should be close to 1`);
});

test("ST-05 sign-up: existing and new emails give the same response", async () => {
  const user = await createUser();
  const form = email => ({ firstName: "Sam", lastName: "Cook", email, password: "purple tomato river cloud", passwordConfirm: "purple tomato river cloud", agree: "on" });
  const a = client();
  await a.get("/signup");
  const existing = await a.post("/signup", { _csrf: a.csrf(), ...form(user.email) });
  const b = client();
  await b.get("/signup");
  const fresh = await b.post("/signup", { _csrf: b.csrf(), ...form("brand.new@example.test") });
  assert.equal(existing.status, fresh.status);
  assert.equal(
    textOnly(existing.text).replace(user.email, "EMAIL"),
    textOnly(fresh.text).replace("brand.new@example.test", "EMAIL"),
  );
});

test("ST-06 forgot password: same response for registered and unknown emails", async () => {
  const user = await createUser();
  const a = client();
  await a.get("/forgot-password");
  const known = await a.post("/forgot-password", { _csrf: a.csrf(), email: user.email });
  const b = client();
  await b.get("/forgot-password");
  const unknown = await b.post("/forgot-password", { _csrf: b.csrf(), email: "nobody@example.test" });
  assert.equal(known.status, unknown.status);
  assert.equal(textOnly(known.text), textOnly(unknown.text));
});

test("ST-07 repeated wrong passwords pause sign-in, without revealing the account exists", async () => {
  const user = await createUser();
  const c = client();
  await c.get("/login");
  for (let i = 0; i < 5; i++) {
    await c.post("/login", { _csrf: c.csrf(), email: user.email, password: `wrong password ${i}` });
  }
  const correct = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  assert.equal(correct.status, 401, "even the right password is refused while paused");
  const { rows } = await db.query("SELECT locked_until > NOW() AS locked FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(rows[0].locked, true);
});

// ------------------------------------------------------------ authentication

test("ST-08 email one-time code is required after the password", async () => {
  const user = await createUser();
  await db.query("UPDATE users SET totp_enabled = FALSE WHERE user_id = $1", [user.user_id]);
  const c = client();
  await c.get("/login");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  const page = await c.get("/account");
  assert.equal(page.status, 302, "not signed in yet after the password alone");

  await db.query("UPDATE login_otps SET code_hash = $1 WHERE user_id = $2", [hashCode("123456", config.pepper), user.user_id]);
  await c.get("/login");
  const wrong = await c.post("/login/verify", { _csrf: c.csrf(), code: "654321" });
  assert.equal(wrong.status, 401);
  const right = await c.post("/login/verify", { _csrf: c.csrf(), code: "123456" });
  assert.equal(right.status, 303);
  assert.equal((await c.get("/account")).status, 200);
});

test("ST-09 authenticator codes cannot be replayed", async () => {
  const user = await createUser();
  const c = client();
  await c.get("/login");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  const { hotp, currentStep } = await import("../../utils/totp.js");
  const code = hotp(user.secret, currentStep());
  await c.get("/login");
  assert.equal((await c.post("/login/verify", { _csrf: c.csrf(), code })).status, 303);

  const d = client();
  await d.get("/login");
  await d.post("/login", { _csrf: d.csrf(), email: user.email, password: user.password });
  await d.get("/login");
  assert.equal((await d.post("/login/verify", { _csrf: d.csrf(), code })).status, 401);
});

test("ST-10 passwords, personal data and 2FA secrets are not stored in plain text", async () => {
  const user = await createUser();
  const { rows } = await db.query("SELECT * FROM users WHERE user_id = $1", [user.user_id]);
  const stored = JSON.stringify(rows[0]);
  assert.ok(!stored.includes(user.email));
  assert.ok(!stored.includes(user.password));
  assert.ok(!stored.includes(user.secret));
  assert.match(rows[0].password_hash, /^scrypt\$32768\$8\$3\$/);
});

// ------------------------------------------------------------ session hijacking

test("ST-11 session and form cookies are HttpOnly and SameSite=Lax, and the session id is replaced at login (fixation)", async () => {
  const user = await createUser();
  const c = client();
  const loginPage = await c.get("/login");
  const formLine = loginPage.headers.getSetCookie().find(l => l.startsWith("sfb.form="));
  assert.match(formLine, /HttpOnly/i);
  assert.match(formLine, /SameSite=Lax/i);
  assert.equal(sessionCookie(c), undefined, "the sign-in page gives no session");
  // The password step starts the first session (pending code).
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  const pendingLine = sessionCookie(c);
  assert.ok(pendingLine, "a session exists once the password is right");
  // An attacker plants a session id of their own in the victim's browser
  // (fixation): signing in must still end on a brand-new id.
  const attacker = client();
  const other = await createUser();
  await attacker.get("/login");
  await attacker.post("/login", { _csrf: attacker.csrf(), email: other.email, password: other.password });
  const planted = sessionCookie(attacker);
  const victim = client();
  victim.cookies.set("foodblog.sid", planted);
  // The victim sees a code step they can't complete, so they start again.
  await victim.get("/login?restart=1");
  assert.equal((await victim.post("/login", { _csrf: victim.csrf(), email: user.email, password: user.password })).status, 303);
  await victim.get("/login");
  await victim.post("/login/verify", { _csrf: victim.csrf(), code: nextCode(user) });
  assert.equal((await victim.get("/account")).status, 200, "the victim is signed in to their own account");
  assert.notEqual(sessionCookie(victim), planted, "session id must change at login (fixation)");
  await c.get("/login");
  await c.post("/login/verify", { _csrf: c.csrf(), code: nextCode(user) });
  assert.notEqual(sessionCookie(c), pendingLine, "the code step's session is replaced too");
});

test("ST-12 a stolen cookie used from a different browser is rejected", async () => {
  const user = await createUser();
  const victim = client();
  await victim.login(user);
  const thief = new Client(server.base, { userAgent: "Mozilla/5.0 (Attacker)" });
  thief.cookies.set("foodblog.sid", sessionCookie(victim));
  const res = await thief.get("/account");
  assert.equal(res.status, 302);
  assert.match(res.location, /\/login\?notice=integrity/);
  // The session was destroyed, so the victim is signed out too (forces a fresh login).
  assert.equal((await victim.get("/account")).status, 302);
});

test("ST-13 logging out destroys the session on the server", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  const oldCookie = sessionCookie(c);
  await c.get("/account");
  await c.post("/logout", { _csrf: c.csrf() });
  const replay = new Client(server.base);
  replay.cookies.set("foodblog.sid", oldCookie);
  assert.equal((await replay.get("/account")).status, 302);
});

test("ST-14 banning a user ends their existing session immediately", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await db.query("UPDATE users SET status = 'banned' WHERE user_id = $1", [user.user_id]);
  assert.equal((await c.get("/account")).status, 302);
});

// ------------------------------------------------------------ SQL injection

test("ST-15 SQL injection in search, ids and login is harmless", async () => {
  const user = await createUser();
  await createRecipe(user.user_id, { title: "Secret recipe" });
  const c = client();
  const search = await c.get(`/browse?q=${encodeURIComponent("' OR 1=1; DROP TABLE recipes; --")}`);
  assert.equal(search.status, 200);
  assert.ok(!search.text.includes("Secret recipe"), "injection did not widen the search");
  assert.equal((await c.get(`/recipes/${encodeURIComponent("1' OR '1'='1")}`)).status, 404);
  await c.get("/login");
  const login = await c.post("/login", { _csrf: c.csrf(), email: "' OR '1'='1' --", password: "' OR '1'='1" });
  assert.equal(login.status, 401);
  const { rows } = await db.query("SELECT COUNT(*)::int AS n FROM recipes");
  assert.equal(rows[0].n, 1, "recipes table still exists and is unchanged");
});

// ------------------------------------------------------------ XSS

test("ST-16 stored script in a recipe or comment is shown as text, not run", async () => {
  const user = await createUser();
  const payload = `<script>alert("xss")</script><img src=x onerror=alert(1)>`;
  const recipe = await createRecipe(user.user_id, { title: payload, description: payload });
  await db.query("INSERT INTO comments (recipe_id, user_id, body) VALUES ($1, $2, $3)", [recipe.recipe_id, user.user_id, payload]);
  const page = await client().get(`/recipes/${recipe.recipe_id}`);
  assert.equal(page.status, 200);
  assert.ok(!page.text.includes("<script>alert"));
  assert.ok(!page.text.includes("<img src=x"));
  assert.ok(page.text.includes("&lt;script&gt;"));
});

test("ST-17 reflected script in the search box is escaped, in text and in the search field's value", async () => {
  const payloads = [
    `"><script>alert(1)</script>`,
    `" autofocus onfocus="alert(1)`,
    `</title><svg onload=alert(1)>`,
    `'><img src=x onerror=alert(1)>`,
  ];
  for (const payload of payloads) {
    const res = await client().get(`/browse?q=${encodeURIComponent(payload)}`);
    assert.equal(res.status, 200, payload);
    for (const raw of ["<script>alert", "<svg onload", "<img src=x", `" autofocus onfocus="`]) {
      assert.ok(!res.text.includes(raw), `${payload} must not appear raw (${raw})`);
    }
  }
  const res = await client().get(`/browse?q=${encodeURIComponent(payloads[0])}`);
  assert.match(res.text, /&#34;&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;/, "the text is shown, escaped");
});

// ------------------------------------------------------------ CSRF

test("ST-18 state-changing requests need a valid CSRF token", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  const noToken = await c.post(`/recipes/${recipe.recipe_id}/delete`, {});
  assert.equal(noToken.status, 403);
  const badToken = await c.post(`/recipes/${recipe.recipe_id}/delete`, { _csrf: "forged" });
  assert.equal(badToken.status, 403);
  const { rows } = await db.query("SELECT 1 FROM recipes WHERE recipe_id = $1", [recipe.recipe_id]);
  assert.equal(rows.length, 1, "recipe still exists");
});

test("ST-19 requests from another site are rejected even with a token", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  const res = await c.post(`/recipes/${recipe.recipe_id}/delete`, { _csrf: c.csrf() }, { headers: { Origin: "https://evil.example" } });
  assert.equal(res.status, 403);
});

test("ST-20 the legitimate request with a token works", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  const res = await c.post(`/recipes/${recipe.recipe_id}/delete`, { _csrf: c.csrf() });
  assert.equal(res.status, 303);
});

// ------------------------------------------------------------ access control

test("ST-21 users cannot edit or delete other people's recipes", async () => {
  const owner = await createUser();
  const other = await createUser();
  const recipe = await createRecipe(owner.user_id);
  const c = client();
  await c.login(other);
  assert.equal((await c.get(`/recipes/${recipe.recipe_id}/edit`)).status, 404);
  await c.get("/");
  assert.equal((await c.post(`/recipes/${recipe.recipe_id}/delete`, { _csrf: c.csrf() })).status, 404);
  const { rows } = await db.query("SELECT 1 FROM recipes WHERE recipe_id = $1", [recipe.recipe_id]);
  assert.equal(rows.length, 1);
});

test("ST-22 admin area: visitors get 401, members get 403", async () => {
  assert.equal((await client().get("/admin")).status, 401);
  const member = await createUser();
  const c = client();
  await c.login(member);
  assert.equal((await c.get("/admin")).status, 403);
  assert.equal((await c.get("/admin/audit")).status, 403);
});

test("ST-23 two-admin rule: a request needs a different admin to approve it", async () => {
  const a = await createUser({ role: "admin" });
  const b = await createUser({ role: "admin" });
  const target = await createUser();
  const ca = client();
  await ca.login(a);
  await ca.get(`/admin/users/${target.user_id}`);
  const req = await ca.post(`/admin/users/${target.user_id}/grant-admin`, { _csrf: ca.csrf(), reason: "Helping with moderation", currentPassword: a.password });
  assert.equal(req.status, 303);
  let role = (await db.query("SELECT role FROM users WHERE user_id = $1", [target.user_id])).rows[0].role;
  assert.equal(role, "member", "nothing happens until approved");

  const { rows: [request] } = await db.query("SELECT request_id FROM admin_requests WHERE target_user_id = $1", [target.user_id]);
  await ca.get("/admin/requests");
  await ca.post(`/admin/requests/${request.request_id}/approve`, { _csrf: ca.csrf(), currentPassword: a.password });
  role = (await db.query("SELECT role FROM users WHERE user_id = $1", [target.user_id])).rows[0].role;
  assert.equal(role, "member", "requester cannot approve their own request");

  const cb = client();
  await cb.login(b);
  await cb.get("/admin/requests");
  await cb.post(`/admin/requests/${request.request_id}/approve`, { _csrf: cb.csrf(), currentPassword: b.password });
  role = (await db.query("SELECT role FROM users WHERE user_id = $1", [target.user_id])).rows[0].role;
  assert.equal(role, "admin");
});

test("ST-24 the only admin can't step down or be deleted (no lock-out)", async () => {
  const a = await createUser({ role: "admin" });
  const c = client();
  await c.login(a);
  await c.get(`/admin/users/${a.user_id}`);
  await c.post(`/admin/users/${a.user_id}/revoke-admin`, { _csrf: c.csrf(), reason: "Stepping down now", currentPassword: a.password });
  const { rows } = await db.query("SELECT role FROM users WHERE user_id = $1", [a.user_id]);
  assert.equal(rows[0].role, "admin");
});

test("ST-25 the database refuses to let the app edit or delete the audit log", async () => {
  await db.query("INSERT INTO audit_log (action) VALUES ('test.entry')");
  await assert.rejects(db.query("UPDATE audit_log SET action = 'tampered'"), /permission denied/);
  await assert.rejects(db.query("DELETE FROM audit_log"), /permission denied/);
});

// ------------------------------------------------------------ uploads

const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4b30000000049454e44ae426082", "hex");

function recipeForm(csrf, file) {
  const form = new FormData();
  form.append("_csrf", csrf);
  form.append("title", "Upload test");
  form.append("description", "Testing the upload checks.");
  form.append("ingredients", "1 egg");
  form.append("steps", "Cook it.");
  form.append("prep_time", "1");
  form.append("cook_time", "1");
  form.append("servings", "1");
  form.append("main_image", file.blob, file.name);
  return form;
}

test("ST-26 a script disguised as an image is rejected; a real image is accepted", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const fake = recipeForm(c.csrf(), { blob: new Blob(["<script>alert(1)</script>"], { type: "image/jpeg" }), name: "cat.jpg" });
  assert.equal((await c.request("POST", "/recipes", { formData: fake })).status, 400);

  const real = recipeForm(c.csrf(), { blob: new Blob([PNG], { type: "image/png" }), name: "dish.png" });
  const ok = await c.request("POST", "/recipes", { formData: real });
  assert.equal(ok.status, 303);
  const { rows } = await db.query("SELECT main_image FROM recipes WHERE user_id = $1", [user.user_id]);
  assert.match(rows[0].main_image, /^[0-9a-f-]{36}\.png$/, "server chose a random name with the detected extension");
});

test("ST-27 file uploads are refused without a CSRF token", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  const form = recipeForm("wrong", { blob: new Blob([PNG], { type: "image/png" }), name: "dish.png" });
  assert.equal((await c.request("POST", "/recipes", { formData: form })).status, 403);
  const { rows } = await db.query("SELECT COUNT(*)::int AS n FROM recipes");
  assert.equal(rows[0].n, 0);
});

// ------------------------------------------------------------ blocking

test("ST-28 a blocked user can't see the blocker's profile or comment on their recipes", async () => {
  const alice = await createUser();
  const bob = await createUser();
  const recipe = await createRecipe(alice.user_id);
  await db.query("INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2)", [alice.user_id, bob.user_id]);
  const c = client();
  await c.login(bob);
  assert.equal((await c.get(`/u/${alice.handle}`)).status, 404);
  assert.equal((await c.get(`/recipes/${recipe.recipe_id}`)).status, 404);
  await c.get("/");
  await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "Hello" });
  const { rows } = await db.query("SELECT COUNT(*)::int AS n FROM comments");
  assert.equal(rows[0].n, 0);
});


test("ST-31 the database itself refuses an admin approving their own request (separation of duties)", async () => {
  const a = await createUser({ role: "admin" });
  const target = await createUser();
  const { rows: [request] } = await db.query(
    "INSERT INTO admin_requests (action, target_user_id, requested_by, reason) VALUES ('grant_admin', $1, $2, 'test') RETURNING request_id",
    [target.user_id, a.user_id],
  );
  await assert.rejects(
    db.query("UPDATE admin_requests SET status = 'approved', decided_by = requested_by WHERE request_id = $1", [request.request_id]),
    /check constraint/,
  );
});

// ------------------------------------------------------------ abuse limits

test("ST-32 a 'pixel flood' image (small file, enormous size) is rejected", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const huge = Buffer.from(PNG);
  huge.writeUInt32BE(60_000, 16); // header claims 60000 x 60000 pixels
  huge.writeUInt32BE(60_000, 20);
  const res = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { blob: new Blob([huge], { type: "image/png" }), name: "big.png" }) });
  assert.equal(res.status, 400);
  assert.match(res.text, /at most 12000 pixels/);
  const { rows } = await db.query("SELECT COUNT(*)::int AS n FROM recipes");
  assert.equal(rows[0].n, 0);
});

test("ST-33 password re-entry: stepUpMaxWrong wrong guesses per account, then even the right password is refused", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  for (let i = 0; i < config.limits.stepUpMaxWrong; i++) {
    await c.get("/account");
    const wrong = await c.post("/account/delete-request", { _csrf: c.csrf(), currentPassword: `wrong guess ${i}` });
    assert.equal(wrong.status, 303, `guess ${i + 1} is just refused`);
  }
  await c.get("/account");
  const right = await c.post("/account/delete-request", { _csrf: c.csrf(), currentPassword: user.password });
  assert.equal(right.status, 429);
  assert.match(right.text, /Too many wrong passwords/);
  const { rows: [u] } = await db.query("SELECT deletion_requested_at FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(u.deletion_requested_at, null, "nothing was changed");
  const { rows: [log] } = await db.query(
    "SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'step_up.blocked' AND flagged AND actor_id = $1", [user.user_id],
  );
  assert.equal(log.n, 1, "the block is flagged once");

  // Another account isn't affected.
  const other = await createUser();
  const c2 = client();
  await c2.login(other);
  await c2.get("/account");
  assert.equal((await c2.post("/account/delete-request", { _csrf: c2.csrf(), currentPassword: other.password })).status, 303);
});

test("ST-36 turning two-factor off: a right password with wrong codes is counted, then even the right code is refused", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  for (let i = 0; i < config.limits.stepUpMaxWrong; i++) {
    await c.get("/account");
    const wrong = await c.post("/account/2fa/disable", { _csrf: c.csrf(), currentPassword: user.password, code: "000000" });
    assert.equal(wrong.status, 303, `wrong code ${i + 1} is just refused`);
  }
  await c.get("/account");
  const right = await c.post("/account/2fa/disable", { _csrf: c.csrf(), currentPassword: user.password, code: nextCode(user) });
  assert.equal(right.status, 429, "guessing codes with a stolen session is stopped");
  const { rows: [u] } = await db.query("SELECT totp_enabled FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(u.totp_enabled, true, "two-factor is still on");
});

test("ST-37 the sign-in code email states the real configured lifetime", async () => {
  const { mail, outbox } = await import("../../utils/mailer.js");
  const saved = config.limits.codeLifetimeMin;
  try {
    // A value that differs from the default, so a hard-coded sentence cannot pass by luck.
    for (const minutes of [7, 3]) {
      config.limits.codeLifetimeMin = minutes;
      const before = outbox.length;
      mail.loginCode(`lifetime${minutes}@example.test`, "Kai", "123456");
      await new Promise(r => setTimeout(r, 50));
      const sent = outbox.slice(before).find(m => m.to === `lifetime${minutes}@example.test`);
      assert.ok(sent, "the message was captured");
      assert.match(sent.text, new RegExp(`expires in ${minutes} minutes`));
    }
  } finally {
    config.limits.codeLifetimeMin = saved;
  }
});

test("ST-34 the signed-out form cookie and the code-step session last 1 hour; signing in starts a normal 8-hour session", async () => {
  const lifetime = (headers, name = "foodblog.sid") => {
    const line = headers.getSetCookie().find(l => l.startsWith(`${name}=`));
    return (Date.parse(line.match(/Expires=([^;]+)/i)[1]) - Date.now()) / 3_600_000;
  };
  const c = client();
  const page = await c.get("/login");
  assert.ok(Math.abs(lifetime(page.headers, "sfb.form") - 1) < 0.05, "form cookie about 1 hour");
  const user = await createUser();
  const pending = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  assert.ok(Math.abs(lifetime(pending.headers) - 1) < 0.05, "code-step session about 1 hour");
  await c.get("/login");
  const signedIn = await c.post("/login/verify", { _csrf: c.csrf(), code: nextCode(user) });
  assert.ok(Math.abs(lifetime(signedIn.headers) - 8) < 0.05, "signed-in session about 8 hours");
});

test("ST-35 only maxConcurrentUploads uploads are held in memory at once; others are asked to retry", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  const { default: http } = await import("node:http");
  const url = new URL(server.base);
  // As many uploads as are allowed at once start sending, then stall half way.
  const stalled = [];
  for (let i = 0; i < config.limits.maxConcurrentUploads; i++) {
    const req = http.request({
      host: url.hostname, port: url.port, path: "/recipes", method: "POST",
      headers: {
        "Content-Type": "multipart/form-data; boundary=x", "Content-Length": "100000",
        Cookie: c.cookieHeader(), "User-Agent": c.userAgent, Origin: server.base,
      },
    });
    req.on("error", () => {});
    req.write("--x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nslow");
    stalled.push(req);
  }
  let fifth;
  try {
    await new Promise(r => setTimeout(r, 300));
    await c.get("/recipes/new");
    fifth = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { blob: new Blob([PNG], { type: "image/png" }), name: "dish.png" }) });
  } finally {
    for (const req of stalled) req.destroy(); // never leave connections open, even if the test fails
  }
  assert.equal(fifth.status, 503);
  assert.equal(fifth.headers.get("retry-after"), "30");
  await new Promise(r => setTimeout(r, 300));
  // Once those connections end, uploads are accepted again.
  await c.get("/recipes/new");
  const after = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), { blob: new Blob([PNG], { type: "image/png" }), name: "dish.png" }) });
  assert.equal(after.status, 303);
});
