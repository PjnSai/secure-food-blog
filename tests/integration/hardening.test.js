// Tests for the production hardening (27 Nov audit): behaviour that had no
// test before, and the fixes made after the audit. Each test drives the real
// app over HTTP and checks both the response and what was (or wasn't)
// written to the database.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { resetVisitors } from "../../utils/visitors.js";
import {
  db, startServer, resetDb, createUser, createRecipe, Client, waitForMail, linkIn, pathOf, nextCode, textOnly,
} from "./helpers.js";
import { config } from "../../config.js";
import { saveSetting, clearSetting } from "../../utils/settings.js";
import { resetPhotoBudget } from "../../utils/imageCache.js";
import { deleteImages } from "../../middleware/upload.js";
import { resetAuditCap, flushAuditSummary } from "../../utils/audit.js";
import { withinBudget } from "../../utils/mailer.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => {
  resetVisitors(); // browsing allowances start at zero too (they have their own tests in visitors.test.js)
  await resetDb();
  for (const key of ["uploadsOpen", "searchOpen", "dailyRecipeEdits"]) await clearSetting(key);
  resetPhotoBudget();
});

const client = () => new Client(server.base);
const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d49444154789c636000010000050001a5f645400000000049454e44ae426082", "hex");
const png = (name, bytes = PNG) => ({ blob: new Blob([bytes], { type: "image/png" }), name });

function recipeForm(csrf, fields = {}, files = {}) {
  const form = new FormData();
  const values = {
    _csrf: csrf, title: "Chickpea curry", description: "A quick weeknight curry with chickpeas.",
    prep_time: "10", cook_time: "20", servings: "4", ingredients: "1 tin chickpeas", steps: "Simmer.", ...fields,
  };
  for (const [k, v] of Object.entries(values)) for (const item of [].concat(v)) form.append(k, item);
  for (const [field, list] of Object.entries(files)) for (const f of [].concat(list)) form.append(field, f.blob, f.name);
  return form;
}

async function signInTrusting(c, user) {
  await c.get("/login");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  await c.get("/login");
  return c.post("/login/verify", { _csrf: c.csrf(), code: nextCode(user), trust: "on" });
}

// ------------------------------------------------------------ authentication fixes

test("HD-01 a reset link asked for earlier stops working once the password is changed on the Account page", async () => {
  const user = await createUser();
  const started = Date.now();
  const anon = client();
  await anon.get("/forgot-password");
  await anon.post("/forgot-password", { _csrf: anon.csrf(), email: user.email });
  const link = linkIn(await waitForMail(user.email, /Reset your password/, { after: started }));

  const c = client();
  await c.login(user);
  await c.get("/account");
  const changed = await c.post("/account/password", {
    _csrf: c.csrf(), currentPassword: user.password, newPassword: "a brand new long passphrase", newPasswordConfirm: "a brand new long passphrase",
  });
  assert.equal(changed.status, 303);
  assert.equal((await client().get(pathOf(link))).status, 400, "the old reset link is dead");
  const { rows: [row] } = await db.query("SELECT reset_token_hash FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(row.reset_token_hash, null);
});

test("HD-02 a paused account can still be opened from its owner's trusted browser, but from nowhere else", async () => {
  const user = await createUser();
  const owner = client();
  assert.equal((await signInTrusting(owner, user)).status, 303);
  await owner.get("/");
  await owner.post("/logout", { _csrf: owner.csrf() });
  // Someone else pauses the account with wrong passwords.
  await db.query("UPDATE users SET locked_until = NOW() + INTERVAL '15 minutes' WHERE user_id = $1", [user.user_id]);

  const stranger = client();
  await stranger.get("/login");
  const refused = await stranger.post("/login", { _csrf: stranger.csrf(), email: user.email, password: user.password });
  assert.equal(refused.status, 401, "the right password from an unknown browser is still refused");

  await owner.get("/login");
  const allowed = await owner.post("/login", { _csrf: owner.csrf(), email: user.email, password: user.password });
  assert.equal(allowed.status, 303);
  assert.equal((await owner.get("/account")).status, 200, "the owner is signed in");

  // A trusted browser with a WRONG password gets nothing.
  await db.query("UPDATE users SET locked_until = NOW() + INTERVAL '15 minutes' WHERE user_id = $1", [user.user_id]);
  await owner.get("/");
  await owner.post("/logout", { _csrf: owner.csrf() });
  await owner.get("/login");
  assert.equal((await owner.post("/login", { _csrf: owner.csrf(), email: user.email, password: "wrong password here" })).status, 401);
});

test("HD-03 a locked account looks exactly like an unknown email (no enumeration through the lockout)", async () => {
  const user = await createUser();
  await db.query("UPDATE users SET locked_until = NOW() + INTERVAL '15 minutes' WHERE user_id = $1", [user.user_id]);
  const attempt = async email => {
    const c = client();
    await c.get("/login");
    return c.post("/login", { _csrf: c.csrf(), email, password: "some wrong password" });
  };
  const locked = await attempt(user.email);
  const unknown = await attempt("nobody-here@example.test");
  assert.equal(locked.status, unknown.status);
  assert.equal(textOnly(locked.text), textOnly(unknown.text));
});

test("HD-04 24 hours of wrong codes in a row pause code entry for a whole day", async () => {
  const user = await createUser();
  await db.query("UPDATE users SET failed_2fa_streak = $1 WHERE user_id = $2", [config.limits.maxCodeStreak - 1, user.user_id]);
  const c = client();
  await c.get("/login");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  await c.get("/login");
  const res = await c.post("/login/verify", { _csrf: c.csrf(), code: "000000" });
  assert.equal(res.status, 429);
  const { rows: [row] } = await db.query("SELECT twofa_locked_until > NOW() + INTERVAL '23 hours' AS day_long FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(row.day_long, true);
});

test("HD-05 new recovery codes need the password and replace the old ones; 'forget all browsers' removes every trusted browser", async () => {
  const user = await createUser();
  const c = client();
  await signInTrusting(c, user);
  await c.get("/account");
  const refused = await c.post("/account/2fa/recovery-codes", { _csrf: c.csrf(), currentPassword: "not my password" });
  assert.equal(refused.status, 303);
  const { rows: [before] } = await db.query("SELECT recovery_codes FROM users WHERE user_id = $1", [user.user_id]);
  await c.get("/account");
  const made = await c.post("/account/2fa/recovery-codes", { _csrf: c.csrf(), currentPassword: user.password });
  assert.equal(made.status, 200);
  const codes = [...made.text.matchAll(/<li class="mono">([A-Z0-9]{4}-[A-Z0-9]{4})<\/li>/g)];
  assert.equal(codes.length, 10);
  const { rows: [afterRow] } = await db.query("SELECT recovery_codes FROM users WHERE user_id = $1", [user.user_id]);
  assert.notDeepEqual(afterRow.recovery_codes, before.recovery_codes);

  assert.equal((await db.query("SELECT 1 FROM trusted_devices WHERE user_id = $1", [user.user_id])).rows.length, 1);
  await c.get("/account");
  await c.post("/account/trusted/remove-all", { _csrf: c.csrf() });
  assert.equal((await db.query("SELECT 1 FROM trusted_devices WHERE user_id = $1", [user.user_id])).rows.length, 0);
});

test("HD-06 deletion requests can only be switched on and off a few times a day", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  const toggle = async action => {
    await c.get("/account");
    return c.post(`/account/${action}`, { _csrf: c.csrf(), currentPassword: user.password });
  };
  const actions = ["delete-request", "delete-cancel", "delete-request", "delete-cancel", "delete-request"];
  for (const action of actions.slice(0, config.limits.dailyDeletionToggles)) await toggle(action);
  const stateBefore = (await db.query("SELECT deletion_requested_at IS NOT NULL AS on FROM users WHERE user_id = $1", [user.user_id])).rows[0].on;
  await toggle(actions[config.limits.dailyDeletionToggles]);
  const page = await c.get("/account");
  assert.match(page.text, /changed your deletion request several times today/);
  const stateAfter = (await db.query("SELECT deletion_requested_at IS NOT NULL AS on FROM users WHERE user_id = $1", [user.user_id])).rows[0].on;
  assert.equal(stateAfter, stateBefore, "the extra toggle changed nothing");
});

// ------------------------------------------------------------ access control

test("HD-07 nobody can POST an edit to someone else's recipe (refused before the upload is read)", async () => {
  const owner = await createUser();
  const other = await createUser();
  const recipe = await createRecipe(owner.user_id, { title: "Original title" });
  const c = client();
  await c.login(other);
  await c.get("/recipes/new");
  const res = await c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: recipeForm(c.csrf(), { title: "Hacked title" }, { main_image: png("x.png") }) });
  assert.equal(res.status, 404);
  const { rows: [row] } = await db.query("SELECT title FROM recipes WHERE recipe_id = $1", [recipe.recipe_id]);
  assert.equal(row.title, "Original title");
  const { rows: log } = await db.query("SELECT 1 FROM audit_log WHERE action = 'recipe.edit_denied' AND target_id = $1 AND flagged", [recipe.recipe_id]);
  assert.equal(log.length, 1, "the attempt is flagged");
  assert.equal((await db.query("SELECT 1 FROM images")).rows.length, 0, "no photo was stored");
});

test("HD-08 members can't use any admin action, even with a valid form token", async () => {
  const admin = await createUser({ role: "admin" });
  const victim = await createUser();
  const recipe = await createRecipe(victim.user_id);
  const member = await createUser();
  const c = client();
  await c.login(member);
  await c.get("/");
  const token = c.csrf();
  const id = victim.user_id;
  const attempts = [
    [`/admin/users/${id}/suspend`, { reason: "testing abuse", days: "5" }],
    [`/admin/users/${id}/ban`, { reason: "testing abuse" }],
    [`/admin/users/${id}/reset-2fa`, { reason: "testing abuse" }],
    [`/admin/users/${id}/delete`, { reason: "testing abuse", confirmHandle: victim.handle }],
    [`/admin/users/${member.user_id}/grant-admin`, { reason: "make me admin", currentPassword: member.password }],
    [`/admin/users/${admin.user_id}/revoke-admin`, { reason: "remove them", currentPassword: member.password }],
    ["/admin/settings", { key: "signupsOpen", value: "0", currentPassword: member.password }],
    [`/admin/recipes/${recipe.recipe_id}/hide`, {}],
    [`/admin/recipes/${recipe.recipe_id}/delete`, {}],
  ];
  for (const [path, form] of attempts) {
    assert.equal((await c.post(path, { _csrf: token, ...form })).status, 403, path);
  }
  const { rows: [v] } = await db.query("SELECT status, totp_enabled FROM users WHERE user_id = $1", [id]);
  assert.deepEqual(v, { status: "active", totp_enabled: true });
  assert.equal((await db.query("SELECT role FROM users WHERE user_id = $1", [member.user_id])).rows[0].role, "member");
  assert.equal((await db.query("SELECT is_hidden FROM recipes WHERE recipe_id = $1", [recipe.recipe_id])).rows[0].is_hidden, false);
  assert.equal((await db.query("SELECT 1 FROM site_settings")).rows.length, 0);
  const { rows: [denied] } = await db.query("SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'access.denied' AND actor_id = $1 AND flagged", [member.user_id]);
  assert.equal(denied.n, attempts.length, "every attempt is flagged");
});

test("HD-09 the only admin can't delete their own account (no lock-out of the site)", async () => {
  const admin = await createUser({ role: "admin" });
  const c = client();
  await c.login(admin);
  await c.get(`/admin/users/${admin.user_id}`);
  await c.post(`/admin/users/${admin.user_id}/delete`, { _csrf: c.csrf(), reason: "leaving the site", confirmHandle: admin.handle, currentPassword: admin.password });
  const { rows } = await db.query("SELECT role FROM users WHERE user_id = $1", [admin.user_id]);
  assert.equal(rows[0]?.role, "admin");
});

// ------------------------------------------------------------ kill switches and upload limits

test("HD-10 the uploads switch stops new recipes AND edits; the search switch stops searches but not browsing", async () => {
  const user = await createUser();
  const recipe = await createRecipe(user.user_id, { title: "Unchanged" });
  const c = client();
  await c.login(user);
  await saveSetting("uploadsOpen", 0, null);
  await c.get("/recipes/new");
  assert.equal((await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) })).status, 503);
  const edit = await c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: recipeForm(c.csrf(), { title: "Changed" }) });
  assert.equal(edit.status, 503);
  assert.equal((await db.query("SELECT title FROM recipes WHERE recipe_id = $1", [recipe.recipe_id])).rows[0].title, "Unchanged");
  await clearSetting("uploadsOpen");

  await saveSetting("searchOpen", 0, null);
  assert.equal((await c.get("/browse?q=curry")).status, 503);
  assert.equal((await c.get("/browse")).status, 200, "browsing still works");
  await clearSetting("searchOpen");
  assert.equal((await c.get("/browse?q=curry")).status, 200);
});

test("HD-11 a photo over the size limit, or too many photos, is refused before anything is stored", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const big = Buffer.concat([PNG, Buffer.alloc(config.limits.maxImageKb * 1024 + 1)]);
  const tooBig = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("big.png", big) }) });
  assert.equal(tooBig.status, 413);
  assert.match(tooBig.text, new RegExp(`${config.limits.maxImageKb} KB or smaller`));
  const extras = Array.from({ length: config.limits.maxExtraImages + 1 }, (_, i) => png(`e${i}.png`));
  const tooMany = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png"), extra_images: extras }) });
  assert.equal(tooMany.status, 400);
  assert.equal((await db.query("SELECT 1 FROM images")).rows.length, 0);
  assert.equal((await db.query("SELECT 1 FROM recipes")).rows.length, 0);
});

test("HD-12 the recipe edit limit per day is enforced", async () => {
  await saveSetting("dailyRecipeEdits", 5, null); // the lowest allowed value
  const user = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  for (let i = 0; i < 5; i++) {
    await c.get(`/recipes/${recipe.recipe_id}/edit`);
    assert.equal((await c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: recipeForm(c.csrf(), { title: `Edit ${i}` }) })).status, 303);
  }
  await c.get(`/recipes/${recipe.recipe_id}/edit`);
  const refused = await c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: recipeForm(c.csrf(), { title: "One too many" }) });
  assert.equal(refused.status, 429);
  assert.equal((await db.query("SELECT title FROM recipes WHERE recipe_id = $1", [recipe.recipe_id])).rows[0].title, "Edit 4");
});

// ------------------------------------------------------------ free-tier protections

async function storedPhoto(ownerId) {
  const name = `${crypto.randomUUID()}.png`;
  await db.query("INSERT INTO images (name, content_type, data, size_bytes, owner_id) VALUES ($1, 'image/png', $2, $3, $4)", [name, PNG, PNG.length, ownerId]);
  return name;
}

test("HD-13 a viewed photo is kept in memory, so later views don't read the database; deleting it removes it from memory too", async () => {
  const user = await createUser();
  const name = await storedPhoto(user.user_id);
  const first = await fetch(`${server.base}/uploads/${name}`);
  assert.equal(first.status, 200);
  assert.equal(first.headers.get("content-type"), "image/png");
  await db.query("DELETE FROM images WHERE name = $1", [name]); // gone from the database only
  const cached = await fetch(`${server.base}/uploads/${name}`);
  assert.equal(cached.status, 200, "served from memory without the database");
  await deleteImages([name]); // the app's own delete path
  assert.equal((await fetch(`${server.base}/uploads/${name}`)).status, 404);
});

test("HD-14 when the day's photo budget is used up, a placeholder is shown (not cached) until midnight UTC", async () => {
  const user = await createUser();
  const name = await storedPhoto(user.user_id);
  await db.query(
    "INSERT INTO daily_counters (day, name, count) VALUES ((NOW() AT TIME ZONE 'UTC')::date, 'photo_kb', $1)",
    [config.limits.photoDbMbPerDay * 1024],
  );
  resetPhotoBudget();
  // One day's share on its own (carry-over has its own tests, QT-13).
  const carry = config.limits.carryMaxDays;
  config.limits.carryMaxDays = 1;
  let res;
  try {
    res = await fetch(`${server.base}/uploads/${name}`);
  } finally {
    config.limits.carryMaxDays = carry;
  }
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("content-type").split(";")[0], "image/svg+xml");
  assert.equal(res.headers.get("cache-control"), "no-store");
  assert.ok(Number(res.headers.get("retry-after")) > 0);
  assert.match(await res.text(), /Photo back soon/);
  assert.match(res.headers.get("content-security-policy"), /sandbox/);
});

test("HD-15 audit rows from signed-out visitors are capped per address; the rest are counted in one flagged summary row", async () => {
  process.env.RATE_LIMIT = ""; // switch the caps on for this test
  resetAuditCap();
  try {
    const started = new Date();
    const cap = config.limits.auditAnonPerMin;
    const c = client();
    for (let i = 0; i < cap + 10; i++) await c.post("/login", { email: "x@example.test", password: "y" }); // no CSRF token
    // Rejections are logged without making the response wait: give the writes a moment.
    const count = async () => (await db.query("SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'csrf.rejected' AND created_at >= $1", [started])).rows[0].n;
    let written = 0;
    for (let i = 0; i < 40 && written < cap; i++) { await new Promise(r => setTimeout(r, 50)); written = await count(); }
    await new Promise(r => setTimeout(r, 200));
    assert.equal(await count(), cap, "exactly the cap was written, no more");
    await flushAuditSummary(true);
    const { rows: [summary] } = await db.query("SELECT details, flagged FROM audit_log WHERE action = 'audit.suppressed' AND created_at >= $1", [started]);
    assert.equal(summary.flagged, true);
    assert.equal(summary.details.count, 10);
    assert.equal(summary.details.actions["csrf.rejected"], 10);
  } finally {
    process.env.RATE_LIMIT = "off";
    resetAuditCap();
  }
});

test("HD-16 the database refuses to purge audit rows younger than its floors (30 days, 90 flagged), and purges older ones", async () => {
  // The audit log is append-only, so rows from an earlier run stay. Every run
  // therefore marks its own rows and looks only at those.
  const run = Date.now().toString(36);
  const insert = (action, days, flagged) => db.query(
    "INSERT INTO audit_log (action, details, flagged, created_at) VALUES ($1, '{}', $2, NOW() - make_interval(days => $3))",
    [`test.purge.${action}.${run}`, flagged, days],
  );
  await insert("recent", 10, false);
  await insert("old", 40, false);
  await insert("flagged_recent", 40, true);
  await insert("flagged_old", 100, true);
  await assert.rejects(db.query("SELECT purge_audit_log(1, 1)"), /below the minimum/);
  await db.query("SELECT purge_audit_log(30, 90)");
  const { rows } = await db.query("SELECT action FROM audit_log WHERE action LIKE $1 ORDER BY action", [`test.purge.%.${run}`]);
  assert.deepEqual(rows.map(r => r.action), [`test.purge.flagged_recent.${run}`, `test.purge.recent.${run}`]);
});

test("HD-17 the daily email budget keeps a reserve for sign-in codes and security mail", async () => {
  const { emailDailyBudget: budget, emailReserve: reserve } = config.limits;
  await db.query(
    "INSERT INTO daily_counters (day, name, count) VALUES ((NOW() AT TIME ZONE 'UTC')::date, 'email', $1)",
    [budget - reserve],
  );
  assert.equal(await withinBudget(false), false, "ordinary mail stops at the reserve");
  assert.equal(await withinBudget(true), true, "security mail can still use the reserve");
  await db.query("UPDATE daily_counters SET count = $1 WHERE name = 'email'", [budget]);
  assert.equal(await withinBudget(true), false, "nothing goes past the whole budget");
});

// ------------------------------------------------------------ XSS and CSRF edge cases

test("HD-18 script in a recipe title is escaped on the edit form (attribute) and on the admin reports page", async () => {
  const owner = await createUser();
  const admin = await createUser({ role: "admin" });
  const payload = `"><script>alert(1)</script><img src=x onerror=alert(2)>`;
  const recipe = await createRecipe(owner.user_id, { title: payload });
  await db.query("INSERT INTO comments (recipe_id, user_id, body) VALUES ($1, $2, $3)", [recipe.recipe_id, owner.user_id, payload]);
  const { rows: [cm] } = await db.query("SELECT comment_id FROM comments");
  await db.query("INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES ($1, 'comment', $2, $3)", [admin.user_id, cm.comment_id, payload]);
  const c = client();
  await c.login(owner);
  const edit = await c.get(`/recipes/${recipe.recipe_id}/edit`);
  assert.equal(edit.status, 200);
  assert.ok(!edit.text.includes("<script>alert(1)") && !edit.text.includes("<img src=x"), "edit form escapes the value");
  assert.match(edit.text, /&#34;&gt;&lt;script&gt;|&quot;&gt;&lt;script&gt;/);
  const a = client();
  await a.login(admin);
  const reports = await a.get("/admin/reports");
  assert.equal(reports.status, 200);
  assert.ok(!reports.text.includes("<script>alert(1)") && !reports.text.includes("<img src=x"), "admin page escapes reports and comments");
});

test("HD-19 a request with no Origin still needs the token, and Sec-Fetch-Site: cross-site is refused even with one", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/account");
  const token = c.csrf();
  const raw = (headers, body) => fetch(`${server.base}/account/sessions/revoke`, {
    method: "POST", redirect: "manual",
    headers: { "User-Agent": c.userAgent, Cookie: c.cookieHeader(), "Content-Type": "application/x-www-form-urlencoded", ...headers },
    body: new URLSearchParams(body),
  });
  assert.equal((await raw({}, {})).status, 403, "no Origin and no token");
  assert.equal((await raw({ "Sec-Fetch-Site": "cross-site" }, { _csrf: token })).status, 403, "cross-site even with the token");
  assert.equal((await raw({}, { _csrf: token })).status, 303, "no Origin but a valid token (old browsers) works");
});

test("HD-20 security.txt gives a contact and an expiry when SECURITY_CONTACT is set", async () => {
  const saved = process.env.SECURITY_CONTACT;
  process.env.SECURITY_CONTACT = "security@example.test";
  try {
    const res = await client().get("/.well-known/security.txt");
    assert.equal(res.status, 200);
    assert.match(res.text, /^Contact: mailto:security@example\.test$/m);
    const expires = Date.parse(res.text.match(/^Expires: (.+)$/m)[1]);
    assert.ok(expires > Date.now() && expires < Date.now() + 366 * 24 * 3600 * 1000, "expires within a year (RFC 9116)");
  } finally {
    if (saved === undefined) delete process.env.SECURITY_CONTACT; else process.env.SECURITY_CONTACT = saved;
  }
});

test("HD-21 path traversal can't reach source or secret files", async () => {
  for (const path of ["/..%2fpackage.json", "/%2e%2e/index.js", "/styles/..%2f..%2f.env", "/uploads/..%2f..%2fconfig.js", "/.env", "/.git/config"]) {
    const res = await fetch(`${server.base}${path}`);
    const text = await res.text();
    assert.ok([400, 403, 404].includes(res.status), `${path} -> ${res.status}`);
    assert.doesNotMatch(text, /"dependencies"|import express|ENCRYPTION_KEY|\[core\]/, path);
  }
});

// ------------------------------------------------------------ legal requirements

test("HD-22 sign-up needs the age and terms agreement (checked on the server), and records which version was accepted", async () => {
  const c = client();
  await c.get("/signup");
  const fields = { _csrf: c.csrf(), firstName: "Ada", lastName: "Byron", email: "ada@example.test", password: "violin river teapot", passwordConfirm: "violin river teapot" };
  const refused = await c.post("/signup", fields);
  assert.equal(refused.status, 400);
  assert.match(refused.text, /13 or older and agree to the terms/);
  assert.equal((await db.query("SELECT 1 FROM users")).rows.length, 0, "no account without agreement");
  const { TERMS_VERSION } = await import("../../utils/legal.js");
  const ok = await c.post("/signup", { ...fields, agree: "on" });
  assert.equal(ok.status, 200);
  const { rows: [u] } = await db.query("SELECT terms_version, terms_accepted_at FROM users");
  assert.equal(u.terms_version, TERMS_VERSION);
  assert.ok(u.terms_accepted_at instanceof Date);
});

test("HD-23 the privacy notice and terms are public, linked from every page, and state the facts the law requires", async () => {
  const privacy = await client().get("/privacy");
  assert.equal(privacy.status, 200);
  for (const required of [/data controller/, /Lawful basis/, /Contract/, /Legitimate interests/, /Kept for/,
    new RegExp(`${config.limits.auditKeepDays} days`), /ico\.org\.uk/, /13 or older/, /strictly necessary/, /Brevo/, /Neon/, /Render/]) {
    assert.match(privacy.text, required, `privacy notice states ${required}`);
  }
  const terms = await client().get("/terms");
  assert.equal(terms.status, 200);
  for (const required of [/Report/, /Complaints and appeals/, /within 30 days/, /England and Wales/, /statutory rights/, /13 or older/]) {
    assert.match(terms.text, required, `terms state ${required}`);
  }
  const home = await client().get("/");
  assert.match(home.text, /href="\/privacy"/);
  assert.match(home.text, /href="\/terms"/);
  assert.doesNotMatch(home.text, /CMP-6045B/, "the footer describes the live site, not the assessment");
});

test("HD-24 a link with broken %-encoding gets a plain 400 page and is not logged as a server error", async () => {
  const logged = [];
  const original = console.error;
  console.error = (...args) => logged.push(args.join(" "));
  try {
    for (const path of ["/verify-email/%E0%A4%A", "/recipes/%E0%A4", "/u/%ZZ", "/reset-password/%C0"]) {
      const res = await new Client(server.base).get(path);
      assert.equal(res.status, 400, path);
      assert.match(res.text, /That link isn(&#39;|')t valid/);
      assert.doesNotMatch(res.text, /URIError|at .*\.js:\d+/, "no error details shown");
    }
  } finally {
    console.error = original;
  }
  assert.deepEqual(logged, [], "nothing written to the server log");
});

test("HD-25 the privacy notice's retention figures come from the live settings, not typed-in numbers", async () => {
  const text = (await new Client(server.base).get("/privacy")).text;
  assert.match(text, new RegExp(`never confirmed are removed after ${config.limits.unconfirmedDays} days`));
  assert.match(text, new RegExp(`Ordinary entries ${config.limits.auditKeepDays} days, flagged security events ${config.limits.auditKeepFlaggedDays} days`));
  assert.match(text, /never the address itself/, "says how rate-limit counts are kept");
  assert.match(text, /one inbox has one account/);
});
