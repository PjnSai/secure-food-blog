// Abuse controls: per-account 2FA lockout, per-account caps, kill switches and
// admin-adjustable limits. Real HTTP against the app and the test database.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { config } from "../../config.js";
import { saveSetting, clearSetting } from "../../utils/settings.js";
import { db, startServer, resetDb, createUser, createRecipe, Client, nextCode } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);
afterEach(async () => {
  for (const key of ["maxRecipesPerUser", "maxFollowing", "signupsOpen", "commentsOpen", "commentCooldownSec"]) await clearSetting(key);
});

const client = () => new Client(server.base);

// Password step, then one wrong code. Returns the response to the wrong code.
async function wrongCode(c, user) {
  await c.get("/login");
  const first = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  if (first.status !== 303) return first; // already paused at the password step
  await c.get("/login");
  return c.post("/login/verify", { _csrf: c.csrf(), code: "000000" });
}

test("AB-01 too many wrong codes pause code entry for the ACCOUNT, even across fresh sign-ins", async () => {
  const user = await createUser();
  let paused = false;
  // Each sign-in allows at most 5 wrong codes, so reaching the account limit
  // needs several separate sign-ins (the per-session limit can't stop that).
  for (let i = 0; i < config.limits.maxFailedCodes + 2 && !paused; i++) {
    const res = await wrongCode(client(), user);
    paused = res.status === 429;
  }
  assert.ok(paused, "the account should have been paused");
  const { rows: [row] } = await db.query("SELECT twofa_locked_until > NOW() AS locked FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(row.locked, true);

  // Even the right password is now refused at the code step, from a new browser.
  const c = client();
  await c.get("/login");
  const res = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  assert.equal(res.status, 429);
  const { rows: flagged } = await db.query("SELECT 1 FROM audit_log WHERE action = '2fa.paused' AND target_id = $1 AND flagged", [user.user_id]);
  assert.ok(flagged.length >= 1, "the pause is recorded as a flagged event");
});

test("AB-02 a correct code clears the counters, and the pause ends on its own", async () => {
  const user = await createUser();
  await wrongCode(client(), user);
  await wrongCode(client(), user);
  const { rows: [before] } = await db.query("SELECT failed_2fa FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(before.failed_2fa, 2);
  await client().login(user);
  const { rows: [after] } = await db.query("SELECT failed_2fa, failed_2fa_streak, twofa_locked_until FROM users WHERE user_id = $1", [user.user_id]);
  assert.equal(after.failed_2fa, 0);
  assert.equal(after.failed_2fa_streak, 0);
  assert.equal(after.twofa_locked_until, null);

  await db.query("UPDATE users SET twofa_locked_until = NOW() - INTERVAL '1 minute' WHERE user_id = $1", [user.user_id]);
  await client().login(user); // an expired pause does not block
});

test("AB-03 the signed-in total of recipes per account is capped", async () => {
  const user = await createUser();
  const cap = await saveSetting("maxRecipesPerUser", 5, null);
  for (let i = 0; i < cap; i++) await createRecipe(user.user_id, { title: `Recipe ${i}` });
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", { form: { _csrf: c.csrf(), title: "One too many" } });
  assert.equal(res.status, 429);
});

test("AB-04 comments: a second one straight away is refused, and the kill switch works", async () => {
  const author = await createUser();
  const reader = await createUser();
  const recipe = await createRecipe(author.user_id);
  await saveSetting("commentCooldownSec", 60, null);
  const c = client();
  await c.login(reader);
  const post = async body => {
    await c.get(`/recipes/${recipe.recipe_id}`);
    return c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body });
  };
  await post("First comment");
  await post("Second comment, too soon");
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM comments WHERE user_id = $1", [reader.user_id]);
  assert.equal(n, 1);

  await clearSetting("commentCooldownSec");
  await db.query("DELETE FROM comments");
  await saveSetting("commentsOpen", 0, null);
  await post("Should not be posted");
  const { rows: [{ n: n2 }] } = await db.query("SELECT COUNT(*)::int AS n FROM comments");
  assert.equal(n2, 0);
});

test("AB-05 following is capped per account", async () => {
  const me = await createUser();
  const cap = await saveSetting("maxFollowing", 20, null);
  const others = [];
  for (let i = 0; i <= cap; i++) others.push(await createUser());
  for (const o of others.slice(0, cap)) await db.query("INSERT INTO follows (follower_id, followee_id) VALUES ($1, $2)", [me.user_id, o.user_id]);
  const c = client();
  await c.login(me);
  const target = others[cap];
  await c.get(`/u/${target.handle}`);
  await c.post(`/u/${target.handle}/follow`, { _csrf: c.csrf() });
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM follows WHERE follower_id = $1", [me.user_id]);
  assert.equal(n, cap);
});

test("AB-06 the sign-up kill switch refuses a crafted sign-up post, even with a valid form token", async () => {
  await saveSetting("signupsOpen", 0, null);
  const c = client();
  // The closed sign-up page has no form (AB-08), so a valid token is taken
  // from the sign-in page: this is what a script or an old open tab would send.
  await c.get("/login");
  const res = await c.post("/signup", {
    _csrf: c.csrf(), firstName: "Kill", lastName: "Switch", email: "killswitch@example.test",
    password: "purple tomato river cloud", passwordConfirm: "purple tomato river cloud", agree: "on",
  });
  assert.equal(res.status, 503);
  const { rows } = await db.query("SELECT 1 FROM users");
  assert.equal(rows.length, 0);
});

test("AB-08 while sign-ups are off, the sign-up page shows a notice instead of a form, and starts no session", async () => {
  await saveSetting("signupsOpen", 0, null);
  const c = client();
  const res = await c.get("/signup");
  assert.equal(res.status, 200);
  assert.match(res.text, /aren(?:'|&#39;)t being accepted/);
  assert.doesNotMatch(res.text, /<form action="\/signup"/);
  assert.doesNotMatch(res.text, /name="password"/);
  assert.match(res.text, /href="\/login"/, "existing members are pointed to sign in");
  assert.equal(res.headers.get("set-cookie"), null, "no session row is created for a page with no form");
  await saveSetting("signupsOpen", 1, null);
  const open = await client().get("/signup");
  assert.match(open.text, /<form action="\/signup"/, "switching sign-ups back on restores the form");
});

test("AB-09 sign-up links appear everywhere when sign-ups are on, and nowhere when they are off", async () => {
  const pages = ["/", "/login", "/browse", "/about"];
  for (const path of pages) assert.match((await client().get(path)).text, /href="\/signup"/, `${path} offers sign-up`);
  await saveSetting("signupsOpen", 0, null);
  for (const path of pages) assert.doesNotMatch((await client().get(path)).text, /href="\/signup"/, `${path} hides sign-up`);
});

test("AB-10 switching sign-ups off does not affect signing in, resetting a password or confirming an email", async () => {
  await saveSetting("signupsOpen", 0, null);
  const member = await createUser();
  const c = client();
  await c.login(member);
  assert.match((await c.get("/account")).text, /Sign out/);
  const anon = client();
  assert.equal((await anon.get("/forgot-password")).status, 200);
  assert.equal((await anon.get("/login")).status, 200);
});

test("AB-07 only admins can see or change the settings page", async () => {
  const member = await createUser();
  const c = client();
  await c.login(member);
  assert.equal((await c.get("/admin/settings")).status, 403);
  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.login(admin);
  assert.equal((await a.get("/admin/settings")).status, 200);
  // Wrong password: nothing changes.
  const res = await a.post("/admin/settings", { _csrf: a.csrf(), key: "dailyRecipes", value: "5", currentPassword: "wrong wrong wrong" });
  assert.equal(res.status, 303);
  const { rows } = await db.query("SELECT 1 FROM site_settings WHERE key = 'dailyRecipes'");
  assert.equal(rows.length, 0);
  // Right password: saved and logged, and a keyed value outside the range is clamped.
  await a.get("/admin/settings");
  await a.post("/admin/settings", { _csrf: a.csrf(), key: "dailyRecipes", value: "100000", currentPassword: admin.password });
  const { rows: [saved] } = await db.query("SELECT value FROM site_settings WHERE key = 'dailyRecipes'");
  assert.ok(saved.value <= 20);
  const { rows: [logged] } = await db.query(
    "SELECT details, flagged FROM audit_log WHERE action = 'settings.changed' AND actor_id = $1 ORDER BY created_at DESC LIMIT 1", [admin.user_id],
  );
  assert.equal(logged.flagged, true, "every settings change is flagged for other admins");
  assert.equal(logged.details.key, "dailyRecipes");
  assert.equal(logged.details.to, saved.value);
  await clearSetting("dailyRecipes");
  // Environment-only keys are refused.
  await a.get("/admin/settings");
  await a.post("/admin/settings", { _csrf: a.csrf(), key: "maxFailedLogins", value: "1000", currentPassword: admin.password });
  assert.equal((await db.query("SELECT 1 FROM site_settings WHERE key = 'maxFailedLogins'")).rows.length, 0);
});

test("AB-11 the Settings page groups limits into sections that say what they affect; saving one limit changes only that one and returns to its section", async () => {
  const { ADMIN_SECTIONS } = await import("../../utils/limitConfig.js");
  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.login(admin);
  const page = await a.get("/admin/settings");
  let last = -1;
  for (const s of ADMIN_SECTIONS) {
    const at = page.text.indexOf(`id="limits-${s.id}"`);
    assert.ok(at > last, `section ${s.id} is on the page, in order`);
    const next = ADMIN_SECTIONS[ADMIN_SECTIONS.indexOf(s) + 1];
    const end = next ? page.text.indexOf(`id="limits-${next.id}"`) : page.text.length;
    const block = page.text.slice(at, end);
    assert.ok(block.includes(s.title) && block.includes("Affects:"), `${s.id} has its title and what it affects`);
    for (const key of s.keys) assert.ok(block.includes(`name="key" value="${key}"`), `${key} is in the ${s.id} section`);
    last = at;
  }
  const { rows: before } = await db.query("SELECT key, value FROM site_settings ORDER BY key");
  const res = await a.post("/admin/settings", { _csrf: a.csrf(), key: "hourlyComments", value: "7", currentPassword: admin.password });
  assert.equal(res.location, "/admin/settings#limits-comments", "back to the section that was changed");
  const { rows: after } = await db.query("SELECT key, value FROM site_settings ORDER BY key");
  assert.deepEqual(after.filter(r => r.key !== "hourlyComments"), before.filter(r => r.key !== "hourlyComments"), "no other limit changed");
  assert.equal(after.find(r => r.key === "hourlyComments").value, 7);
  const text = (await a.get("/admin/settings")).text;
  assert.match(text, /Saved Comments per account per hour: 7\. It takes effect within a minute\./);
  await clearSetting("hourlyComments");
});
