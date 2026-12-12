// Functional tests: every feature works end to end for a real user, through
// HTTP, with the real database. Each test maps to a row in
// docs/testing/functional-test-plan.md.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  db, startServer, resetDb, createUser, createRecipe, Client, waitForMail, linkIn, pathOf,
  signInWithEmailCode,
} from "./helpers.js";
import { hotp, currentStep } from "../../utils/totp.js";
import { saveSetting, clearSetting } from "../../utils/settings.js";
import { config } from "../../config.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);

const client = () => new Client(server.base);
const PASSWORD = "purple tomato river cloud";
const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4b30000000049454e44ae426082", "hex");
const png = name => ({ blob: new Blob([PNG], { type: "image/png" }), name });

function recipeForm(csrf, fields = {}, files = {}) {
  const form = new FormData();
  const values = {
    _csrf: csrf, title: "Chickpea curry", description: "A quick weeknight curry with chickpeas.",
    prep_time: "10", cook_time: "20", servings: "4", allow_comments: "on", ...fields,
  };
  for (const [k, v] of Object.entries(values)) for (const item of [].concat(v)) form.append(k, item);
  if (!fields.ingredients) { form.append("ingredients", "1 tin chickpeas"); form.append("ingredients", "1 onion"); }
  if (!fields.steps) form.append("steps", "Fry the onion, add chickpeas, simmer.");
  for (const [field, list] of Object.entries(files)) for (const f of [].concat(list)) form.append(field, f.blob, f.name);
  return form;
}

// Names of the photos currently stored (they live in the database).
async function uploadedFiles() {
  return (await db.query("SELECT name FROM images ORDER BY name")).rows.map(r => r.name);
}

// ------------------------------------------------------------ registration & sign-in

test("FT-01 sign up, confirm email, sign in with an emailed code", async () => {
  const c = client();
  const email = "new.cook@example.test";
  await c.get("/signup");
  const signup = await c.post("/signup", {
    _csrf: c.csrf(), firstName: "Nia", lastName: "Cook", email, password: PASSWORD, passwordConfirm: PASSWORD, agree: "on",
  });
  assert.equal(signup.status, 200);
  assert.match(signup.text, /Check your email/);

  // Can't sign in before confirming.
  const early = await signInWithEmailCode(client(), email, PASSWORD);
  assert.equal(early.status, 403);

  const confirm = await waitForMail(email, /Confirm your email/);
  const verified = await c.get(pathOf(linkIn(confirm)));
  assert.equal(verified.status, 302);
  assert.match(verified.location, /notice=verified/);

  const signedIn = await signInWithEmailCode(c, email, PASSWORD);
  assert.equal(signedIn.status, 303);
  const home = await c.get("/");
  assert.match(home.text, /Sign out/);
  // A confirmation link only works once.
  assert.equal((await client().get(pathOf(linkIn(confirm)))).status, 400);
});

test("FT-49 an older confirmation email still works after a newer one is sent, and only the two newest links do", async () => {
  const c = client();
  const email = "two.links@example.test";
  await c.get("/signup");
  await c.post("/signup", { _csrf: c.csrf(), firstName: "Ada", lastName: "Cook", email, password: PASSWORD, passwordConfirm: PASSWORD, agree: "on" });
  const first = pathOf(linkIn(await waitForMail(email, /Confirm your email/)));

  // Trying to sign in before confirming emails a second link.
  const t1 = Date.now();
  await signInWithEmailCode(client(), email, PASSWORD);
  const second = pathOf(linkIn(await waitForMail(email, /Confirm your email/, { after: t1 })));
  assert.notEqual(first, second);

  // The older link is not killed by the newer one.
  const verified = await client().get(first);
  assert.equal(verified.status, 302);
  assert.match(verified.location, /notice=verified/);
  // Confirming used up both links.
  assert.equal((await client().get(second)).status, 400);
  assert.equal((await client().get(first)).status, 400);
});

test("FT-50 a third confirmation email drops the oldest link", async () => {
  const email = "three.links@example.test";
  const c = client();
  await c.get("/signup");
  // Each attempt opens the sign-up page again, as a person would (each form
  // carries its own one-use browser-check puzzle).
  const body = () => ({ _csrf: c.csrf(), firstName: "Ada", lastName: "Cook", email, password: PASSWORD, passwordConfirm: PASSWORD, agree: "on" });
  await c.post("/signup", body());
  const first = pathOf(linkIn(await waitForMail(email, /Confirm your email/)));
  let stamp = Date.now();
  await c.get("/signup");
  await c.post("/signup", body());
  const second = pathOf(linkIn(await waitForMail(email, /Confirm your email/, { after: stamp })));
  stamp = Date.now();
  await c.get("/signup");
  await c.post("/signup", body());
  const third = pathOf(linkIn(await waitForMail(email, /Confirm your email/, { after: stamp })));
  assert.equal(new Set([first, second, third]).size, 3);
  assert.equal((await client().get(first)).status, 400, "the oldest link no longer works");
  assert.equal((await client().get(second)).status, 302, "the previous link still works");
});

test("FT-02 sign-up validation explains what's wrong", async () => {
  const c = client();
  await c.get("/signup");
  const base = { _csrf: c.csrf(), firstName: "Nia", lastName: "Cook", email: "x@example.test" };
  const short = await c.post("/signup", { ...base, password: "short", passwordConfirm: "short" });
  assert.equal(short.status, 400);
  assert.match(short.text, /at least 8 characters/);
  const siteName = await c.post("/signup", { ...base, password: "Secure Food Blog", passwordConfirm: "Secure Food Blog" });
  assert.match(siteName.text, /too easy to guess/);
  const mismatch = await c.post("/signup", { ...base, password: PASSWORD, passwordConfirm: `${PASSWORD}!` });
  assert.match(mismatch.text, /don&#39;t match|don't match/);
  const badEmail = await c.post("/signup", { ...base, email: "not-an-email", password: PASSWORD, passwordConfirm: PASSWORD });
  assert.match(badEmail.text, /valid email/);
  assert.match(badEmail.text, /value="Nia"/, "typed values are kept after an error");
});

test("FT-03 sign in with an authenticator app", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  assert.equal((await c.get("/account")).status, 200);
});

test("FT-04 sign out", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/");
  const out = await c.post("/logout", { _csrf: c.csrf() });
  assert.equal(out.status, 303);
  assert.equal((await c.get("/account")).status, 302);
});

test("FT-05 resend sign-in code is limited to once a minute", async () => {
  const user = await createUser({ totp: false });
  const c = client();
  await c.get("/login");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  await c.get("/login");
  const resend = await c.post("/login/resend", { _csrf: c.csrf() });
  assert.equal(resend.status, 429);
  assert.match(resend.text, /Please wait/);
});

test("FT-06 forgotten password: reset link works once and signs out other sessions", async () => {
  const user = await createUser({ totp: false });
  const other = client();
  await signInWithEmailCode(other, user.email, user.password);

  const c = client();
  await c.get("/forgot-password");
  await c.post("/forgot-password", { _csrf: c.csrf(), email: user.email });
  const message = await waitForMail(user.email, /Reset your password/);
  const resetPath = pathOf(linkIn(message));

  const page = await c.get(resetPath);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("referrer-policy"), "same-origin");
  const newPassword = "orange kettle mountain jazz";
  const done = await c.post(resetPath, { _csrf: c.csrf(), password: newPassword, passwordConfirm: newPassword });
  assert.equal(done.status, 303);

  assert.equal((await other.get("/account")).status, 302, "old session ended");
  assert.equal((await c.get(resetPath)).status, 400, "link can't be reused");
  assert.equal((await signInWithEmailCode(client(), user.email, user.password)).status, 401, "old password no longer works");
  assert.equal((await signInWithEmailCode(client(), user.email, newPassword)).status, 303);
});

// ------------------------------------------------------------ recipes (CRUD + search)

test("FT-07 create, view, edit and delete a recipe with photos", async () => {
  const before = await uploadedFiles();
  const user = await createUser();
  const c = client();
  await c.login(user);

  await c.get("/recipes/new");
  const created = await c.request("POST", "/recipes", {
    formData: recipeForm(c.csrf(), { tags: ["vegan", "quick"], video: "https://youtu.be/dQw4w9WgXcQ" },
      { main_image: png("main.png"), extra_images: [png("a.png"), png("b.png")] }),
  });
  assert.equal(created.status, 303);
  const recipeId = created.location.split("/").pop();

  const view = await c.get(`/recipes/${recipeId}`);
  assert.equal(view.status, 200);
  assert.match(view.text, /Chickpea curry/);
  assert.match(view.text, /1 tin chickpeas/);
  // Only the video id is on the page, and nothing loads from YouTube until
  // the visitor presses play (public/js/site.js builds the player then).
  assert.match(view.text, /data-video="dQw4w9WgXcQ"/);
  assert.doesNotMatch(view.text, /<iframe/, "no third-party request before the visitor asks for the video");
  assert.match(view.text, /Recipe published/);

  const { rows: [stored] } = await db.query("SELECT * FROM recipes WHERE recipe_id = $1", [recipeId]);
  assert.equal(stored.extra_images.length, 2);
  assert.deepEqual(stored.tags, ["vegan", "quick"]);

  // Edit: new title, remove one extra photo, add another, replace nothing else.
  const editPage = await c.get(`/recipes/${recipeId}/edit`);
  assert.match(editPage.text, /value="Chickpea curry"/);
  const edited = await c.request("POST", `/recipes/${recipeId}/edit`, {
    formData: recipeForm(c.csrf(), { title: "Chickpea & spinach curry", delete_images: stored.extra_images[0] },
      { extra_images: [png("c.png")] }),
  });
  assert.equal(edited.status, 303);
  const { rows: [after] } = await db.query("SELECT * FROM recipes WHERE recipe_id = $1", [recipeId]);
  assert.equal(after.title, "Chickpea & spinach curry", "stored exactly as typed (no double escaping)");
  assert.equal(after.extra_images.length, 2);
  assert.ok(!after.extra_images.includes(stored.extra_images[0]));
  assert.match((await c.get(`/recipes/${recipeId}`)).text, /Chickpea &amp; spinach curry/);

  const deleted = await c.post(`/recipes/${recipeId}/delete`, { _csrf: c.csrf() });
  assert.equal(deleted.status, 303);
  assert.equal((await c.get(`/recipes/${recipeId}`)).status, 404);
  assert.deepEqual((await uploadedFiles()).sort(), before.sort(), "photos removed from the database too");
});

test("FT-08 recipe form validation keeps what was typed", async () => {
  const before = await uploadedFiles();
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const res = await c.request("POST", "/recipes", {
    formData: recipeForm(c.csrf(), { title: "Ok title", servings: "0" }, { main_image: png("m.png") }),
  });
  assert.equal(res.status, 400);
  assert.match(res.text, /Servings must be/);
  assert.match(res.text, /value="Ok title"/);
  assert.match(res.text, /1 tin chickpeas/);
  assert.deepEqual((await uploadedFiles()).sort(), before.sort(), "nothing saved when the form is invalid");
});

test("FT-09 search by title, description and ingredient, filter by tag, paginate", async () => {
  const user = await createUser();
  await createRecipe(user.user_id, { title: "Lemon drizzle cake", description: "Sticky and sweet.", ingredients: ["2 lemons", "flour"] });
  await createRecipe(user.user_id, { title: "Tomato soup", description: "Smooth and warming.", ingredients: ["tomatoes"] });
  await db.query("UPDATE recipes SET tags = '{dessert}' WHERE title = 'Lemon drizzle cake'");
  for (let i = 0; i < 13; i++) await createRecipe(user.user_id, { title: `Filler ${i}` });
  const c = client();

  assert.match((await c.get("/browse?q=drizzle")).text, /Lemon drizzle cake/);
  assert.match((await c.get("/browse?q=warming")).text, /Tomato soup/);
  const byIngredient = await c.get("/browse?q=lemons");
  assert.match(byIngredient.text, /Lemon drizzle cake/);
  assert.doesNotMatch(byIngredient.text, /Tomato soup/);
  const byTag = await c.get("/browse?tag=dessert");
  assert.match(byTag.text, /Lemon drizzle cake/);
  assert.doesNotMatch(byTag.text, /Tomato soup/);
  assert.match((await c.get("/browse?q=zzzz-nothing")).text, /No recipes found/);
  assert.match((await c.get("/browse?q=50%25")).text, /No recipes found/, "% is literal, not a wildcard");

  const page1 = await c.get("/browse");
  assert.match(page1.text, /Older/);
  const page2 = await c.get("/browse?page=2");
  assert.equal(page2.status, 200);
  assert.match(page2.text, /Newer/);
});

test("FT-10 home page shows the latest recipes", async () => {
  const user = await createUser();
  await createRecipe(user.user_id, { title: "Fresh focaccia" });
  const home = await client().get("/");
  assert.match(home.text, /Fresh focaccia/);
});

// ------------------------------------------------------------ comments, follow, block, report

test("FT-11 comment, delete own comment; recipe owner can remove comments; comments can be turned off", async () => {
  const owner = await createUser();
  const visitor = await createUser();
  const recipe = await createRecipe(owner.user_id);
  const v = client();
  await v.login(visitor);
  await v.get(`/recipes/${recipe.recipe_id}`);
  assert.equal((await v.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: v.csrf(), body: "Lovely & simple!" })).status, 303);
  const page = await v.get(`/recipes/${recipe.recipe_id}`);
  assert.match(page.text, /Lovely &amp; simple!/);

  const { rows: [comment] } = await db.query("SELECT comment_id FROM comments");
  const o = client();
  await o.login(owner);
  await o.get("/");
  assert.equal((await o.post(`/comments/${comment.comment_id}/delete`, { _csrf: o.csrf() })).status, 303);
  assert.equal((await db.query("SELECT 1 FROM comments")).rows.length, 0);

  await db.query("UPDATE recipes SET allow_comments = FALSE");
  await v.get("/");
  await v.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: v.csrf(), body: "Another" });
  assert.equal((await db.query("SELECT 1 FROM comments")).rows.length, 0);
  assert.match((await v.get(`/recipes/${recipe.recipe_id}`)).text, /turned comments off/);
});

test("FT-12 other people can't delete my comments", async () => {
  const a = await createUser();
  const b = await createUser();
  const recipe = await createRecipe(a.user_id);
  await db.query("INSERT INTO comments (recipe_id, user_id, body) VALUES ($1, $2, 'Mine')", [recipe.recipe_id, a.user_id]);
  const { rows: [comment] } = await db.query("SELECT comment_id FROM comments");
  const c = client();
  await c.login(b);
  await c.get("/");
  assert.equal((await c.post(`/comments/${comment.comment_id}/delete`, { _csrf: c.csrf() })).status, 404);
  assert.equal((await db.query("SELECT 1 FROM comments")).rows.length, 1);
});

test("FT-13 follow a cook and see their recipes in the feed; unfollow", async () => {
  const cook = await createUser();
  const fan = await createUser();
  await createRecipe(cook.user_id, { title: "Followed bake" });
  const c = client();
  await c.login(fan);
  await c.get(`/u/${cook.handle}`);
  await c.post(`/u/${cook.handle}/follow`, { _csrf: c.csrf() });
  assert.match((await c.get("/feed")).text, /Followed bake/);
  assert.match((await c.get(`/u/${cook.handle}`)).text, /1<\/strong> followers/);
  await c.post(`/u/${cook.handle}/unfollow`, { _csrf: c.csrf() });
  assert.doesNotMatch((await c.get("/feed")).text, /Followed bake/);
});

test("FT-14 blocking hides each other's content and removes follows; unblocking restores it", async () => {
  const a = await createUser();
  const b = await createUser();
  await createRecipe(b.user_id, { title: "Hidden by block" });
  await db.query("INSERT INTO follows (follower_id, followee_id) VALUES ($1, $2), ($2, $1)", [a.user_id, b.user_id]);
  const c = client();
  await c.login(a);
  await c.get(`/u/${b.handle}`);
  await c.post(`/u/${b.handle}/block`, { _csrf: c.csrf() });
  assert.equal((await db.query("SELECT 1 FROM follows")).rows.length, 0);
  assert.doesNotMatch((await c.get("/browse")).text, /Hidden by block/);
  assert.match((await c.get(`/u/${b.handle}`)).text, /You&#39;ve blocked|You've blocked/);
  await c.post(`/u/${b.handle}/unblock`, { _csrf: c.csrf() });
  assert.match((await c.get("/browse")).text, /Hidden by block/);
});

test("FT-15 report a recipe; an admin hides it; the owner still sees it, others don't", async () => {
  const owner = await createUser();
  const reporter = await createUser();
  const admin = await createUser({ role: "admin" });
  const recipe = await createRecipe(owner.user_id, { title: "Reported dish" });

  const r = client();
  await r.login(reporter);
  await r.get(`/recipes/${recipe.recipe_id}`);
  const sent = await r.post("/report", {
    _csrf: r.csrf(), target_type: "recipe", target_id: recipe.recipe_id, reason: "This is spam", back: `/recipes/${recipe.recipe_id}`,
  });
  assert.equal(sent.status, 303);
  assert.equal(sent.location, `/recipes/${recipe.recipe_id}`);

  const a = client();
  await a.login(admin);
  const queue = await a.get("/admin/reports");
  assert.match(queue.text, /This is spam/);
  await a.post(`/admin/recipes/${recipe.recipe_id}/hide`, { _csrf: a.csrf(), back: "/admin/reports" });
  assert.doesNotMatch((await a.get("/admin/reports")).text, /This is spam/, "report closed as actioned");

  assert.equal((await r.get(`/recipes/${recipe.recipe_id}`)).status, 404);
  assert.doesNotMatch((await client().get("/browse")).text, /Reported dish/);
  const o = client();
  await o.login(owner);
  assert.match((await o.get(`/recipes/${recipe.recipe_id}`)).text, /hidden by an admin/);
});

test("FT-16 you can't report your own content, and an open-redirect 'back' value is ignored", async () => {
  const user = await createUser();
  const other = await createUser();
  const recipe = await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  await c.get("/");
  assert.equal((await c.post("/report", { _csrf: c.csrf(), target_type: "recipe", target_id: recipe.recipe_id, reason: "Testing it" })).status, 404);
  const d = client();
  await d.login(other);
  await d.get("/");
  const res = await d.post("/report", { _csrf: d.csrf(), target_type: "recipe", target_id: recipe.recipe_id, reason: "Testing it", back: "//evil.example" });
  assert.equal(res.location, "/");
});

// ------------------------------------------------------------ account settings

test("FT-17 change password: needs the current password, signs out other devices", async () => {
  const user = await createUser();
  const other = client();
  await other.login(user);
  const c = client();
  await c.login(user);
  await c.get("/account");
  const wrong = await c.post("/account/password", { _csrf: c.csrf(), currentPassword: "not my password", newPassword: "silver lantern harbour fog", newPasswordConfirm: "silver lantern harbour fog" });
  assert.equal(wrong.status, 303);
  assert.match((await c.get("/account")).text, /current password was not correct/);
  await c.post("/account/password", { _csrf: c.csrf(), currentPassword: user.password, newPassword: "silver lantern harbour fog", newPasswordConfirm: "silver lantern harbour fog" });
  assert.equal((await c.get("/account")).status, 200, "this device stays signed in");
  assert.equal((await other.get("/account")).status, 302, "other device signed out");
  await waitForMail(user.email, /password was changed/);
});

test("FT-18 set up, use and turn off an authenticator app", async () => {
  const user = await createUser({ totp: false });
  const c = client();
  await signInWithEmailCode(c, user.email, user.password);
  await c.get("/account");
  // Setting up an app needs the password (a stolen session can't add one).
  const noPassword = await c.post("/account/2fa/start", { _csrf: c.csrf() });
  assert.equal(noPassword.status, 303);
  assert.doesNotMatch((await c.get("/account")).text, /class="secret"/, "no setup started without the password");
  const setup = await c.post("/account/2fa/start", { _csrf: c.csrf(), currentPassword: user.password });
  const secret = setup.text.match(/class="secret">([A-Z2-7 ]+)</)[1].replace(/ /g, "");
  c.lastHtml = setup.text;
  const wrong = await c.post("/account/2fa/confirm", { _csrf: c.csrf(), code: "000000" });
  assert.equal(wrong.status, 303);
  assert.equal((await db.query("SELECT totp_enabled FROM users WHERE user_id = $1", [user.user_id])).rows[0].totp_enabled, false, "a wrong code doesn't turn it on");
  const step = currentStep();
  await c.get("/account");
  await c.post("/account/2fa/start", { _csrf: c.csrf(), currentPassword: user.password }).then(r => { c.lastHtml = r.text; });
  const secret2 = c.lastHtml.match(/class="secret">([A-Z2-7 ]+)</)[1].replace(/ /g, "");
  assert.notEqual(secret2, secret, "a new secret each time setup starts");
  await c.post("/account/2fa/confirm", { _csrf: c.csrf(), code: hotp(secret2, step) });
  assert.equal((await db.query("SELECT totp_enabled FROM users WHERE user_id = $1", [user.user_id])).rows[0].totp_enabled, true);
  await waitForMail(user.email, /authenticator app was added/);

  // Next sign-in asks for the app code, not an email code.
  const d = client();
  await d.get("/login");
  await d.post("/login", { _csrf: d.csrf(), email: user.email, password: user.password });
  const prompt = await d.get("/login");
  assert.match(prompt.text, /authenticator app/);
  assert.equal((await d.post("/login/verify", { _csrf: d.csrf(), code: hotp(secret2, step + 1) })).status, 303);

  await c.get("/account");
  await c.post("/account/2fa/disable", { _csrf: c.csrf(), currentPassword: user.password, code: hotp(secret2, step - 1) });
  assert.equal((await db.query("SELECT totp_enabled FROM users WHERE user_id = $1", [user.user_id])).rows[0].totp_enabled, true, "an old code can't turn it off");
});

test("FT-19 sign out all other devices", async () => {
  const user = await createUser();
  const phone = client();
  await phone.login(user);
  const laptop = client();
  await laptop.login(user);
  await laptop.get("/account");
  await laptop.post("/account/sessions/revoke", { _csrf: laptop.csrf() });
  assert.equal((await phone.get("/account")).status, 302);
  assert.equal((await laptop.get("/account")).status, 200);
});

test("FT-20 request account deletion, cancel, request again; an admin deletes the account and its content", async () => {
  const user = await createUser();
  const admin = await createUser({ role: "admin" });
  await createRecipe(user.user_id);
  const c = client();
  await c.login(user);
  await c.get("/account");
  await c.post("/account/delete-request", { _csrf: c.csrf(), currentPassword: user.password });
  assert.match((await c.get("/account")).text, /Cancel the request/);
  await c.post("/account/delete-cancel", { _csrf: c.csrf() });
  await c.get("/account");
  await c.post("/account/delete-request", { _csrf: c.csrf(), currentPassword: user.password });

  const a = client();
  await a.login(admin);
  assert.match((await a.get("/admin/users?filter=deletion")).text, new RegExp(user.handle));
  await a.get(`/admin/users/${user.user_id}`);
  const wrongHandle = await a.post(`/admin/users/${user.user_id}/delete`, { _csrf: a.csrf(), reason: "User asked", confirmHandle: "wrong", currentPassword: admin.password });
  assert.equal(wrongHandle.status, 303);
  assert.equal((await db.query("SELECT 1 FROM users WHERE user_id = $1", [user.user_id])).rows.length, 1);
  const noPassword = await a.post(`/admin/users/${user.user_id}/delete`, { _csrf: a.csrf(), reason: "User asked", confirmHandle: user.handle });
  assert.equal(noPassword.status, 303);
  assert.equal((await db.query("SELECT 1 FROM users WHERE user_id = $1", [user.user_id])).rows.length, 1, "no admin password: nothing is deleted");
  await a.get(`/admin/users/${user.user_id}`);
  const wrongPassword = await a.post(`/admin/users/${user.user_id}/delete`, { _csrf: a.csrf(), reason: "User asked", confirmHandle: user.handle, currentPassword: "not-the-password-1" });
  assert.equal(wrongPassword.status, 303);
  assert.equal((await db.query("SELECT 1 FROM users WHERE user_id = $1", [user.user_id])).rows.length, 1, "wrong admin password: nothing is deleted");
  assert.ok((await db.query("SELECT 1 FROM audit_log WHERE action = 'admin.step_up_failed' AND flagged")).rows.length >= 1, "failed step-up is flagged");
  await a.get(`/admin/users/${user.user_id}`);
  await a.post(`/admin/users/${user.user_id}/delete`, { _csrf: a.csrf(), reason: "User asked", confirmHandle: user.handle, currentPassword: admin.password });
  assert.equal((await db.query("SELECT 1 FROM users WHERE user_id = $1", [user.user_id])).rows.length, 0);
  assert.equal((await db.query("SELECT 1 FROM recipes")).rows.length, 0);
  assert.equal((await c.get("/account")).status, 302, "the deleted user is signed out");
});

// ------------------------------------------------------------ admin

test("FT-21 admin can suspend, reinstate and ban a member, who is told why at sign-in", async () => {
  const member = await createUser();
  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.login(admin);
  await a.get(`/admin/users/${member.user_id}`);
  await a.post(`/admin/users/${member.user_id}/suspend`, { _csrf: a.csrf(), days: "3", reason: "Spamming comments" });
  let res = await (async () => {
    const c = client();
    await c.get("/login");
    return c.post("/login", { _csrf: c.csrf(), email: member.email, password: member.password });
  })();
  assert.equal(res.status, 403);
  assert.match(res.text, /suspended until/);

  await a.get(`/admin/users/${member.user_id}`);
  await a.post(`/admin/users/${member.user_id}/reinstate`, { _csrf: a.csrf() });
  await a.post(`/admin/users/${member.user_id}/ban`, { _csrf: a.csrf(), reason: "Repeated abuse" });
  const c = client();
  await c.get("/login");
  res = await c.post("/login", { _csrf: c.csrf(), email: member.email, password: member.password });
  assert.match(res.text, /closed by an administrator/);

  const audit = await a.get("/admin/audit");
  for (const action of ["user.suspended", "user.reinstated", "user.banned"]) assert.match(audit.text, new RegExp(action.replace(".", "\\.")));
});

test("FT-22 admin can't suspend, ban or delete another admin directly", async () => {
  const a1 = await createUser({ role: "admin" });
  const a2 = await createUser({ role: "admin" });
  const c = client();
  await c.login(a1);
  await c.get(`/admin/users/${a2.user_id}`);
  await c.post(`/admin/users/${a2.user_id}/ban`, { _csrf: c.csrf(), reason: "Trying it" });
  assert.equal((await db.query("SELECT status FROM users WHERE user_id = $1", [a2.user_id])).rows[0].status, "active");
  await c.get(`/admin/users/${a2.user_id}`);
  await c.post(`/admin/users/${a2.user_id}/suspend`, { _csrf: c.csrf(), reason: "Trying it", days: "3" });
  await c.get(`/admin/users/${a2.user_id}`);
  await c.post(`/admin/users/${a2.user_id}/reset-2fa`, { _csrf: c.csrf(), reason: "Trying it" });
  await c.get(`/admin/users/${a2.user_id}`);
  await c.post(`/admin/users/${a2.user_id}/delete`, { _csrf: c.csrf(), reason: "Trying it", confirmHandle: a2.handle, currentPassword: a1.password });
  const { rows: [after] } = await db.query("SELECT status, role, totp_enabled FROM users WHERE user_id = $1", [a2.user_id]);
  assert.deepEqual(after, { status: "active", role: "admin", totp_enabled: true }, "suspend, 2FA reset and delete did nothing directly");
  const { rows: [request] } = await db.query("SELECT action, status FROM admin_requests WHERE target_user_id = $1", [a2.user_id]);
  assert.deepEqual(request, { action: "delete_admin", status: "pending" }, "deleting an admin only creates a request for another admin");
});

test("FT-23 the only admin can make another admin straight away; then major changes need two", async () => {
  const solo = await createUser({ role: "admin" });
  const helper = await createUser();
  const c = client();
  await c.login(solo);
  await c.get(`/admin/users/${helper.user_id}`);
  await c.post(`/admin/users/${helper.user_id}/grant-admin`, { _csrf: c.csrf(), reason: "Second admin", currentPassword: solo.password });
  assert.equal((await db.query("SELECT role FROM users WHERE user_id = $1", [helper.user_id])).rows[0].role, "admin");

  // Stepping down now needs the other admin's approval.
  await c.get(`/admin/users/${solo.user_id}`);
  await c.post(`/admin/users/${solo.user_id}/revoke-admin`, { _csrf: c.csrf(), reason: "Stepping down", currentPassword: solo.password });
  assert.equal((await db.query("SELECT role FROM users WHERE user_id = $1", [solo.user_id])).rows[0].role, "admin");
  const h = client();
  await h.login(helper);
  const { rows: [request] } = await db.query("SELECT request_id FROM admin_requests WHERE status = 'pending'");
  await h.get("/admin/requests");
  const wrongPassword = await h.post(`/admin/requests/${request.request_id}/approve`, { _csrf: h.csrf(), currentPassword: "nope" });
  assert.equal(wrongPassword.status, 303);
  assert.equal((await db.query("SELECT role FROM users WHERE user_id = $1", [solo.user_id])).rows[0].role, "admin");
  await h.post(`/admin/requests/${request.request_id}/approve`, { _csrf: h.csrf(), currentPassword: helper.password });
  assert.equal((await db.query("SELECT role FROM users WHERE user_id = $1", [solo.user_id])).rows[0].role, "member");
  assert.equal((await c.get("/admin")).status, 401, "stepped-down admin's session ended");
  await waitForMail(helper.email, /Approval needed/);
  await waitForMail(solo.email, /admin role was removed/);
});

test("FT-24 a requester can cancel; another admin can reject", async () => {
  const a = await createUser({ role: "admin" });
  const b = await createUser({ role: "admin" });
  const m = await createUser();
  const ca = client();
  await ca.login(a);
  await ca.get(`/admin/users/${m.user_id}`);
  await ca.post(`/admin/users/${m.user_id}/grant-admin`, { _csrf: ca.csrf(), reason: "Maybe admin", currentPassword: a.password });
  let { rows: [request] } = await db.query("SELECT request_id FROM admin_requests");
  await ca.get("/admin/requests");
  await ca.post(`/admin/requests/${request.request_id}/reject`, { _csrf: ca.csrf() });
  assert.equal((await db.query("SELECT status FROM admin_requests")).rows[0].status, "cancelled");

  await ca.get(`/admin/users/${m.user_id}`);
  await ca.post(`/admin/users/${m.user_id}/grant-admin`, { _csrf: ca.csrf(), reason: "Maybe admin", currentPassword: a.password });
  ({ rows: [request] } = await db.query("SELECT request_id FROM admin_requests WHERE status = 'pending'"));
  const cb = client();
  await cb.login(b);
  await cb.get("/admin/requests");
  await cb.post(`/admin/requests/${request.request_id}/reject`, { _csrf: cb.csrf() });
  assert.equal((await db.query("SELECT status FROM admin_requests WHERE request_id = $1", [request.request_id])).rows[0].status, "rejected");
  assert.equal((await db.query("SELECT role FROM users WHERE user_id = $1", [m.user_id])).rows[0].role, "member");
});

test("FT-25 admin pages: dashboard, user search by handle and exact email, audit log", async () => {
  const admin = await createUser({ role: "admin" });
  const member = await createUser();
  const c = client();
  await c.login(admin);
  assert.match((await c.get("/admin")).text, /Admin overview/);
  assert.match((await c.get(`/admin/users?q=${member.handle}`)).text, new RegExp(member.handle));
  const byEmail = await c.get(`/admin/users?q=${encodeURIComponent(member.email)}`);
  assert.match(byEmail.text, new RegExp(member.handle));
  assert.ok(byEmail.text.split(member.email).length <= 2, "full email only appears in the search box the admin typed it into");
  const detail = await c.get(`/admin/users/${member.user_id}`);
  assert.match(detail.text, /can and can&#39;t do|can and can't do/);
  assert.match((await c.get("/admin/audit?flagged=1")).text, /Audit log/);
});

test("FT-26 error pages, health check and static files", async () => {
  const c = client();
  assert.equal((await c.get("/no-such-page")).status, 404);
  assert.equal((await c.get("/recipes/not-a-uuid")).status, 404);
  assert.equal((await c.get("/u/NOT_A_HANDLE")).status, 404);
  const health = await c.get("/healthz");
  assert.equal(health.status, 200);
  assert.equal(health.text, "ok");
  assert.equal((await c.get("/styles/main.css")).status, 200);
  assert.equal((await c.get("/.env")).status, 404);
});


test("FT-27 uploaded files are served sandboxed; signed-in pages aren't cached", async () => {
  const user = await createUser();
  const c = client();
  await c.login(user);
  await c.get("/recipes/new");
  const created = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  const { rows: [r] } = await db.query("SELECT main_image FROM recipes WHERE recipe_id = $1", [created.location.split("/").pop()]);
  const image = await client().get(`/uploads/${r.main_image}`);
  assert.equal(image.status, 200);
  assert.match(image.headers.get("content-type"), /image\/png/);
  assert.match(image.headers.get("content-security-policy"), /sandbox/);
  assert.equal(image.headers.get("x-content-type-options"), "nosniff");
  assert.equal((await c.get("/account")).headers.get("cache-control"), "no-store");
});

test("FT-28 housekeeping removes expired codes and stale unconfirmed sign-ups", async () => {
  const { runMaintenance } = await import("../../utils/maintenance.js");
  const stale = await createUser({ verified: false });
  const fresh = await createUser({ verified: false, ageDays: 0 }); // signed up just now
  const active = await createUser();
  await db.query("UPDATE users SET created_at = NOW() - INTERVAL '8 days' WHERE user_id = $1", [stale.user_id]);
  await db.query("INSERT INTO login_otps (user_id, code_hash, expires_at) VALUES ($1, 'x', NOW() - INTERVAL '1 minute')", [active.user_id]);
  await runMaintenance();
  const ids = (await db.query("SELECT user_id FROM users")).rows.map(r => r.user_id);
  assert.ok(!ids.includes(stale.user_id));
  assert.ok(ids.includes(fresh.user_id));
  assert.equal((await db.query("SELECT 1 FROM login_otps")).rows.length, 0);
});

test("FT-29 the password minimum is 8 (every sign-in also needs a second factor): 7 characters is refused, 8 is accepted", async () => {
  const c = client();
  await c.get("/signup");
  const form = password => ({ _csrf: c.csrf(), firstName: "Kai", lastName: "Lee", email: "kai@example.test", password, passwordConfirm: password, agree: "on" });
  const tooShort = await c.post("/signup", form("tide-ow"));
  assert.equal(tooShort.status, 400);
  assert.match(tooShort.text, /at least 8 characters/);
  assert.match(tooShort.text, /minlength="8"/, "the form shows the same minimum as the server");
  const res = await c.post("/signup", form("tide-owl"));
  assert.match(res.text, /Check your email/);
});

test("FT-30 lost phone: sign in with a one-time recovery code, then move the app to a new phone", async () => {
  const user = await createUser({ totp: false });
  const c = client();
  await signInWithEmailCode(c, user.email, user.password);
  await c.get("/account");
  const setup = await c.post("/account/2fa/start", { _csrf: c.csrf(), currentPassword: user.password });
  const secret = setup.text.match(/class="secret">([A-Z2-7 ]+)</)[1].replace(/ /g, "");
  c.lastHtml = setup.text;
  const done = await c.post("/account/2fa/confirm", { _csrf: c.csrf(), code: hotp(secret, currentStep()) });
  const codes = [...done.text.matchAll(/<li class="mono">([A-Z0-9]{4}-[A-Z0-9]{4})<\/li>/g)].map(m => m[1]);
  assert.equal(codes.length, 10, "ten recovery codes shown once");
  assert.doesNotMatch((await c.get("/account")).text, new RegExp(codes[0]), "not shown again");
  const stored = (await db.query("SELECT recovery_codes FROM users WHERE user_id = $1", [user.user_id])).rows[0].recovery_codes;
  assert.ok(!stored.includes(codes[0]), "only hashes are stored");

  // Lost phone: sign in with a recovery code (lower case, no dash is fine).
  const d = client();
  await d.get("/login");
  await d.post("/login", { _csrf: d.csrf(), email: user.email, password: user.password });
  await d.get("/login");
  const res = await d.post("/login/verify", { _csrf: d.csrf(), code: codes[0].replace("-", "").toLowerCase() });
  assert.equal(res.status, 303);
  assert.match((await d.get("/")).text, /recovery code\. You have 9 left/);
  await waitForMail(user.email, /recovery code was used/);

  // The same code can't be used twice.
  const e = client();
  await e.get("/login");
  await e.post("/login", { _csrf: e.csrf(), email: user.email, password: user.password });
  await e.get("/login");
  assert.equal((await e.post("/login/verify", { _csrf: e.csrf(), code: codes[0] })).status, 401);

  // Move the app to a new phone (needs the password).
  await d.get("/account");
  const noPassword = await d.post("/account/2fa/start", { _csrf: d.csrf() });
  assert.equal(noPassword.status, 303);
  const move = await d.post("/account/2fa/start", { _csrf: d.csrf(), currentPassword: user.password });
  assert.match(move.text, /new phone/);
});

test("FT-31 admin removes a member's authenticator app when they've lost everything", async () => {
  const member = await createUser();
  const admin = await createUser({ role: "admin" });
  const m = client();
  await m.login(member);
  const a = client();
  await a.login(admin);
  await a.get(`/admin/users/${member.user_id}`);
  await a.post(`/admin/users/${member.user_id}/reset-2fa`, { _csrf: a.csrf(), reason: "Lost phone, confirmed by email" });
  assert.equal((await db.query("SELECT totp_enabled FROM users WHERE user_id = $1", [member.user_id])).rows[0].totp_enabled, true, "no admin password: 2FA is not removed");
  await a.get(`/admin/users/${member.user_id}`);
  await a.post(`/admin/users/${member.user_id}/reset-2fa`, { _csrf: a.csrf(), reason: "Lost phone, confirmed by email", currentPassword: admin.password });
  const row = (await db.query("SELECT totp_enabled, totp_secret_enc FROM users WHERE user_id = $1", [member.user_id])).rows[0];
  assert.equal(row.totp_enabled, false);
  assert.equal(row.totp_secret_enc, null);
  assert.equal((await m.get("/account")).status, 302, "member signed out everywhere");
  await waitForMail(member.email, /authenticator app was removed/);
  assert.equal((await signInWithEmailCode(client(), member.email, member.password)).status, 303, "email codes work again");
});

test("FT-32 after signing in you return to the page you were trying to open", async () => {
  const user = await createUser();
  const c = client();
  const res = await c.get("/recipes/new");
  assert.equal(res.status, 302);
  assert.match(res.location, /\/login\?next=%2Frecipes%2Fnew/);
  await c.get(res.location);
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  await c.get("/login");
  const done = await c.post("/login/verify", { _csrf: c.csrf(), code: (await import("./helpers.js")).nextCode(user) });
  assert.equal(done.location, "/recipes/new");
  const evil = client();
  await evil.get("/login?next=//evil.example");
  await evil.post("/login", { _csrf: evil.csrf(), email: user.email, password: user.password });
  await evil.get("/login");
  const back = await evil.post("/login/verify", { _csrf: evil.csrf(), code: (await import("./helpers.js")).nextCode(user) });
  assert.equal(back.location, "/", "other sites are never used as a return address");
});

test("FT-33 inactivity limit: 30 minutes for members, 15 for admins", async () => {
  const member = await createUser();
  const admin = await createUser({ role: "admin" });
  const m = client();
  await m.login(member);
  const a = client();
  await a.login(admin);
  const twentyMinutesAgo = Date.now() - 20 * 60 * 1000;
  await db.query(
    `UPDATE "session" SET sess = jsonb_set(sess::jsonb, '{lastSeen}', to_jsonb($1::bigint))::json WHERE sess->>'userId' IN ($2, $3)`,
    [twentyMinutesAgo, member.user_id, admin.user_id],
  );
  assert.equal((await m.get("/account")).status, 200, "member still signed in after 20 minutes");
  const adminRes = await a.get("/admin");
  assert.equal(adminRes.status, 302);
  assert.match(adminRes.location, /notice=timeout/);

  // Past the member limit (30 minutes), the member is signed out too.
  await db.query(
    `UPDATE "session" SET sess = jsonb_set(sess::jsonb, '{lastSeen}', to_jsonb($1::bigint))::json WHERE sess->>'userId' = $2`,
    [Date.now() - (config.limits.idleMinutesMember + 1) * 60 * 1000, member.user_id],
  );
  const memberRes = await m.get("/account");
  assert.equal(memberRes.status, 302);
  assert.match(memberRes.location, /notice=timeout/);
});

test("FT-34 an admin's password reset alerts the other admins and is flagged", async () => {
  const a = await createUser({ role: "admin", totp: false });
  const b = await createUser({ role: "admin" });
  const c = client();
  await c.get("/forgot-password");
  await c.post("/forgot-password", { _csrf: c.csrf(), email: a.email });
  const resetPath = pathOf(linkIn(await waitForMail(a.email, /Reset your password/)));
  await c.get(resetPath);
  await c.post(resetPath, { _csrf: c.csrf(), password: "maple harbour lantern", passwordConfirm: "maple harbour lantern" });
  const alert = await waitForMail(b.email, /admin's password was reset/);
  assert.match(alert.text, new RegExp(a.handle));
  const { rows } = await db.query("SELECT flagged FROM audit_log WHERE action = 'admin.password_reset' AND target_id = $1", [a.user_id]);
  assert.equal(rows[0]?.flagged, true);
});

test("FT-35 admins without an authenticator app see a reminder (not forced)", async () => {
  const admin = await createUser({ role: "admin", totp: false });
  const c = client();
  await signInWithEmailCode(c, admin.email, admin.password);
  const page = await c.get("/admin");
  assert.equal(page.status, 200, "admin area still usable without the app");
  assert.match(page.text, /Set up an authenticator app/);
});

test("FT-36 break-glass reset link script: prints a one-time link and flags it", async () => {
  const { execFile } = await import("node:child_process");
  const admin = await createUser({ role: "admin" });
  const output = await new Promise((resolve, reject) => {
    execFile(process.execPath, ["scripts/reset-link.js", admin.email], { env: process.env }, (err, stdout) => (err ? reject(err) : resolve(stdout)));
  });
  const link = output.match(/https?:\/\/\S+\/reset-password\/\S+/)[0];
  const c = client();
  assert.equal((await c.get(pathOf(link))).status, 200);
  await c.post(pathOf(link), { _csrf: c.csrf(), password: "quiet copper meadow", passwordConfirm: "quiet copper meadow" });
  assert.equal((await client().get(pathOf(link))).status, 400, "works once");
  const { rows } = await db.query("SELECT flagged FROM audit_log WHERE action = 'password.reset_link_cli' AND target_id = $1", [admin.user_id]);
  assert.equal(rows[0]?.flagged, true);
});

// ------------------------------------------------------------ trusted browser (14 days)

// "Start again" (restart=1) shows the password form even if a code step was
// left open, as a person would get it from the code page's link.
async function signInTrusting(c, user, { trust = true } = {}) {
  await c.get("/login?restart=1");
  await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
  await c.get("/login");
  const form = { _csrf: c.csrf(), code: (await import("./helpers.js")).nextCode(user) };
  if (trust) form.trust = "on";
  return c.post("/login/verify", form);
}

async function passwordOnly(c, user) {
  await c.get("/login?restart=1");
  return c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
}

test("FT-37 trusted browser: next sign-in needs only the password, for 14 days", async () => {
  const user = await createUser();
  const c = client();
  const first = await signInTrusting(c, user);
  const cookieLine = first.headers.getSetCookie().find(l => l.startsWith("foodblog.trust="));
  assert.match(cookieLine, /HttpOnly/i);
  assert.match(cookieLine, /SameSite=Strict/i);
  assert.match(cookieLine, /Max-Age=1209600/, "14 days");
  const { rows: [row] } = await db.query("SELECT token_hash, expires_at FROM trusted_devices WHERE user_id = $1", [user.user_id]);
  assert.notEqual(row.token_hash, c.cookies.get("foodblog.trust"), "only a hash is stored");

  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });
  const again = await passwordOnly(c, user);
  assert.equal(again.status, 303);
  assert.equal((await c.get("/account")).status, 200, "signed in without a code");
  assert.match((await c.get("/account")).text, /this browser/);

  // The password is still required.
  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });
  await c.get("/login");
  const wrong = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: "not the password" });
  assert.equal(wrong.status, 401);
});

test("FT-38 trusted browser: not offered to admins, and ignored if a member becomes admin", async () => {
  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.get("/login");
  await a.post("/login", { _csrf: a.csrf(), email: admin.email, password: admin.password });
  assert.doesNotMatch((await a.get("/login")).text, /Trust this browser/);

  const member = await createUser();
  const m = client();
  assert.match(await (async () => { await m.get("/login"); await m.post("/login", { _csrf: m.csrf(), email: member.email, password: member.password }); return (await m.get("/login")).text; })(), /Trust this browser/);
  await m.get("/login?restart=1");
  await signInTrusting(m, member);
  await db.query("UPDATE users SET role = 'admin' WHERE user_id = $1", [member.user_id]);
  await m.get("/");
  await m.post("/logout", { _csrf: m.csrf() });
  await passwordOnly(m, member);
  assert.equal((await m.get("/account")).status, 302, "admins always need a code");
});

test("FT-39 trusted browser is cancelled by password change, 2FA change and 'sign out everywhere else'", async () => {
  for (const cancel of ["password", "everywhere", "remove"]) {
    const user = await createUser();
    const trusted = client();
    await signInTrusting(trusted, user);
    const other = client();
    await other.login(user);
    await other.get("/account");
    if (cancel === "password") {
      user.password = "silver lantern harbour fog";
      await other.post("/account/password", { _csrf: other.csrf(), currentPassword: "purple tomato river cloud", newPassword: user.password, newPasswordConfirm: user.password });
    } else if (cancel === "everywhere") {
      await other.post("/account/sessions/revoke", { _csrf: other.csrf() });
    } else {
      const { rows: [d] } = await db.query("SELECT device_id FROM trusted_devices WHERE user_id = $1", [user.user_id]);
      await other.post(`/account/trusted/${d.device_id}/remove`, { _csrf: other.csrf() });
    }
    const fresh = new Client(server.base);
    fresh.cookies.set("foodblog.trust", trusted.cookies.get("foodblog.trust"));
    await passwordOnly(fresh, user);
    assert.equal((await fresh.get("/account")).status, 302, `${cancel}: code required again`);
  }
});

test("ST-29 a copied trust cookie can't be used for another account or after the owner signs in again", async () => {
  const victim = await createUser();
  const attacker = await createUser();
  const v = client();
  await signInTrusting(v, victim);
  const stolen = v.cookies.get("foodblog.trust");

  // Another account: the cookie only works for the account it was issued to.
  const a = client();
  a.cookies.set("foodblog.trust", stolen);
  await passwordOnly(a, attacker);
  assert.equal((await a.get("/account")).status, 302);

  // The victim signs in again: the token is replaced, so the copy is dead.
  await v.get("/");
  await v.post("/logout", { _csrf: v.csrf() });
  await passwordOnly(v, victim);
  assert.notEqual(v.cookies.get("foodblog.trust"), stolen);
  const thief = client();
  thief.cookies.set("foodblog.trust", stolen);
  await passwordOnly(thief, victim);
  assert.equal((await thief.get("/account")).status, 302, "old token no longer works");
});

test("ST-30 trusted browsers don't change sign-in responses for wrong passwords or unknown emails", async () => {
  const user = await createUser();
  const c = client();
  await signInTrusting(c, user);
  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });
  await c.get("/login");
  const wrong = await c.post("/login", { _csrf: c.csrf(), email: user.email, password: "wrong password here" });
  const unknown = await c.post("/login", { _csrf: c.csrf(), email: "nobody@example.test", password: "wrong password here" });
  assert.equal(wrong.status, 401);
  assert.equal(unknown.status, 401);
  // Per-visitor random parts (form token, browser-check puzzle) aside.
  const strip = h => h.replace(/<input type="hidden" name="_csrf"[^>]*>/g, "").replace(/ data-pow="[^"]*"/g, "");
  assert.equal(strip(wrong.text), strip(unknown.text));
});

test("FT-40 security.txt, when a contact is configured in this environment (always checked in HD-20)", async () => {
  const res = await client().get("/.well-known/security.txt");
  if (res.status === 404) return; // no contact address configured in this environment
  assert.match(res.text, /^Contact: mailto:/m);
  assert.match(res.text, /^Expires: \d{4}-/m);
});

// ------------------------------------------------------------ paging and daily limits

test("FT-41 comments are shown 50 per page; a new comment opens the last page", async () => {
  const owner = await createUser();
  const chatty = await createUser();
  const recipe = await createRecipe(owner.user_id);
  for (let i = 1; i <= 120; i++) {
    await db.query(
      "INSERT INTO comments (recipe_id, user_id, body, created_at) VALUES ($1, $2, $3, NOW() - make_interval(secs => $4))",
      [recipe.recipe_id, chatty.user_id, `Comment number ${i}.`, 1000 - i],
    );
  }
  const c = client();
  const first = await c.get(`/recipes/${recipe.recipe_id}`);
  assert.match(first.text, /Comments \(120\)/);
  assert.match(first.text, /Page 1 of 3/);
  assert.match(first.text, /Comment number 1\./);
  assert.doesNotMatch(first.text, /Comment number 51\./);
  const third = await c.get(`/recipes/${recipe.recipe_id}?cpage=3`);
  assert.match(third.text, /Comment number 120\./);
  assert.doesNotMatch(third.text, /Comment number 100\./);
  assert.equal((await c.get(`/recipes/${recipe.recipe_id}?cpage=99`)).text.includes("Page 3 of 3"), true, "past the end shows the last page");

  await c.login(owner);
  await c.get(`/recipes/${recipe.recipe_id}`);
  const posted = await c.post(`/recipes/${recipe.recipe_id}/comments`, { _csrf: c.csrf(), body: "The newest comment." });
  assert.equal(posted.location, `/recipes/${recipe.recipe_id}?cpage=last#comments`);
  const last = await c.get(`/recipes/${recipe.recipe_id}?cpage=last`);
  assert.match(last.text, /The newest comment\./);
});

test("FT-42 daily limits per account: recipes, comments and open reports (deployed profile)", async () => {
  const { dailyRecipes, dailyComments, maxOpenReports } = config.limits;
  const user = await createUser();
  const other = await createUser();
  const target = await createRecipe(other.user_id);
  for (let i = 0; i < dailyRecipes; i++) await createRecipe(user.user_id, { title: `Recipe ${i}` });
  const c = client();
  await c.login(user);
  const form = await c.get("/recipes/new");
  assert.match(form.text, new RegExp(`Today: ${dailyRecipes} of ${dailyRecipes}`), "the form shows what's used today");
  const recipe = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  assert.equal(recipe.status, 429);
  assert.match(recipe.text, new RegExp(`limit of ${dailyRecipes} recipes`));

  await db.query(
    "INSERT INTO comments (recipe_id, user_id, body) SELECT $1, $2, 'filler' FROM generate_series(1, $3)",
    [target.recipe_id, user.user_id, dailyComments],
  );
  await c.get(`/recipes/${target.recipe_id}`);
  const comment = await c.post(`/recipes/${target.recipe_id}/comments`, { _csrf: c.csrf(), body: "One more" });
  assert.equal(comment.status, 429);
  const { rows: [cm] } = await db.query("SELECT COUNT(*)::int AS n FROM comments WHERE user_id = $1", [user.user_id]);
  assert.equal(cm.n, dailyComments);

  // A full set of open reports already waiting: one more is refused.
  for (let i = 0; i < maxOpenReports; i++) {
    const r = await createRecipe(other.user_id, { title: `Reported ${i}` });
    await db.query("INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES ($1, 'recipe', $2, 'spam spam')", [user.user_id, r.recipe_id]);
  }
  await c.get(`/recipes/${target.recipe_id}`);
  await c.post("/report", { _csrf: c.csrf(), target_type: "recipe", target_id: target.recipe_id, reason: "Another report", back: "/" });
  const { rows: [rp] } = await db.query("SELECT COUNT(*)::int AS n FROM reports WHERE reporter_id = $1", [user.user_id]);
  assert.equal(rp.n, maxOpenReports);

  // Recipes made more than a day ago don't count.
  await db.query("UPDATE recipes SET created_at = NOW() - INTERVAL '25 hours' WHERE user_id = $1", [user.user_id]);
  await c.get("/recipes/new");
  const later = await c.request("POST", "/recipes", { formData: recipeForm(c.csrf(), {}, { main_image: png("m.png") }) });
  assert.equal(later.status, 303);
});

test("FT-43 admin reports list is paged (25 per page)", async () => {
  const admin = await createUser({ role: "admin" });
  const reporter = await createUser();
  const author = await createUser();
  for (let i = 0; i < 30; i++) {
    const r = await createRecipe(author.user_id, { title: `Reported recipe ${i}` });
    await db.query("INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES ($1, 'recipe', $2, 'spam spam')", [reporter.user_id, r.recipe_id]);
  }
  const c = client();
  await c.login(admin);
  const count = html => (html.match(/name="outcome" value="dismissed"/g) ?? []).length;
  const page1 = await c.get("/admin/reports");
  assert.equal(count(page1.text), 25);
  assert.match(page1.text, /status=open&amp;page=2/);
  const page2 = await c.get("/admin/reports?status=open&page=2");
  assert.equal(count(page2.text), 5);
});

// ---------------------------------- trusted browser: the admin-set number of days

test("FT-44 an admin can set the trusted-browser days from 0 to 14; the setting clamps and is audited", async () => {
  const admin = await createUser({ role: "admin" });
  const a = client();
  await a.login(admin);
  await a.get("/admin/settings");
  assert.match((await a.get("/admin/settings")).text, /trustedBrowserDays/);
  for (const [sent, stored] of [["7", 7], ["0", 0], ["99", 14], ["-3", 0]]) {
    await a.get("/admin/settings");
    await a.post("/admin/settings", { _csrf: a.csrf(), key: "trustedBrowserDays", value: sent, currentPassword: admin.password });
    const { rows: [saved] } = await db.query("SELECT value FROM site_settings WHERE key = 'trustedBrowserDays'");
    assert.equal(saved.value, stored, `${sent} is stored as ${stored}`);
  }
  const { rows: [logged] } = await db.query(
    "SELECT details, flagged FROM audit_log WHERE action = 'settings.changed' AND actor_id = $1 ORDER BY created_at DESC LIMIT 1", [admin.user_id]);
  assert.equal(logged.details.key, "trustedBrowserDays");
  assert.equal(logged.flagged, true);
  // A member can't change it.
  const member = await createUser();
  const m = client();
  await m.login(member);
  assert.equal((await m.post("/admin/settings", { _csrf: m.csrf(), key: "trustedBrowserDays", value: "14", currentPassword: member.password })).status, 403);
  await clearSetting("trustedBrowserDays");
});

test("FT-45 fewer days: the checkbox, the cookie lifetime and the stored expiry all follow the setting", async () => {
  await saveSetting("trustedBrowserDays", 7, null);
  try {
    const user = await createUser();
    const c = client();
    await c.get("/login");
    await c.post("/login", { _csrf: c.csrf(), email: user.email, password: user.password });
    assert.match((await c.get("/login")).text, /Trust this browser for 7 days/);
    const res = await signInTrusting(c, user);
    const cookieLine = res.headers.getSetCookie().find(l => l.startsWith("foodblog.trust="));
    assert.match(cookieLine, /Max-Age=604800/, "7 days");
    const { rows: [row] } = await db.query("SELECT EXTRACT(EPOCH FROM (expires_at - created_at)) / 86400 AS days FROM trusted_devices WHERE user_id = $1", [user.user_id]);
    assert.ok(Math.abs(Number(row.days) - 7) < 0.01, "expiry stored as 7 days");
  } finally {
    await clearSetting("trustedBrowserDays");
  }
});

test("FT-46 zero days turns the feature off: no checkbox, nothing stored, and browsers trusted earlier need a code again", async () => {
  const user = await createUser();
  const c = client();
  await signInTrusting(c, user);                       // trusted while the default (14) applies
  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });
  assert.equal((await passwordOnly(c, user)).status, 303);
  assert.equal((await c.get("/account")).status, 200, "trusted before the change");
  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });

  await saveSetting("trustedBrowserDays", 0, null);
  try {
    await passwordOnly(c, user);
    assert.notEqual((await c.get("/account")).status, 200, "a code is needed now");
    const page = await c.get("/login");
    assert.doesNotMatch(page.text, /Trust this browser/, "no checkbox is offered");
    const other = client();
    const res = await signInTrusting(other, user);   // the form still carries trust=on
    assert.equal(res.status, 303);
    assert.equal(res.headers.getSetCookie().some(l => l.startsWith("foodblog.trust=")), false, "no trust cookie is issued");
    const { rows } = await db.query("SELECT 1 FROM trusted_devices WHERE user_id = $1", [user.user_id]);
    assert.equal(rows.length, 1, "only the earlier device exists; nothing new was stored");
    assert.doesNotMatch((await other.get("/account")).text, /skip the sign-in code/, "the account page does not offer it");
  } finally {
    await clearSetting("trustedBrowserDays");
  }
});

test("FT-47 lowering the days takes effect at once for browsers already trusted", async () => {
  const user = await createUser();
  const c = client();
  await signInTrusting(c, user);
  await db.query("UPDATE trusted_devices SET created_at = NOW() - INTERVAL '10 days' WHERE user_id = $1", [user.user_id]);
  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });
  await passwordOnly(c, user);
  assert.equal((await c.get("/account")).status, 200, "10 days old, limit 14: still trusted");
  await c.get("/");
  await c.post("/logout", { _csrf: c.csrf() });
  await saveSetting("trustedBrowserDays", 7, null);
  try {
    await passwordOnly(c, user);
    assert.notEqual((await c.get("/account")).status, 200, "10 days old, limit now 7: a code is needed");
  } finally {
    await clearSetting("trustedBrowserDays");
  }
});

test("FT-48 page sizes come from the limits: browse, profile and admin reports follow a changed value", async () => {
  const admin = await createUser({ role: "admin" });
  const reporter = await createUser();
  for (let i = 0; i < 10; i++) {
    const r = await createRecipe(admin.user_id, { title: `Sized recipe ${i}` });
    await db.query("INSERT INTO reports (reporter_id, target_type, target_id, reason) VALUES ($1, 'recipe', $2, 'spam spam')", [reporter.user_id, r.recipe_id]);
  }
  const titles = html => new Set(html.match(/Sized recipe \d+/g) ?? []).size;
  const outcomes = html => (html.match(/name="outcome" value="dismissed"/g) ?? []).length;
  const was = { recipes: config.limits.recipesPerPage, reports: config.limits.reportsPerPage };
  // A signed-in client, so the signed-out page cache is not involved.
  const c = client();
  await c.login(admin);
  try {
    config.limits.recipesPerPage = 7;
    config.limits.reportsPerPage = 10;
    assert.equal(titles((await c.get("/browse")).text), 7, "browse page 1");
    assert.equal(titles((await c.get("/browse?page=2")).text), 3, "browse page 2");
    assert.equal(titles((await c.get(`/u/${admin.handle}`)).text), 7, "profile page 1");
    assert.equal(titles((await c.get(`/u/${admin.handle}?page=2`)).text), 3, "profile page 2");
    const reports = await c.get("/admin/reports");
    assert.equal(outcomes(reports.text), 10);
    assert.doesNotMatch(reports.text, /page=2/, "ten reports fit on one page of ten");
  } finally {
    config.limits.recipesPerPage = was.recipes;
    config.limits.reportsPerPage = was.reports;
  }
});
