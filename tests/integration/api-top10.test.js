// OWASP API Security Top 10 (2023) items that had no test of their own.
// Real HTTP requests a script could send straight to the routes, with extra
// fields a browser form never has, checked against the rows in the database.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { db, startServer, resetDb, createUser, createRecipe, Client, waitForMail } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);

const client = () => new Client(server.base);
const PASSWORD = "purple tomato river cloud";
const PNG = Buffer.from("89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
  "1f15c4890000000d4944415478da63f8ffff3f0005fe02fea7d6a4b30000000049454e44ae426082", "hex");

test("AP-01 (API3 mass assignment) sign-up ignores role, status and email_verified sent by a script", async () => {
  const c = client();
  const email = "mass.assign@example.test";
  await c.get("/signup");
  const res = await c.post("/signup", {
    _csrf: c.csrf(), firstName: "Max", lastName: "Script", email, password: PASSWORD, passwordConfirm: PASSWORD, agree: "on",
    role: "admin", status: "active", email_verified: "true", user_id: "00000000-0000-4000-8000-000000000001", totp_enabled: "true",
  });
  assert.equal(res.status, 200);
  await waitForMail(email, /Confirm your email/);
  const { rows } = await db.query("SELECT user_id, role, email_verified, totp_enabled FROM users");
  assert.equal(rows.length, 1);
  assert.equal(rows[0].role, "member");
  assert.equal(rows[0].email_verified, false);
  assert.equal(rows[0].totp_enabled, false);
  assert.notEqual(rows[0].user_id, "00000000-0000-4000-8000-000000000001");
});

test("AP-02 (API3/API1) editing a recipe ignores owner, hidden flag and id fields sent by a script", async () => {
  const owner = await createUser();
  const other = await createUser();
  const recipe = await createRecipe(owner.user_id);
  await db.query("UPDATE recipes SET is_hidden = TRUE WHERE recipe_id = $1", [recipe.recipe_id]); // hidden by an admin
  const c = client();
  await c.login(owner);
  await c.get(`/recipes/${recipe.recipe_id}/edit`);
  const form = new FormData();
  for (const [k, v] of Object.entries({
    _csrf: c.csrf(), title: "Edited title", description: "Edited description of this recipe.", prep_time: "5", cook_time: "5", servings: "2",
    ingredients: "1 egg", steps: "Boil it.", user_id: other.user_id, is_hidden: "false", recipe_id: "00000000-0000-4000-8000-000000000002",
    created_at: "2000-01-01",
  })) form.append(k, v);
  form.append("main_image", new Blob([PNG], { type: "image/png" }), "m.png");
  const res = await c.request("POST", `/recipes/${recipe.recipe_id}/edit`, { formData: form });
  assert.equal(res.status, 303);
  const { rows: [after] } = await db.query("SELECT * FROM recipes WHERE recipe_id = $1", [recipe.recipe_id]);
  assert.equal(after.title, "Edited title", "the edit itself worked");
  assert.equal(after.user_id, owner.user_id, "owner unchanged");
  assert.equal(after.is_hidden, true, "an admin's hide can't be undone from the form");
  assert.notEqual(after.created_at.getFullYear(), 2000);
});

test("AP-03 (API3 excessive data exposure) public pages never contain a member's email address", async () => {
  const author = await createUser();
  const recipe = await createRecipe(author.user_id);
  await db.query("INSERT INTO comments (recipe_id, user_id, body) VALUES ($1, $2, 'Lovely')", [recipe.recipe_id, author.user_id]);
  const visitor = client();
  const member = await createUser();
  const signedIn = client();
  await signedIn.login(member);
  for (const c of [visitor, signedIn]) {
    for (const path of ["/", "/browse", `/recipes/${recipe.recipe_id}`, `/u/${author.handle}`]) {
      const page = await c.get(path);
      assert.equal(page.status, 200, path);
      assert.ok(!page.text.includes(author.email), `${path} doesn't show the author's email`);
    }
  }
});
