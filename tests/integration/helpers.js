// Helpers for the HTTP-level integration tests.
// These need a separate, empty PostgreSQL test database set up with
// db/schema.sql and db/roles.sql, and a .env.test file (see README).
import { db } from "../../db/pool.js";
import { config } from "../../config.js";
import { encryptProfile, newHandle } from "../../db/users.js";
import { hashPassword } from "../../utils/passwords.js";
import { encrypt } from "../../utils/crypto.js";
import { generateSecret, hotp, currentStep } from "../../utils/totp.js";
import app from "../../index.js";
import { outbox } from "../../utils/mailer.js";
import { signupStamp } from "../../utils/signupGuard.js";
import { solvePuzzle } from "../../utils/captcha.js";

export { db };
export const UA = "IntegrationTest/1.0";

// Safety guard: these tests DELETE ALL DATA in the database they use, so
// they refuse to run unless the database name ends in "_test".
function testDatabaseName() {
  if (process.env.DATABASE_URL) return new URL(process.env.DATABASE_URL).pathname.slice(1);
  return process.env.DB_NAME ?? "";
}

async function checkTestDatabase() {
  const name = testDatabaseName();
  if (!name.endsWith("_test")) {
    throw new Error(`Refusing to run: the integration tests delete all data, and the database "${name}" doesn't end in "_test". Point them at a separate test database (see README > Tests).`);
  }
  try {
    await db.query("SELECT 1 FROM trusted_devices LIMIT 1");
    await db.query("SELECT failed_2fa FROM users LIMIT 1");
    await db.query("SELECT 1 FROM site_settings LIMIT 1");
    await db.query("SELECT 1 FROM images LIMIT 1");
  } catch (err) {
    throw new Error(
      `Can't use the test database "${name}" (${err.message}). Create it and run db/schema.sql and db/roles.sql on it ` +
      "(README > Tests; for an older test database also run db/migrations/004_abuse_controls.sql and 005_images_in_database.sql), and give the tests its settings with TEST_ENV_FILE or a .env.test file.",
    );
  }
}

export async function startServer() {
  await checkTestDatabase();
  const server = app.listen(0);
  await new Promise(resolve => server.once("listening", resolve));
  server.unref(); // never keep the test process alive on its own
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => new Promise(resolve => server.close(resolve)) };
}

// Clears all data except the append-only audit log (the app role cannot
// delete from it, which is itself one of the things under test).
export async function resetDb() {
  await db.query(`DELETE FROM "session"`);
  await db.query("DELETE FROM site_settings");
  await db.query("DELETE FROM daily_counters");
  await db.query("DELETE FROM limiter_state");
  for (const table of ["admin_requests", "reports", "login_otps", "comments", "follows", "blocks", "recipes", "images", "users"]) {
    await db.query(`DELETE FROM ${table}`);
  }
}

let counter = 0;
// Test members are established accounts (30 days old) unless a test says
// otherwise with `ageDays`, because accounts under a week old get smaller
// browsing allowances (utils/visitors.js, tests NA-*), and most tests are not
// about that.
export async function createUser({ role = "member", status = "active", password = "purple tomato river cloud", verified = true, totp = true, ageDays = 30 } = {}) {
  counter += 1;
  const email = `user${counter}.${Date.now()}@example.test`;
  const firstName = "Test";
  const lastName = `User${counter}`;
  const profile = encryptProfile({ email, firstName, lastName });
  const secret = generateSecret();
  const { rows } = await db.query(
    `INSERT INTO users (handle, email_hash, email_enc, first_name_enc, last_name_enc, password_hash,
                        role, status, email_verified, totp_secret_enc, totp_enabled, created_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11, NOW() - make_interval(days => $12)) RETURNING *`,
    [newHandle(), profile.emailHash, profile.emailEnc, profile.firstNameEnc, profile.lastNameEnc,
      await hashPassword(password, config.pepper), role, status, verified,
      totp ? encrypt(secret, config.encryptionKey, "users.totp_secret") : null, totp, ageDays],
  );
  return { ...rows[0], email, password, secret, lastStep: -1 };
}

// Next valid authenticator code for this user (never reuses a step).
export function nextCode(user) {
  const step = Math.max(currentStep(), user.lastStep + 1);
  user.lastStep = step;
  return hotp(user.secret, step);
}

export async function createRecipe(userId, overrides = {}) {
  const { rows } = await db.query(
    `INSERT INTO recipes (user_id, title, description, ingredients, steps, prep_time, cook_time, servings, main_image)
     VALUES ($1, $2, $3, $4, $5, 5, 10, 2, '00000000-0000-4000-8000-000000000000.jpg') RETURNING *`,
    [userId, overrides.title ?? "Test recipe", overrides.description ?? "A recipe used in tests.",
      overrides.ingredients ?? ["1 egg"], overrides.steps ?? ["Cook it."]],
  );
  return rows[0];
}

// Minimal browser: keeps cookies, sends a fixed User-Agent and the same
// Origin header a real browser sends for same-site form posts.
export class Client {
  constructor(base, { userAgent = UA } = {}) {
    this.base = base;
    this.userAgent = userAgent;
    this.cookies = new Map();
    this.lastHtml = "";
  }

  cookieHeader() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  }

  store(res) {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(";");
      const [name, ...rest] = pair.split("=");
      const value = rest.join("=");
      if (!value || /expires=Thu, 01 Jan 1970/i.test(line)) this.cookies.delete(name.trim());
      else this.cookies.set(name.trim(), value);
    }
  }

  async request(method, path, { form, formData, headers = {} } = {}) {
    const init = {
      method,
      redirect: "manual",
      headers: { "User-Agent": this.userAgent, Cookie: this.cookieHeader(), ...headers },
    };
    if (method !== "GET") init.headers.Origin ??= this.base;
    if (form) {
      init.body = new URLSearchParams(form).toString();
      init.headers["Content-Type"] = "application/x-www-form-urlencoded";
    }
    if (formData) init.body = formData;
    const res = await fetch(this.base + path, init);
    this.store(res);
    const text = await res.text();
    if (method === "GET") this.lastHtml = text;
    // A page that is shown again after a refused form carries a new puzzle,
    // as it would in a browser.
    const puzzle = text.match(/data-pow="([^"]+)"/);
    if (puzzle) this.lastPuzzle = puzzle[1];
    return { status: res.status, text, headers: res.headers, location: res.headers.get("location") };
  }

  get(path, options) { return this.request("GET", path, options); }
  // A person fills in the sign-up form for a while before pressing the button.
  // So that tests which are not about the minimum-time check do not have to
  // sit and wait, a sign-up post without an "_t" field gets a genuine stamp
  // (signed with the real secret, for this session) that is a minute old. The
  // sign-up checks themselves (tests/integration/signup-guard.test.js) send
  // their own stamps, or none, by passing "_t" explicitly.
  agedSignupStamp(ageMs = 60_000) {
    const key = this.cookies.get("sfb.form");
    return key ? signupStamp(key, Date.now() - ageMs) : "";
  }

  // The answer to the browser check on the most recently loaded page, as the
  // site's script (public/js/check.js) would fill it in.
  puzzleAnswer() {
    const puzzle = this.lastPuzzle;
    this.lastPuzzle = null; // each puzzle works once
    return puzzle ? solvePuzzle(puzzle) : "";
  }

  // Forms with the browser check get the answer filled in, as a browser with
  // JavaScript would, unless the test passes "_pow" itself (tests CP-*).
  post(path, form, options = {}) {
    if (path === "/signup" && form && !("_t" in form)) form = { ...form, _t: this.agedSignupStamp() };
    if (["/signup", "/login", "/forgot-password"].includes(path) && form && !("_pow" in form)) {
      form = { ...form, _pow: this.puzzleAnswer() };
    }
    // The sign-in form carries where to go afterwards in a hidden field.
    if (path === "/login" && form && !("next" in form)) {
      const next = this.lastHtml.match(/name="next" value="([^"]*)"/);
      if (next?.[1]) form = { ...form, next: next[1].replace(/&amp;/g, "&") };
    }
    return this.request("POST", path, { ...options, form });
  }

  // CSRF token from the most recently loaded page.
  csrf() {
    const match = this.lastHtml.match(/name="_csrf" value="([^"]+)"/);
    if (!match) throw new Error("No CSRF token on the last page");
    return match[1];
  }

  async login(user) {
    await this.get("/login");
    const first = await this.post("/login", { _csrf: this.csrf(), email: user.email, password: user.password });
    if (first.status !== 303) throw new Error(`Password step failed: ${first.status}`);
    await this.get("/login");
    const second = await this.post("/login/verify", { _csrf: this.csrf(), code: nextCode(user) });
    if (second.status !== 303) throw new Error(`Code step failed: ${second.status}`);
    await this.get("/");
    return second;
  }
}

export function sessionCookie(client) {
  return client.cookies.get("foodblog.sid");
}

// A page without its per-visitor random parts (form token, browser-check
// puzzle), so two pages can be compared for everything else.
export function textOnly(html) {
  return html.replace(/<input type="hidden" name="_csrf"[^>]*>/g, "").replace(/ data-pow="[^"]*"/g, "");
}

// Emails are sent in the background; in tests they are collected in the
// mailer's outbox. Waits for the newest message to `to` matching `subject`.
export async function waitForMail(to, subject, { after = 0, timeoutMs = 4000 } = {}) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const found = outbox.filter(m => m.to === to && subject.test(m.subject) && m.at >= after).pop();
    if (found) return found;
    await new Promise(r => setTimeout(r, 25));
  }
  throw new Error(`No email to ${to} matching ${subject}`);
}

export const linkIn = message => message.text.match(/https?:\/\/\S+/)[0];
export const codeIn = message => message.text.match(/\b(\d{6})\b/)[1];

// Path part of a link from an email (tests talk to a random port).
export const pathOf = link => new URL(link).pathname;

export async function signInWithEmailCode(c, email, password) {
  const started = Date.now();
  await c.get("/login");
  const step1 = await c.post("/login", { _csrf: c.csrf(), email, password });
  if (step1.status !== 303) return step1;
  const message = await waitForMail(email, /sign-in code/, { after: started });
  await c.get("/login");
  return c.post("/login/verify", { _csrf: c.csrf(), code: codeIn(message) });
}
