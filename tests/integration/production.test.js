// Production-mode checks. The app is started as a separate process with
// NODE_ENV=production behind a (simulated) HTTPS proxy, so the settings that
// only switch on in production are tested too. Each test maps to a row in
// docs/testing/security-test-plan.md.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFile } from "node:child_process";
import net from "node:net";
import { db } from "../../db/pool.js";
import { config } from "../../config.js";
import { createUser } from "./helpers.js";
import { solvePuzzle } from "../../utils/captcha.js";

const BASE = "https://blog.example.test";
let child;
let url;

async function freePort() {
  return new Promise(resolve => {
    const server = net.createServer().listen(0, () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function productionEnv(extra = {}) {
  return {
    ...process.env,
    NODE_ENV: "production",
    APP_BASE_URL: BASE,
    TRUST_PROXY: "1",
    SMTP_USER: "test@example.test",
    SMTP_PASS: "not-used-in-this-test",
    OPERATOR_NAME: "Test Operator",
    SECURITY_CONTACT: "privacy@blog.example.test",
    RATE_LIMIT: "",
    ...extra,
  };
}

before(async () => {
  const port = await freePort();
  url = `http://127.0.0.1:${port}`;
  // The signed-out preview (VL-01, VL-08) allows few pages and searches an hour. For this
  // server they are raised to their highest allowed values so that the per-minute search
  // limit is what PT-07 proves. The preview limits themselves are tested in visitors.test.js.
  const roomy = { LIMIT_PREVIEW_PAGES_PER_HOUR: "60", LIMIT_PREVIEW_PAGES_PER_DAY: "300", LIMIT_PREVIEW_SEARCHES_PER_HOUR: "60" };
  child = spawn(process.execPath, ["index.js"], { env: productionEnv({ PORT: String(port), ...roomy }), stdio: ["ignore", "pipe", "pipe"] });
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Production server didn't start")), 10_000);
    child.stdout.on("data", data => { if (/running at/.test(String(data))) { clearTimeout(timer); resolve(); } });
    child.on("exit", code => reject(new Error(`Production server exited with code ${code}`)));
  });
  // Don't let the child keep this test process alive, and always stop it.
  child.stdout.destroy();
  child.stderr.destroy();
  child.unref();
  process.once("exit", () => child.kill("SIGTERM"));
});

after(async () => { child?.kill("SIGTERM"); await db.end(); });

const viaProxy = (path, proto, init = {}) =>
  fetch(url + path, { ...init, redirect: "manual", headers: { "X-Forwarded-Proto": proto, ...(init.headers ?? {}) } });

test("PT-01 plain HTTP is redirected to the configured https:// address (not the Host header)", async () => {
  const res = await viaProxy("/browse?q=cake", "http", { headers: { Host: "evil.example" } });
  assert.equal(res.status, 308);
  assert.equal(res.headers.get("location"), `${BASE}/browse?q=cake`);
});

test("PT-02 HTTPS responses send HSTS and upgrade-insecure-requests", async () => {
  const res = await viaProxy("/", "https");
  assert.equal(res.status, 200);
  assert.match(res.headers.get("strict-transport-security"), /max-age=31536000/);
  assert.match(res.headers.get("content-security-policy"), /upgrade-insecure-requests/);
});

test("PT-03 form and session cookies use the __Host- prefix and are Secure, HttpOnly, SameSite=Lax", async () => {
  const checkCookie = cookie => {
    assert.match(cookie, /; Secure/i);
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Lax/i);
    assert.match(cookie, /Path=\//);
    assert.doesNotMatch(cookie, /Domain=/i);
  };
  const page = await viaProxy("/login", "https");
  const formCookie = page.headers.getSetCookie().find(line => line.startsWith("__Host-sfb-form="));
  assert.ok(formCookie, "__Host- form cookie set");
  checkCookie(formCookie);
  assert.ok(!page.headers.getSetCookie().some(line => line.startsWith("__Host-foodblog=")), "no session for just opening the page");
  // The session cookie appears once the password is right.
  const user = await createUser();
  const html = await page.text();
  const answer = solvePuzzle(html.match(/data-pow="([^"]+)"/)[1]);
  const res = await viaProxy("/login", "https", {
    method: "POST",
    headers: { Cookie: formCookie.split(";")[0], Origin: BASE, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ _csrf: html.match(/name="_csrf" value="([^"]+)"/)[1], _pow: answer, email: user.email, password: user.password }).toString(),
  });
  assert.equal(res.status, 303);
  const session = res.headers.getSetCookie().find(line => line.startsWith("__Host-foodblog="));
  assert.ok(session, "__Host- session cookie set");
  checkCookie(session);
});

test("PT-04 a malformed id gets a plain 404 in production, with no stack or error details (the 500 page is checked in EH-01)", async () => {
  const res = await viaProxy(`/recipes/${"x".repeat(5000)}`, "https");
  const body = await res.text();
  assert.equal(res.status, 404);
  assert.doesNotMatch(body, /at .*\.js:\d+|stack|Error:/);
});

test("PT-05 health check answers over the internal network", async () => {
  const res = await viaProxy("/healthz", "http");
  assert.equal(res.status, 200);
  assert.equal(await res.text(), "ok");
});

function startExpectingFailure(extra) {
  return new Promise(resolve => {
    execFile(process.execPath, ["-e", "import('./config.js')"], { env: productionEnv(extra) }, (err, stdout, stderr) => resolve({ failed: Boolean(err), stderr }));
  });
}

test("PT-06 production refuses to start without HTTPS, email or strong secrets (fail closed)", async () => {
  let r = await startExpectingFailure({ APP_BASE_URL: "http://blog.example.test" });
  assert.ok(r.failed);
  assert.match(r.stderr, /https:\/\//);
  r = await startExpectingFailure({ SMTP_USER: "", SMTP_PASS: "", EMAIL_USER: "", EMAIL_PASS: "" });
  assert.ok(r.failed);
  assert.match(r.stderr, /SMTP_USER/);
  r = await startExpectingFailure({ PEPPER: "short" });
  assert.ok(r.failed);
  assert.match(r.stderr, /PEPPER/);
  r = await startExpectingFailure({ DB_HOST: "db.example.test", DB_SSL: "off" });
  assert.ok(r.failed);
  assert.match(r.stderr, /TLS/);
  r = await startExpectingFailure({ ENCRYPTION_KEY: "" });
  assert.ok(r.failed);
  assert.match(r.stderr, /ENCRYPTION_KEY/);
  r = await startExpectingFailure({ EMAIL_INDEX_KEY: process.env.ENCRYPTION_KEY });
  assert.ok(r.failed);
  assert.match(r.stderr, /must be different keys/);
  r = await startExpectingFailure({ SMTP_USER: "", SMTP_PASS: "", BREVO_API_KEY: "xkeysib-test", MAIL_FROM: "" });
  assert.ok(r.failed);
  assert.match(r.stderr, /MAIL_FROM/);
  r = await startExpectingFailure({ SMTP_USER: "", SMTP_PASS: "", MAILJET_API_KEY: "pub", MAILJET_SECRET_KEY: "priv", MAIL_FROM: "" });
  assert.ok(r.failed);
  assert.match(r.stderr, /MAIL_FROM/);
  r = await startExpectingFailure({ MAILJET_API_KEY: "pub", MAILJET_SECRET_KEY: "" });
  assert.ok(r.failed);
  assert.match(r.stderr, /MAILJET_API_KEY and MAILJET_SECRET_KEY must both be set/);
  r = await startExpectingFailure({ MAIL_PROVIDER: "mailjet" });
  assert.ok(r.failed);
  assert.match(r.stderr, /MAIL_PROVIDER=mailjet needs/);
  r = await startExpectingFailure({ DB_SSL_CA: "not a certificate" });
  assert.ok(r.failed);
  assert.match(r.stderr, /DB_SSL_CA/);
  // The privacy notice must name who runs the site and how to contact them.
  r = await startExpectingFailure({ OPERATOR_NAME: "" });
  assert.ok(r.failed);
  assert.match(r.stderr, /OPERATOR_NAME/);
});

test("PT-07 searches are limited per address per minute, and a flood is logged once, not per request", async () => {
  const started = new Date();
  const allowed = config.limits.rateSearchPerMin;
  // Each part uses its own visitor address (behind the proxy, TRUST_PROXY=1),
  // because every signed-out page, refused or not, also counts against that
  // address's free preview (VL-01), which a 30-search flood uses up.
  const from = ip => ({ headers: { "X-Forwarded-For": ip } });
  const statuses = [];
  for (let i = 0; i < allowed + 20; i++) statuses.push((await viaProxy(`/browse?q=soup${i}`, "https", from("198.51.100.7"))).status);
  assert.deepEqual(statuses.slice(0, allowed), Array(allowed).fill(200));
  assert.deepEqual(statuses.slice(allowed), Array(20).fill(429));
  let logged = 0;
  for (let i = 0; i < 40 && logged === 0; i++) {
    await new Promise(r => setTimeout(r, 50));
    ({ rows: [{ n: logged }] } = await db.query(
      "SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'rate_limit.hit' AND details->>'limiter' = 'search' AND created_at >= $1",
      [started],
    ));
  }
  assert.equal(logged, 1, "20 refused requests, 1 log row");
  // A second address uses up its searches for the minute, then browses.
  for (let i = 0; i < allowed; i++) assert.equal((await viaProxy(`/browse?q=pie${i}`, "https", from("198.51.100.8"))).status, 200);
  assert.equal((await viaProxy("/browse?q=one-more", "https", from("198.51.100.8"))).status, 429, "its searches are used up");
  assert.equal((await viaProxy("/browse", "https", from("198.51.100.8"))).status, 200, "browsing without a search still works");
});
