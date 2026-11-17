// Production-mode checks. The app is started as a separate process with
// NODE_ENV=production behind a (simulated) HTTPS proxy, so the settings that
// only switch on in production are tested too. Each test maps to a row in
// docs/testing/security-test-plan.md.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFile } from "node:child_process";
import net from "node:net";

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
    RATE_LIMIT: "",
    ...extra,
  };
}

before(async () => {
  const port = await freePort();
  url = `http://127.0.0.1:${port}`;
  child = spawn(process.execPath, ["index.js"], { env: productionEnv({ PORT: String(port) }), stdio: ["ignore", "pipe", "pipe"] });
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

after(() => child?.kill("SIGTERM"));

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

test("PT-03 session cookie uses the __Host- prefix and is Secure, HttpOnly, SameSite=Lax", async () => {
  const res = await viaProxy("/login", "https");
  const cookie = res.headers.getSetCookie().find(line => line.startsWith("__Host-foodblog="));
  assert.ok(cookie, "__Host- cookie set");
  assert.match(cookie, /; Secure/i);
  assert.match(cookie, /HttpOnly/i);
  assert.match(cookie, /SameSite=Lax/i);
  assert.match(cookie, /Path=\//);
  assert.doesNotMatch(cookie, /Domain=/i);
});

test("PT-04 errors don't reveal details in production", async () => {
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
});
