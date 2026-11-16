// Unit tests: hand-written CSRF protection (no database needed).
import { test } from "node:test";
import assert from "node:assert/strict";
import { getCsrfToken, verifyCsrfToken, verifyOrigin } from "../../middleware/csrf.js";

function fakeReq({ method = "POST", headers = {}, body = {}, session = {} } = {}) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return { method, body, session, protocol: "http", path: "/x", ip: "127.0.0.1", get: name => lower[name.toLowerCase()] };
}
function fakeRes() {
  return { statusCode: 200, status(code) { this.statusCode = code; return this; }, render() { this.rendered = true; return this; } };
}
function run(middleware, req) {
  const res = fakeRes();
  let passed = false;
  middleware(req, res, () => { passed = true; });
  return { passed, status: res.statusCode };
}

test("token is random, 256-bit and stable for the session", () => {
  const session = {};
  const token = getCsrfToken({ session });
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(getCsrfToken({ session }), token);
  assert.notEqual(getCsrfToken({ session: {} }), token);
});

test("POST with the correct token is allowed", () => {
  const session = { csrfToken: "a".repeat(43) };
  assert.equal(run(verifyCsrfToken, fakeReq({ session, body: { _csrf: "a".repeat(43) } })).passed, true);
});

test("POST with a missing or wrong token is blocked with 403", () => {
  const session = { csrfToken: "a".repeat(43) };
  for (const body of [{}, { _csrf: "" }, { _csrf: "b".repeat(43) }, { _csrf: ["a".repeat(43)] }]) {
    const result = run(verifyCsrfToken, fakeReq({ session, body }));
    assert.equal(result.passed, false);
    assert.equal(result.status, 403);
  }
});

test("a session without a token can't be satisfied by an empty token", () => {
  assert.equal(run(verifyCsrfToken, fakeReq({ session: {}, body: { _csrf: "" } })).passed, false);
});

test("GET requests are not checked (they must not change anything)", () => {
  assert.equal(run(verifyCsrfToken, fakeReq({ method: "GET" })).passed, true);
});

test("Origin check: same site passes, other sites are blocked", () => {
  const ok = fakeReq({ headers: { Host: "localhost:3000", Origin: "http://localhost:3000" } });
  assert.equal(run(verifyOrigin, ok).passed, true);
  const evil = fakeReq({ headers: { Host: "localhost:3000", Origin: "https://evil.example" } });
  assert.equal(run(verifyOrigin, evil).status, 403);
  const nullOrigin = fakeReq({ headers: { Host: "localhost:3000", Origin: "null" } });
  assert.equal(run(verifyOrigin, nullOrigin).status, 403);
});

test("Sec-Fetch-Site cross-site requests are blocked", () => {
  const req = fakeReq({ headers: { Host: "localhost:3000", "Sec-Fetch-Site": "cross-site" } });
  assert.equal(run(verifyOrigin, req).status, 403);
  const same = fakeReq({ headers: { Host: "localhost:3000", "Sec-Fetch-Site": "same-origin" } });
  assert.equal(run(verifyOrigin, same).passed, true);
});
