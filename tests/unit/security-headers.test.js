// Unit tests: security headers (clickjacking, CSP, MIME sniffing).
import { test } from "node:test";
import assert from "node:assert/strict";
import { securityHeaders } from "../../middleware/securityHeaders.js";

function collect() {
  const headers = {};
  const res = {
    set: (name, value) => (typeof name === "string" ? (headers[name] = value) : Object.assign(headers, name)),
    removeHeader() {},
  };
  securityHeaders({}, res, () => {});
  return headers;
}

test("framing is forbidden (clickjacking)", () => {
  const h = collect();
  assert.equal(h["X-Frame-Options"], "DENY");
  assert.match(h["Content-Security-Policy"], /frame-ancestors 'none'/);
});

test("CSP blocks inline and third-party scripts", () => {
  const csp = collect()["Content-Security-Policy"];
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /base-uri 'none'/);
  assert.match(csp, /form-action 'self'/);
});

test("MIME sniffing is disabled and referrers are limited", () => {
  const h = collect();
  assert.equal(h["X-Content-Type-Options"], "nosniff");
  assert.equal(h["Referrer-Policy"], "strict-origin-when-cross-origin");
});

test("CSP asks browsers to report violations to the site's own report address", () => {
  assert.match(collect()["Content-Security-Policy"], /report-uri \/csp-report(;|$)/);
});

test("OC-01 behind Cloudflare, requests without the origin secret are refused (except the host's health check); without a secret nothing is checked", async () => {
  const { originCheck } = await import("../../middleware/originCheck.js");
  const secret = "s".repeat(40);
  const run = (mw, path, header) => {
    const res = { code: 200, body: "", status(c) { this.code = c; return this; }, set() { return this; }, type() { return this; }, send(b) { this.body = b; return this; } };
    let passed = false;
    mw({ path, get: () => header }, res, () => { passed = true; });
    return { passed, res };
  };
  const mw = originCheck(secret);
  assert.equal(run(mw, "/", secret).passed, true, "right secret passes");
  const wrong = run(mw, "/", "s".repeat(39));
  assert.equal(wrong.passed, false);
  assert.equal(wrong.res.code, 403);
  assert.equal(run(mw, "/login", undefined).passed, false, "no header: refused");
  assert.equal(run(mw, "/healthz", undefined).passed, true, "health check still answers");
  assert.equal(run(originCheck(""), "/", undefined).passed, true, "no secret configured: no check");
});
