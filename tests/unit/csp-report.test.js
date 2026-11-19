// Unit tests: CSP violation reports are reduced to harmless summaries and
// the recording budget cannot be used to fill the audit log.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import {
  summariseReports, cleanBlocked, cleanPage, cleanDirective, shouldRecord, resetCspReportState, MAX_ROWS_PER_HOUR,
} from "../../routes/csp.js";

beforeEach(resetCspReportState);

test("CR-01 the legacy report-uri format is understood", () => {
  const out = summariseReports({
    "csp-report": {
      "document-uri": "https://blog.example/recipes/0b9f6f9e-1111-4222-8333-444455556666?utm=1",
      "violated-directive": "script-src 'self'",
      "effective-directive": "script-src-elem",
      "blocked-uri": "https://evil.example/x.js?steal=1",
    },
  });
  assert.deepEqual(out, [{ directive: "script-src-elem", blocked: "https://evil.example", page: "/recipes" }]);
});

test("CR-02 the Reporting API format is understood, and other report types are ignored", () => {
  const out = summariseReports([
    { type: "csp-violation", body: { effectiveDirective: "img-src", blockedURL: "data", documentURL: "https://blog.example/" } },
    { type: "deprecation", body: { id: "x" } },
    null,
  ]);
  assert.deepEqual(out, [{ directive: "img-src", blocked: "data", page: "/" }]);
});

test("CR-03 a page address that holds a token is reduced to its first path segment; no query string survives", () => {
  assert.equal(cleanPage("https://blog.example/reset/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA?next=/account"), "/reset");
  assert.equal(cleanPage("https://blog.example/"), "/");
  assert.equal(cleanPage("https://blog.example/%3Cscript%3E/x"), "/…");
  assert.equal(cleanPage("not a url"), "other");
  assert.equal(cleanPage(undefined), "other");
  assert.equal(cleanPage("https://a.example/p/q?token=secret#frag"), "/p");
  assert.equal(cleanBlocked("https://a.example/p/q?token=secret#frag"), "https://a.example");
  assert.equal(cleanBlocked("http://a.example:8080/path?x=1"), "http://a.example:8080");
});

test("CR-04 the blocked item keeps only its site or a keyword", () => {
  assert.equal(cleanBlocked("inline"), "inline");
  assert.equal(cleanBlocked("eval"), "eval");
  assert.equal(cleanBlocked("https://cdn.example:8443/lib.js?v=3"), "https://cdn.example:8443");
  assert.equal(cleanBlocked("data:image/png;base64,AAAA"), "data");
  assert.equal(cleanBlocked("chrome-extension://abcdef/inject.js"), "chrome-extension");
  assert.equal(cleanBlocked(""), "unknown");
  assert.equal(cleanBlocked({ a: 1 }), "unknown");
  assert.equal(cleanBlocked("%%% definitely not a url"), "other");
  assert.ok(cleanBlocked(`https://${"a".repeat(500)}.example/`).length <= 100, "truncated");
});

test("CR-05 junk, huge or hostile input yields nothing harmful", () => {
  assert.deepEqual(summariseReports(undefined), []);
  assert.deepEqual(summariseReports("csp-report"), []);
  assert.deepEqual(summariseReports({ "csp-report": "x" }), []);
  assert.equal(cleanDirective("script-src 'self'"), "other", "only a bare directive name is accepted");
  assert.equal(cleanDirective("<script>alert(1)</script>"), "other");
  const many = Array.from({ length: 100 }, () => ({ type: "csp-violation", body: { effectiveDirective: "img-src" } }));
  assert.ok(summariseReports(many).length <= 5, "a single request can't carry a stream of reports");
});

test("CR-06 the same report is recorded once an hour", () => {
  const report = { directive: "img-src", blocked: "https://x.example", page: "/" };
  const t = Date.now();
  assert.equal(shouldRecord(report, t), true);
  assert.equal(shouldRecord(report, t + 1000), false);
  assert.equal(shouldRecord({ ...report, blocked: "https://y.example" }, t + 2000), true, "a different report is new");
  assert.equal(shouldRecord(report, t + 61 * 60 * 1000), true, "recorded again in the next hour");
});

test("CR-07 the whole site records at most a fixed number of rows an hour", () => {
  const t = Date.now();
  let recorded = 0;
  for (let i = 0; i < MAX_ROWS_PER_HOUR * 3; i++) {
    if (shouldRecord({ directive: "img-src", blocked: `https://host${i}.example`, page: "/" }, t + i)) recorded += 1;
  }
  assert.equal(recorded, MAX_ROWS_PER_HOUR);
  assert.equal(shouldRecord({ directive: "img-src", blocked: "https://later.example", page: "/" }, t + 61 * 60 * 1000), true);
});
