// CSP violation reports over HTTP: accepted without cookies or a CSRF token,
// recorded in a sanitised form, deduplicated, and unable to cause errors.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { resetCspReportState } from "../../routes/csp.js";
import { db, startServer, resetDb } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(async () => { await resetDb(); resetCspReportState(); });

// Sends a report the way a browser does: no cookies, no CSRF token, and an
// Origin that may not match.
const post = (body, type = "application/csp-report", headers = {}) =>
  fetch(`${server.base}/csp-report`, { method: "POST", headers: { "Content-Type": type, ...headers }, body });

const legacy = (blocked, page = "https://blog.example/reset/abcdefghijklmnopqrstuvwx?token=SECRET") =>
  JSON.stringify({ "csp-report": { "document-uri": page, "effective-directive": "script-src-elem", "blocked-uri": blocked } });

const rowsFor = host => db.query(
  "SELECT details, flagged, actor_id FROM audit_log WHERE action = 'csp.violation' AND details->>'blocked' = $1", [host]);

// The audit row is written just after the 204 is sent.
async function waitForRows(host, count) {
  for (let i = 0; i < 40; i++) {
    const { rows } = await rowsFor(host);
    if (rows.length >= count) return rows;
    await new Promise(r => setTimeout(r, 25));
  }
  return (await rowsFor(host)).rows;
}

test("CS-01 a legacy report is accepted with no cookie, no CSRF token and a foreign Origin, and recorded sanitised", async () => {
  const host = `https://csp-${Date.now()}.example`;
  const res = await post(legacy(`${host}/evil.js?steal=1`), "application/csp-report", { Origin: "https://other.example" });
  assert.equal(res.status, 204);
  const rows = await waitForRows(host, 1);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].details, { directive: "script-src-elem", blocked: host, page: "/reset" });
  assert.equal(rows[0].flagged, false, "reports can't trigger admin alert emails");
  assert.equal(rows[0].actor_id, null);
  const everything = JSON.stringify(rows[0].details);
  assert.doesNotMatch(everything, /SECRET|token|steal|\?/);
});

test("CS-02 the Reporting API format (application/reports+json) is accepted", async () => {
  const host = `https://api-${Date.now()}.example`;
  const body = JSON.stringify([{ type: "csp-violation", body: { effectiveDirective: "img-src", blockedURL: `${host}/p.png`, documentURL: "https://blog.example/recipes/1" } }]);
  assert.equal((await post(body, "application/reports+json")).status, 204);
  const rows = await waitForRows(host, 1);
  assert.deepEqual(rows[0].details, { directive: "img-src", blocked: host, page: "/recipes" });
});

test("CS-03 the same report sent repeatedly is recorded once", async () => {
  const host = `https://dup-${Date.now()}.example`;
  for (let i = 0; i < 5; i++) assert.equal((await post(legacy(`${host}/a.js`))).status, 204);
  await waitForRows(host, 1);
  await new Promise(r => setTimeout(r, 150));
  assert.equal((await rowsFor(host)).rows.length, 1);
});

test("CS-04 bad, oversized or wrongly typed reports get a plain answer, never an error page", async () => {
  const broken = await post("{not json");
  assert.equal(broken.status, 400);
  assert.match(broken.headers.get("content-type"), /text\/plain/);

  const huge = await post(JSON.stringify({ "csp-report": { "blocked-uri": "x".repeat(20_000) } }));
  assert.equal(huge.status, 413);

  // A content type that isn't a report type isn't parsed at all: nothing recorded.
  const before = (await db.query("SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'csp.violation'")).rows[0].n;
  const wrongType = await post(legacy("https://nope.example/x"), "text/plain");
  assert.equal(wrongType.status, 204);
  await new Promise(r => setTimeout(r, 150));
  const after = (await db.query("SELECT COUNT(*)::int AS n FROM audit_log WHERE action = 'csp.violation'")).rows[0].n;
  assert.equal(after, before);
});

test("CS-05 only POST is accepted, and pages carry the report-uri", async () => {
  const get = await fetch(`${server.base}/csp-report`);
  assert.equal(get.status, 404);
  const home = await fetch(`${server.base}/about`);
  assert.match(home.headers.get("content-security-policy"), /report-uri \/csp-report/);
});
