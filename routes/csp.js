// Content-Security-Policy violation reports.
//
// When the browser blocks something because of the site's CSP (a script that
// shouldn't be there, a resource from another site), it posts a small report
// here (the CSP header's report-uri). Reports help spot injected content or a
// page that needs a policy change, but anyone on the internet can post
// anything to this address, so it is handled defensively:
//
//  * it runs BEFORE sessions and the CSRF checks (browsers send reports
//    without cookies or a CSRF token), so it must never touch anything
//    sensitive: it only ever writes a short, sanitised audit row;
//  * tiny body limit, only the two report content types are parsed, own
//    rate limit per address;
//  * only a few harmless fields are kept, and URLs are reduced (see
//    cleanBlocked and cleanPage): never a full URL or query string, because
//    page addresses can contain sign-in or reset tokens;
//  * the same report is recorded once an hour, and the whole site records at
//    most MAX_ROWS_PER_HOUR rows an hour, so a flood can't fill the audit log.
import express from "express";
import { audit } from "../utils/audit.js";
import { limits } from "../middleware/rateLimit.js";
import { config } from "../config.js";

export const MAX_ROWS_PER_HOUR = config.limits.cspRowsPerHour;
const MAX_REPORTS_PER_REQUEST = 5;
const WINDOW_MS = 60 * 60 * 1000;

const KEYWORD_RE = /^[a-z-]{1,25}$/;       // "inline", "eval", "data", "blob", "wasm-eval" ...
const DIRECTIVE_RE = /^[a-z-]{3,40}$/;

const text = value => (typeof value === "string" ? value : "");
const cut = (value, n = 100) => value.slice(0, n);

// What was blocked: a keyword, or just the site it came from ("https://x.example").
export function cleanBlocked(value) {
  const raw = text(value).trim();
  if (!raw) return "unknown";
  if (KEYWORD_RE.test(raw)) return raw;
  try {
    const url = new URL(raw);
    if (url.protocol === "http:" || url.protocol === "https:" || url.protocol === "ws:" || url.protocol === "wss:") {
      return cut(`${url.protocol}//${url.host}`);
    }
    return cut(url.protocol.slice(0, -1)); // "data", "blob", "chrome-extension" ...
  } catch {
    return "other";
  }
}

// Which page: only the first path segment ("/recipes", "/reset"), made of
// harmless characters. The rest of an address may be a recipe id or a token.
export function cleanPage(value) {
  try {
    const { pathname } = new URL(text(value));
    const first = pathname.split("/")[1] ?? "";
    return /^[A-Za-z0-9._-]{0,30}$/.test(first) ? `/${first}` : "/…";
  } catch {
    return "other";
  }
}

export const cleanDirective = value => (DIRECTIVE_RE.test(text(value)) ? text(value) : "other");

// Accepts both report formats and returns clean summaries (at most a few).
//  * legacy report-uri:  { "csp-report": { "effective-directive": ..., "blocked-uri": ..., "document-uri": ... } }
//  * Reporting API:      [ { type: "csp-violation", body: { effectiveDirective, blockedURL, documentURL } } ]
export function summariseReports(body) {
  const found = [];
  if (Array.isArray(body)) {
    for (const item of body) {
      if (item && typeof item === "object" && item.type === "csp-violation" && item.body && typeof item.body === "object") {
        const b = item.body;
        found.push({ directive: b.effectiveDirective ?? b.violatedDirective, blocked: b.blockedURL, page: b.documentURL });
      }
    }
  } else if (body && typeof body === "object" && body["csp-report"] && typeof body["csp-report"] === "object") {
    const r = body["csp-report"];
    found.push({ directive: r["effective-directive"] ?? r["violated-directive"], blocked: r["blocked-uri"], page: r["document-uri"] });
  }
  return found.slice(0, MAX_REPORTS_PER_REQUEST).map(r => ({
    directive: cleanDirective(text(r.directive).split(" ")[0]),
    blocked: cleanBlocked(r.blocked),
    page: cleanPage(r.page),
  }));
}

// ---- Recording budget (in memory: resets when the app restarts, which only
// means a few more rows are allowed that hour).
let windowStart = Date.now();
let seen = new Set();
let rows = 0;

export function resetCspReportState() {
  windowStart = Date.now();
  seen = new Set();
  rows = 0;
}

// True if this report should be written to the audit log now.
export function shouldRecord(report, now = Date.now()) {
  if (now - windowStart >= WINDOW_MS) {
    windowStart = now;
    seen = new Set();
    rows = 0;
  }
  const key = `${report.directive}|${report.blocked}|${report.page}`;
  if (seen.has(key) || rows >= MAX_ROWS_PER_HOUR) return false;
  seen.add(key);
  rows += 1;
  return true;
}

const router = express.Router();

router.post(
  "/csp-report",
  limits.cspReport,
  express.json({ type: ["application/csp-report", "application/reports+json"], limit: "8kb" }),
  async (req, res) => {
    res.status(204).end();
    for (const report of summariseReports(req.body)) {
      if (shouldRecord(report)) await audit(req, "csp.violation", { details: report });
    }
  },
  // Bad JSON or too large: a plain answer, never a page, never a logged error.
  (err, req, res, next) => {
    if (res.headersSent) return next(err);
    return res.status(err.status === 413 ? 413 : 400).type("text/plain").send("Bad report");
  },
);

export default router;
