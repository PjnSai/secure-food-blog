// Cross-site request forgery protection, written without a library.
//
// Three independent layers:
//  1. The session cookie is SameSite=Lax, so browsers do not send it on
//     forms or background requests started by another site (set in index.js).
//  2. verifyOrigin: state-changing requests must come from this site, judged
//     by the browser-controlled Origin / Sec-Fetch-Site headers.
//  3. verifyCsrfToken: every form carries a secret random token tied to the
//     session (synchroniser token pattern). Another site cannot read it, so
//     it cannot build a valid form.
import crypto from "node:crypto";
import { safeEqual } from "../utils/crypto.js";
import { audit } from "../utils/audit.js";
import { limits, both } from "./rateLimit.js";
import { config } from "../config.js";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
// In production the only acceptable origin is the configured public address
// (APP_BASE_URL), never one built from the request's Host header, which a
// misconfigured proxy or an attacker could influence. Locally (localhost,
// 127.0.0.1, any port) the request's own address is used.
const PRODUCTION_ORIGIN = config.isProduction ? new URL(config.baseUrl).origin : null;

export function getCsrfToken(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("base64url");
  }
  return req.session.csrfToken;
}

// Makes the token available to templates as `csrfToken` for signed-in
// visitors (and anyone mid-way through signing in). Anonymous visitors only
// get a token (and so a session) on pages that contain a form, via
// withCsrf, so bots crawling public pages don't create sessions.
export function exposeCsrfToken(req, res, next) {
  const hasState = Boolean(req.session?.userId || req.session?.pending || req.session?.csrfToken);
  res.locals.csrfToken = hasState ? getCsrfToken(req) : "";
  next();
}

// Signed-out visitors get a session only to hold this token (and a sign-in
// in progress). It lasts 1 hour instead of the usual 8, so repeatedly
// loading the sign-in page can't fill the session table for long.
const ANONYMOUS_SESSION_MS = config.limits.anonymousSessionMin * 60_000;
const newSessionLimit = both(limits.newSession, limits.newSessionSite);

export function withCsrf(req, res, next) {
  const setUp = () => {
    if (!req.session.userId) req.session.cookie.maxAge = ANONYMOUS_SESSION_MS;
    res.locals.csrfToken = getCsrfToken(req);
    next();
  };
  // A brand-new anonymous session costs a database row, and bots can ask
  // for thousands. Limit how fast one address can start new ones (visitors
  // who already have a session are not counted).
  if (!req.session.userId && !req.session.csrfToken) return newSessionLimit(req, res, setUp);
  return setUp();
}

function reject(req, res, reason) {
  audit(req, "csrf.rejected", { details: { reason, path: req.path } });
  return res.status(403).render("error.ejs", {
    title: "Request blocked",
    message: "This form has expired or did not come from this site. Go back, refresh the page and try again.",
  });
}

export function verifyOrigin(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();

  const fetchSite = req.get("Sec-Fetch-Site");
  if (fetchSite && !["same-origin", "none"].includes(fetchSite)) {
    return reject(req, res, `sec-fetch-site:${fetchSite}`);
  }

  const origin = req.get("Origin");
  if (origin && origin !== "null") {
    const expected = PRODUCTION_ORIGIN ?? `${req.protocol}://${req.get("Host")}`;
    if (origin !== expected) return reject(req, res, "origin-mismatch");
  } else if (origin === "null") {
    return reject(req, res, "null-origin");
  }
  return next();
}

export function verifyCsrfToken(req, res, next) {
  if (SAFE_METHODS.has(req.method)) return next();
  const expected = req.session?.csrfToken;
  const submitted = typeof req.body?._csrf === "string" ? req.body._csrf : "";
  if (!expected || !submitted || !safeEqual(expected, submitted)) {
    return reject(req, res, "bad-token");
  }
  return next();
}
