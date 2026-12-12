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

// Makes the token available to templates as `csrfToken`: the session's for
// signed-in visitors (and anyone mid-way through signing in), the form-cookie
// token for a signed-out visitor who already has the form cookie (so a form
// shown again after a mistake still works). Nobody gets a session here.
export function exposeCsrfToken(req, res, next) {
  req.formKey = readFormKey(req);
  const hasState = Boolean(req.session?.userId || req.session?.pending || req.session?.csrfToken);
  res.locals.csrfToken = hasState ? getCsrfToken(req) : (req.formKey ? formToken(req.formKey) : "");
  next();
}

// Signed-out visitors don't get a session (a database row) just to see a
// form. Instead their forms use a signed double-submit token (OWASP CSRF
// Prevention Cheat Sheet): a random "form cookie" (HttpOnly, SameSite=Lax,
// __Host- prefixed in production) and a token that is an HMAC of it with
// SESSION_SECRET. Another site can neither read the cookie nor work out the
// token, so it still can't build a valid form, and bots loading the sign-in
// page by the thousand cost the database nothing. A session is only created
// once someone gets a password right (the code step) or signs in.
export const FORM_COOKIE = config.isProduction ? "__Host-sfb-form" : "sfb.form";
const FORM_KEY_RE = /^[A-Za-z0-9_-]{43}$/;
const FORM_COOKIE_MS = config.limits.anonymousSessionMin * 60_000;

export function readFormKey(req) {
  const header = req.get("Cookie") ?? "";
  if (header.length > 8192) return null;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === FORM_COOKIE) {
      const value = part.slice(eq + 1).trim();
      return FORM_KEY_RE.test(value) ? value : null;
    }
  }
  return null;
}

export const formToken = key => crypto.createHmac("sha256", config.sessionSecret)
  .update(`csrf-form:${key}`).digest("base64url");

// The form cookie for this visitor, set now if they don't have one yet.
export function ensureFormKey(req, res) {
  req.formKey ??= readFormKey(req);
  if (!req.formKey) {
    req.formKey = crypto.randomBytes(32).toString("base64url");
    res.cookie(FORM_COOKIE, req.formKey, {
      httpOnly: true, secure: config.isProduction, sameSite: "lax", path: "/", maxAge: FORM_COOKIE_MS,
    });
  }
  return req.formKey;
}

// For pages with a form. Signed-in visitors (and anyone part-way through
// signing in) use their session's token; everyone else the form-cookie one.
// Every visitor who isn't signed in also gets the form cookie, because the
// browser check on sign-in forms is tied to it (utils/captcha.js).
export function withCsrf(req, res, next) {
  if (!req.session?.userId) ensureFormKey(req, res);
  const hasState = Boolean(req.session?.userId || req.session?.pending || req.session?.csrfToken);
  res.locals.csrfToken = hasState ? getCsrfToken(req) : formToken(req.formKey);
  next();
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
  const submitted = typeof req.body?._csrf === "string" ? req.body._csrf : "";
  const expected = req.session?.csrfToken;
  const formKey = req.formKey ?? readFormKey(req);
  // Either the session's token, or (signed-out forms) the form-cookie token.
  const valid = Boolean(submitted) && (
    (expected && safeEqual(expected, submitted))
    || (formKey && safeEqual(formToken(formKey), submitted)));
  if (!valid) return reject(req, res, "bad-token");
  return next();
}
