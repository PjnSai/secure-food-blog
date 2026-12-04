// Fixed-window rate limiter, written without a library.
// Limits how often one client (or one account) can repeat an action, which
// slows password guessing, OTP guessing, spam and simple denial of service.
//
// Counters live in memory, which suits a single-server deployment. Each
// limiter has a cap on how many keys it tracks so an attacker cannot
// exhaust memory by sending requests from many addresses.
import { audit } from "../utils/audit.js";
import { RateLimiter, ipBucket } from "../utils/rateLimiter.js";
import { limit } from "../utils/settings.js";
import { PLACEHOLDER_SVG } from "../utils/imageCache.js";

export { RateLimiter, ipBucket };

const allLimiters = [];
setInterval(() => allLimiters.forEach(l => l.sweep()), 60_000).unref();

// Express middleware. keyFn decides what is being limited (default: IP).
// `max` is a number or a function (so values changed on the admin Settings
// page apply immediately). `plain` answers with a bare 429 instead of a page,
// for images and other files where a rendered page would be wasted work.
export function rateLimit({ windowMs, max, name, keyFn = req => ipBucket(req.ip), message, plain = false, onLimit = null }) {
  const limiter = new RateLimiter({ windowMs, max, id: name });
  allLimiters.push(limiter);

  const middleware = (req, res, next) => {
    if (process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test") return next();
    const { allowed, firstBlocked, retryAfterSeconds } = limiter.hit(`${name}:${keyFn(req)}`);
    if (allowed) return next();
    if (retryAfterSeconds) res.set("Retry-After", String(retryAfterSeconds));
    if (firstBlocked) audit(req, "rate_limit.hit", { details: { limiter: name, path: req.path } });
    if (onLimit) return onLimit(req, res, retryAfterSeconds);
    if (plain) return res.status(429).type("text/plain").send("Too many requests");
    return res.status(429).render("error.ejs", {
      title: "Too many requests",
      message: message ?? `You're doing that too often. Please wait ${retryAfterSeconds} seconds and try again.`,
    });
  };
  middleware.limiter = limiter;
  // Give this request's attempt back (see RateLimiter.refund).
  middleware.refund = req => limiter.refund(`${name}:${keyFn(req)}`);
  return middleware;
}

const perAccountOrIp = req => req.user?.user_id ?? ipBucket(req.ip);

// Shared limiters used by several routes. The numbers come from
// utils/limitConfig.js (strict "free-tier" profile by default).
export const limits = {
  // Whole site: just stops floods from one address.
  global: rateLimit({ name: "global", windowMs: 60_000, max: () => limit("rateGlobalPerMin") }),
  // Images, CSS and scripts are served before the site-wide limiter so a page
  // isn't charged for every picture; this separate, higher limit still stops
  // one address pulling files all day (bandwidth is limited on free hosting).
  assets: rateLimit({ name: "assets", windowMs: 60_000, max: () => limit("rateAssetsPerMin"), plain: true }),
  // Browsers post CSP violation reports here without signing in; a page with
  // a problem can send a burst, so the limit is small and the answer plain.
  cspReport: rateLimit({ name: "csp-report", windowMs: 60_000, max: () => limit("rateCspReportPerMin"), plain: true }),
  // Photos are read from the database, and every byte counts against its
  // monthly transfer, so they have their own, lower limit (plus the daily
  // byte budget in utils/imageCache.js).
  // Over the limit, a photo becomes the small "back soon" placeholder rather
  // than a broken image, so a page scrolled quickly still looks right.
  photos: rateLimit({
    name: "photos", windowMs: 60_000, max: () => limit("ratePhotosPerMin"),
    onLimit: (req, res) => res.status(429).set("Cache-Control", "no-store").type("image/svg+xml").send(PLACEHOLDER_SVG),
  }),
  login: rateLimit({ name: "login", windowMs: 15 * 60_000, max: () => limit("rateLoginPer15Min") }),
  otp: rateLimit({ name: "otp", windowMs: 15 * 60_000, max: () => limit("rateCodePer15Min") }),
  signup: rateLimit({ name: "signup", windowMs: 60 * 60_000, max: () => limit("rateSignupPerHour") }),
  signupDay: rateLimit({ name: "signup-day", windowMs: 24 * 60 * 60_000, max: () => limit("rateSignupPerDay") }),
  // One counter for the whole site, so a spread-out bot can't create
  // thousands of accounts (each one costs an email and database rows).
  signupSite: rateLimit({
    name: "signup-site",
    windowMs: 60 * 60_000,
    max: () => limit("rateSignupSiteHour"),
    keyFn: () => "all",
    message: "Sign-ups are very busy right now. Please try again in a little while.",
  }),
  signupSiteDay: rateLimit({
    name: "signup-site-day",
    windowMs: 24 * 60 * 60_000,
    max: () => limit("rateSignupSiteDay"),
    keyFn: () => "all",
    message: "We've had a lot of sign-ups today. Please try again tomorrow.",
  }),
  passwordReset: rateLimit({ name: "reset", windowMs: 60 * 60_000, max: () => limit("rateResetPerHour") }),
  write: rateLimit({ name: "write", windowMs: 10 * 60_000, max: () => limit("rateWritePer10Min"), keyFn: perAccountOrIp }),
  // Searching scans every recipe, so it has its own, lower limit.
  search: rateLimit({ name: "search", windowMs: 60_000, max: () => limit("rateSearchPerMin") }),
  searchSite: rateLimit({
    name: "search-site",
    windowMs: 60_000,
    max: () => limit("rateSearchSitePerMin"),
    keyFn: () => "all",
    message: "Search is very busy right now. Please try again in a minute, or browse by tag.",
  }),
  upload: rateLimit({ name: "upload", windowMs: 60 * 60_000, max: () => limit("rateUploadPerHour"), keyFn: perAccountOrIp }),
  // Each new anonymous visitor on a page with a form gets a session row in
  // the database, so creating them is limited per address.
  newSession: rateLimit({ name: "new-session", windowMs: 10 * 60_000, max: () => limit("rateNewSession10Min") }),
  newSessionSite: rateLimit({
    name: "new-session-site",
    windowMs: 60 * 60_000,
    max: () => limit("rateNewSessionSiteHour"),
    keyFn: () => "all",
    message: "The site is very busy right now. Please try again in a few minutes.",
  }),
};

// Runs two limiters in a row (both must allow the request).
export const both = (first, second) => (req, res, next) => first(req, res, () => second(req, res, next));
