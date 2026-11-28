// Controls for automated visitors on a public site that runs on free quotas.
//  1. robots.txt and the X-Robots-Tag header ask well-behaved crawlers to stay away.
//  2. blockCrawlers refuses crawlers that name themselves, before any page,
//     session or database work happens.
//  3. anonymousCeiling stops signed-out page views using up the month's
//     database compute (see utils/anonymousBudget.js).
// Indexing is off by default; set ALLOW_INDEXING=1 to let search engines in.
import { config } from "../config.js";
import { isBlockedCrawler } from "../utils/crawlers.js";
import { takeAnonymousView } from "../utils/anonymousBudget.js";
import { limit } from "../utils/settings.js";
import { audit } from "../utils/audit.js";
import { ipBucket } from "../utils/rateLimiter.js";

// Paths a refused crawler may still read: it needs robots.txt to learn the
// rules, researchers need security.txt, and the host's health check calls /healthz.
const ALWAYS_OPEN = new Set(["/robots.txt", "/healthz", "/.well-known/security.txt"]);

export function robotsTxt(req, res) {
  res.type("text/plain").send(config.allowIndexing
    ? "User-agent: *\nDisallow: /admin\nDisallow: /login\nDisallow: /signup\nDisallow: /account\nDisallow: /forgot-password\nDisallow: /reset-password\n"
    : "User-agent: *\nDisallow: /\n");
}

export function blockCrawlers(req, res, next) {
  if (ALWAYS_OPEN.has(req.path)) return next();
  if (!isBlockedCrawler(req.get("User-Agent"), { allowIndexing: config.allowIndexing })) return next();
  return res.status(403).set("Cache-Control", "no-store").type("text/plain")
    .send("Automated access to this site is not allowed. See /robots.txt.\n");
}

// Public pages a signed-out visitor can read: home, browse, a recipe, a profile.
const PUBLIC_PAGE = /^\/(?:browse|recipes\/[0-9a-f-]{36}|u\/[^/]+)?$/i;

// Runs after the session is loaded, so signed-in people are known. Only
// signed-out requests for the public pages above count; sign-in and sign-up
// pages are never refused, so an admin can always sign in.
export function anonymousCeiling(req, res, next) {
  if (process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test") return next();
  if (req.method !== "GET" || req.user || req.session?.userId || !PUBLIC_PAGE.test(req.path)) return next();
  const result = takeAnonymousView({
    maxViews: limit("anonPagesPerDay"),
    maxAwakeMinutes: limit("anonAwakeMinutesPerDay"),
    address: ipBucket(req.ip),
    maxPerAddress: limit("anonPagesPerAddressDay"),
  });
  if (result.ok) return next();
  if (result.first) {
    audit(req, "anonymous.budget_reached", { actorId: null, flagged: true, details: { reason: result.reason } });
  }
  const hours = Math.max(1, Math.round(result.retryAfter / 3600));
  if (result.reason === "address") {
    res.set({ "Retry-After": String(result.retryAfter), "Cache-Control": "no-store" });
    return res.status(429).render("error.ejs", {
      title: "Taking a break",
      message: `This connection has viewed a lot of pages today, so signed-out browsing from it is paused to keep this free site fair for everyone. It returns at midnight UTC, in about ${hours} ${hours === 1 ? "hour" : "hours"}. Signing in still works.`,
    });
  }
  res.set({ "Retry-After": String(result.retryAfter), "Cache-Control": "no-store" });
  return res.status(503).render("error.ejs", {
    title: "Busy today",
    message: `A lot of people have visited today, so pages for signed-out visitors are paused to keep this free site within its limits. They return at midnight UTC, in about ${hours} ${hours === 1 ? "hour" : "hours"}. Signing in still works.`,
  });
}
