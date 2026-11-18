// Fixed-window rate limiter, written without a library.
// Limits how often one client (or one account) can repeat an action, which
// slows password guessing, OTP guessing, spam and simple denial of service.
//
// Counters live in memory, which suits a single-server deployment. Each
// limiter has a cap on how many keys it tracks so an attacker cannot
// exhaust memory by sending requests from many addresses.
import { audit } from "../utils/audit.js";
import { RateLimiter, ipBucket } from "../utils/rateLimiter.js";

export { RateLimiter, ipBucket };

const allLimiters = [];
setInterval(() => allLimiters.forEach(l => l.sweep()), 60_000).unref();

// Express middleware. keyFn decides what is being limited (default: IP).
export function rateLimit({ windowMs, max, name, keyFn = req => ipBucket(req.ip), message }) {
  const limiter = new RateLimiter({ windowMs, max });
  allLimiters.push(limiter);

  const middleware = (req, res, next) => {
    if (process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test") return next();
    const { allowed, firstBlocked, retryAfterSeconds } = limiter.hit(`${name}:${keyFn(req)}`);
    if (allowed) return next();
    if (retryAfterSeconds) res.set("Retry-After", String(retryAfterSeconds));
    if (firstBlocked) audit(req, "rate_limit.hit", { details: { limiter: name, path: req.path } });
    return res.status(429).render("error.ejs", {
      title: "Too many requests",
      message: message ?? `You're doing that too often. Please wait ${retryAfterSeconds} seconds and try again.`,
    });
  };
  middleware.limiter = limiter;
  return middleware;
}

// Shared limiters used by several routes.
export const limits = {
  // Whole site: generous, just stops floods from one address.
  global: rateLimit({ name: "global", windowMs: 60_000, max: 300 }),
  login: rateLimit({ name: "login", windowMs: 15 * 60_000, max: 20 }),
  otp: rateLimit({ name: "otp", windowMs: 15 * 60_000, max: 20 }),
  signup: rateLimit({ name: "signup", windowMs: 60 * 60_000, max: 10 }),
  passwordReset: rateLimit({ name: "reset", windowMs: 60 * 60_000, max: 10 }),
  write: rateLimit({
    name: "write",
    windowMs: 10 * 60_000,
    max: 60,
    keyFn: req => req.user?.user_id ?? ipBucket(req.ip),
  }),
  // Searching scans every recipe, so it has its own, lower limit.
  search: rateLimit({ name: "search", windowMs: 60_000, max: 60 }),
  upload: rateLimit({
    name: "upload",
    windowMs: 60 * 60_000,
    max: 30,
    keyFn: req => req.user?.user_id ?? ipBucket(req.ip),
  }),
};
