// Authentication, session integrity and role checks.
import { findById, displayName } from "../db/users.js";
import { audit } from "../utils/audit.js";
import { config } from "../config.js";
import { db } from "../db/pool.js";

// Inactivity limits: shorter for admins because their accounts can do more.
// Values come from utils/limitConfig.js (idleMinutesMember, idleMinutesAdmin, absoluteHours).
export const IDLE_TIMEOUT_MS = {
  member: config.limits.idleMinutesMember * 60_000,
  admin: config.limits.idleMinutesAdmin * 60_000,
};
export const ABSOLUTE_TIMEOUT_MS = config.limits.absoluteHours * 60 * 60_000;

// A page to come back to after signing in. Only plain same-site paths are
// accepted ("/recipes/..."), never "//other-site" or full URLs (open redirect).
export function safeNext(value) {
  return typeof value === "string" && value.length < 300 && /^\/(?!\/)[\w\-./?=&%]*$/.test(value) && !value.startsWith("/login")
    ? value
    : null;
}

// A form on the My activity page sends back=/activity... so the person
// returns there after removing something. Only that page is accepted (no
// open redirect).
export function backToActivity(req) {
  const next = req.body?.back;
  return typeof next === "string" && /^\/activity(?:\?[a-z]+=\d{1,4})?(?:#[a-z]+)?$/.test(next) ? next : null;
}

function loginUrl(req, notice) {
  const params = new URLSearchParams();
  if (notice) params.set("notice", notice);
  const next = req.method === "GET" ? safeNext(req.originalUrl) : null;
  if (next && next !== "/") params.set("next", next);
  const query = params.toString();
  return query ? `/login?${query}` : "/login";
}

function endSession(req, res, reason) {
  return new Promise(resolve => {
    req.session.destroy(() => {
      res.clearCookie(req.app.get("sessionCookieName"), req.app.get("sessionCookieClear"));
      res.redirect(loginUrl(req, reason));
      resolve();
    });
  });
}

// Runs on every request. Loads the signed-in user FROM THE DATABASE each
// time, so a ban, suspension, deletion or removed admin role takes effect
// on the very next request rather than when the session happens to expire.
// Only the user id is kept in the session; personal data is not copied
// into the session table.
export async function loadUser(req, res, next) {
  res.locals.user = null;
  const userId = req.session?.userId;
  if (!userId) return next();

  const now = Date.now();
  const tooOld = now - (req.session.createdAt ?? now) > ABSOLUTE_TIMEOUT_MS;
  if (tooOld) return endSession(req, res, "timeout");

  // Session binding: a stolen cookie replayed from a different browser is
  // rejected. (IP is not used: it changes legitimately on mobile networks.)
  if (req.session.userAgent !== (req.get("User-Agent") ?? "")) {
    await audit(req, "session.integrity_failed", { actorId: userId, details: { reason: "user-agent" } });
    return endSession(req, res, "integrity");
  }

  const user = await findById(userId);
  const suspended = user?.status === "suspended" && (!user.suspended_until || user.suspended_until > new Date());
  if (!user || user.status === "banned" || suspended) return endSession(req, res, "signedout");

  const idleLimit = IDLE_TIMEOUT_MS[user.role] ?? IDLE_TIMEOUT_MS.admin;
  if (now - (req.session.lastSeen ?? now) > idleLimit) return endSession(req, res, "timeout");

  req.session.lastSeen = now;
  // Pages for a signed-in user contain their details: never cache them in
  // the browser history or any shared proxy.
  res.set("Cache-Control", "no-store");
  req.user = user;
  res.locals.user = {
    id: user.user_id,
    handle: user.handle,
    name: displayName(user),
    isAdmin: user.role === "admin",
  };
  return next();
}

export function requireAuth(req, res, next) {
  if (req.user) return next();
  return res.redirect(loginUrl(req));
}

// Role check. Every admin route uses this, and admin queries check the role
// again inside their own SQL or transaction (defence in depth).
export function requireAdmin(req, res, next) {
  if (req.user?.role === "admin") return next();
  audit(req, "access.denied", { details: { path: req.path }, flagged: Boolean(req.user) });
  return res.status(req.user ? 403 : 401).render("error.ejs", {
    title: "Not allowed",
    message: "You don't have permission to view this page.",
  });
}

// Called after a successful login. A brand-new session id is issued so any
// id an attacker planted before login becomes useless (session fixation).
export function startSession(req, user) {
  return new Promise((resolve, reject) => {
    req.session.regenerate(err => {
      if (err) return reject(err);
      req.session.userId = user.user_id;
      req.session.userAgent = req.get("User-Agent") ?? "";
      req.session.createdAt = Date.now();
      req.session.lastSeen = Date.now();
      req.session.save(saveErr => {
        if (saveErr) return reject(saveErr);
        // At most maxSessionsPerUser signed-in sessions per account: the
        // oldest are signed out, so a script holding someone's password and
        // code can't fill the session table, and the account page's
        // "signed in elsewhere" list stays short.
        return db.query(
          `DELETE FROM "session" WHERE sid IN (
             SELECT sid FROM "session" WHERE sess->>'userId' = $1 AND sid <> $2
             ORDER BY expire DESC OFFSET $3)`,
          [user.user_id, req.sessionID, Math.max(0, config.limits.maxSessionsPerUser - 1)],
        ).then(() => resolve(), reject);
      });
    });
  });
}
