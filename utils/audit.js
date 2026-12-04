// Security audit log. The application database account can only INSERT and
// SELECT this table, so entries cannot be edited or removed through the app.
import { db } from "../db/pool.js";
import { decryptField } from "../db/users.js";
import { mail, sendInBackground } from "./mailer.js";
import { config } from "../config.js";
import { RateLimiter, ipBucket } from "./rateLimiter.js";

// Events that are always highlighted for admins to review.
const FLAGGED = new Set([
  "login.locked",
  "admin.password_reset",
  "admin.password_changed",
  "password.reset_link_cli",
  "email.failed",
  "2fa.recovery_code_used",
  "2fa.reset_by_admin",
  "2fa.reset_break_glass",
  "login.blocked_status",
  "otp.too_many",
  "session.integrity_failed",
  "csrf.rejected",
  "rate_limit.hit",
  "upload.rejected",
  "admin.request_created",
  "admin.request_approved",
  "admin.granted",
  "admin.revoked",
  "admin.account_deleted",
  "admin.break_glass",
  "user.banned",
  "user.deleted_by_admin",
  "report.created",
]);

// Alerting: if many flagged events happen in a short time (for example a
// password-guessing or CSRF attack in progress), email the admins. At most
// one alert per hour so it can't be used to spam them.
const ALERT_WINDOW_MS = 10 * 60 * 1000;
let recentFlags = [];
let lastAlertAt = 0;

function considerAlert(action) {
  const now = Date.now();
  recentFlags = recentFlags.filter(t => now - t < ALERT_WINDOW_MS);
  recentFlags.push(now);
  if (recentFlags.length < config.limits.flagAlertCount || now - lastAlertAt < 60 * 60 * 1000 || config.isTest) return;
  lastAlertAt = now;
  sendInBackground(async () => {
    const { rows } = await db.query("SELECT email_enc FROM users WHERE role = 'admin' AND status = 'active'");
    for (const admin of rows) {
      await mail.adminNotice(decryptField(admin, "email"), "Unusual activity",
        `${recentFlags.length} security events were flagged in the last 10 minutes (latest: ${action}).\n\nReview them: ${config.baseUrl}/admin/audit?flagged=1`);
    }
  });
}

// One email to every active admin about a site-wide condition (a free quota
// nearly used, the database nearly full). At most once a day per subject, so
// it can't be used to flood their inboxes or the email budget.
const alertedOn = new Map(); // subject -> day sent
export function alertAdmins(subject, text) {
  const today = new Date().toISOString().slice(0, 10);
  if (alertedOn.get(subject) === today) return false;
  alertedOn.set(subject, today);
  sendInBackground(async () => {
    const { rows } = await db.query("SELECT email_enc FROM users WHERE role = 'admin' AND status = 'active'");
    for (const admin of rows) await mail.adminNotice(decryptField(admin, "email"), subject, text);
  });
  return true;
}
export const resetAdminAlerts = () => alertedOn.clear();

// Write cap for events from signed-out visitors. Failed sign-ins, rejected
// forms and blocked requests each write a row; without a cap one address
// (or a botnet) could fill a small free database with log rows. Rows over
// the cap are counted, not written, and the count is recorded once an hour
// as a single flagged "audit.suppressed" row, so nothing goes unnoticed.
// Signed-in users' events are already bounded by their own limits.
const perAddress = new RateLimiter({ windowMs: 60_000, max: () => config.limits.auditAnonPerMin, maxKeys: 20_000 });
const sitewide = new RateLimiter({ windowMs: 60 * 60_000, max: () => config.limits.auditAnonPerHour, id: "audit-anon-hour" });
let suppressed = { count: 0, since: 0, actions: new Map() };

function withinAuditCap(req, actorId) {
  if (!req || actorId) return true; // system events and signed-in users aren't capped here
  // Automated tests switch limits off the same way as the rate limiters
  // (and only in test mode), so tests that read audit rows see them all.
  if (process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test") return true;
  const byAddress = perAddress.hit(ipBucket(req.ip));
  const bySite = byAddress.allowed ? sitewide.hit("all") : { allowed: false };
  return byAddress.allowed && bySite.allowed;
}

function countSuppressed(action) {
  if (!suppressed.count) suppressed.since = Date.now();
  suppressed.count += 1;
  if (suppressed.actions.size < 20 || suppressed.actions.has(action)) {
    suppressed.actions.set(action, (suppressed.actions.get(action) ?? 0) + 1);
  }
}

// Writes the hourly summary of suppressed rows (also called by housekeeping).
export async function flushAuditSummary(force = false) {
  if (!suppressed.count || (!force && Date.now() - suppressed.since < 60 * 60_000)) return;
  const summary = suppressed;
  suppressed = { count: 0, since: 0, actions: new Map() };
  try {
    await db.query(
      "INSERT INTO audit_log (actor_id, action, target_id, details, ip_address, flagged) VALUES (NULL, 'audit.suppressed', NULL, $1, NULL, TRUE)",
      [JSON.stringify({ count: summary.count, since: new Date(summary.since).toISOString(), actions: Object.fromEntries(summary.actions) })],
    );
  } catch (err) {
    console.error("Audit summary write failed:", err.message);
  }
}

export function resetAuditCap() {
  perAddress.hits.clear();
  sitewide.hits.clear();
  suppressed = { count: 0, since: 0, actions: new Map() };
}

export async function audit(req, action, { targetId = null, details = {}, actorId, flagged } = {}) {
  const isFlagged = flagged ?? FLAGGED.has(action);
  if (isFlagged) considerAlert(action);
  const actor = actorId !== undefined ? actorId : req?.user?.user_id ?? null;
  if (!withinAuditCap(req, actor)) {
    countSuppressed(action);
    return;
  }
  await flushAuditSummary();
  try {
    await db.query(
      `INSERT INTO audit_log (actor_id, action, target_id, details, ip_address, flagged)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        actor,
        action,
        targetId,
        JSON.stringify(details),
        req?.ip ?? null,
        isFlagged,
      ],
    );
  } catch (err) {
    // Logging must never break the request, but failures are reported.
    console.error("Audit log write failed:", action, err.message);
  }
}
