// Security audit log. The application database account can only INSERT and
// SELECT this table, so entries cannot be edited or removed through the app.
import { db } from "../db/pool.js";
import { decryptField } from "../db/users.js";
import { mail, sendInBackground } from "./mailer.js";
import { config } from "../config.js";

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
const ALERT_THRESHOLD = 25;
const ALERT_WINDOW_MS = 10 * 60 * 1000;
let recentFlags = [];
let lastAlertAt = 0;

function considerAlert(action) {
  const now = Date.now();
  recentFlags = recentFlags.filter(t => now - t < ALERT_WINDOW_MS);
  recentFlags.push(now);
  if (recentFlags.length < ALERT_THRESHOLD || now - lastAlertAt < 60 * 60 * 1000 || config.isTest) return;
  lastAlertAt = now;
  sendInBackground(async () => {
    const { rows } = await db.query("SELECT email_enc FROM users WHERE role = 'admin' AND status = 'active'");
    for (const admin of rows) {
      await mail.adminNotice(decryptField(admin, "email"), "Unusual activity",
        `${recentFlags.length} security events were flagged in the last 10 minutes (latest: ${action}).\n\nReview them: ${config.baseUrl}/admin/audit?flagged=1`);
    }
  });
}

export async function audit(req, action, { targetId = null, details = {}, actorId, flagged } = {}) {
  const isFlagged = flagged ?? FLAGGED.has(action);
  if (isFlagged) considerAlert(action);
  try {
    await db.query(
      `INSERT INTO audit_log (actor_id, action, target_id, details, ip_address, flagged)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        actorId !== undefined ? actorId : req?.user?.user_id ?? null,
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
