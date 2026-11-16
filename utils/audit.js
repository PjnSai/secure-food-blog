// Security audit log. The application database account can only INSERT and
// SELECT this table, so entries cannot be edited or removed through the app.
import { db } from "../db/pool.js";

// Events that are always highlighted for admins to review.
const FLAGGED = new Set([
  "login.locked",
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

export async function audit(req, action, { targetId = null, details = {}, actorId, flagged } = {}) {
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
        flagged ?? FLAGGED.has(action),
      ],
    );
  } catch (err) {
    // Logging must never break the request, but failures are reported.
    console.error("Audit log write failed:", action, err.message);
  }
}
