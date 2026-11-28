// Emails every other active admin about a security-relevant event on an
// admin account (for example a password reset), so a takeover of one admin
// account can't happen quietly.
import { db } from "../db/pool.js";
import { decryptField } from "../db/users.js";
import { config } from "../config.js";
import { mail, sendInBackground } from "./mailer.js";

export async function alertOtherAdmins(exceptUserId, subject, text) {
  const { rows } = await db.query(
    "SELECT email_enc FROM users WHERE role = 'admin' AND status = 'active' AND ($1::uuid IS NULL OR user_id <> $1)",
    [exceptUserId],
  );
  for (const admin of rows) {
    sendInBackground(() => mail.adminNotice(
      decryptField(admin, "email"),
      subject,
      `${text}\n\nIf this wasn't expected, check the audit log: ${config.baseUrl}/admin/audit?flagged=1`,
    ));
  }
  return rows.length;
}
