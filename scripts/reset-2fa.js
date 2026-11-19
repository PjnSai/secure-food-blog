// Break-glass: turn off the authenticator app for an account (any role),
// so it falls back to email sign-in codes. For an admin who has lost their
// phone and recovery codes, when no other admin can help. Needs server and
// .env access; flagged in the audit log, and the account owner is emailed.
//
// Usage: node scripts/reset-2fa.js someone@example.com
import { db } from "../db/pool.js";
import { findByEmail, decryptField, revokeSessions } from "../db/users.js";
import { validateEmail } from "../utils/validation.js";
import { mail } from "../utils/mailer.js";

const email = process.argv[2];
try {
  validateEmail(email);
} catch {
  console.error("Usage: node scripts/reset-2fa.js someone@example.com");
  process.exit(1);
}

try {
  const user = await findByEmail(email);
  if (!user) throw new Error("No account uses that email.");
  if (!user.totp_enabled) {
    console.log(`@${user.handle} doesn't use an authenticator app; nothing to do.`);
  } else {
    await db.query("UPDATE users SET totp_enabled = FALSE, totp_secret_enc = NULL, recovery_codes = '{}', failed_2fa = 0, failed_2fa_streak = 0, twofa_locked_until = NULL WHERE user_id = $1", [user.user_id]);
    await revokeSessions(user.user_id);
    await db.query("DELETE FROM trusted_devices WHERE user_id = $1", [user.user_id]);
    await db.query(
      "INSERT INTO audit_log (action, target_id, details, flagged) VALUES ('2fa.reset_break_glass', $1, $2, TRUE)",
      [user.user_id, JSON.stringify({ via: "scripts/reset-2fa.js" })],
    );
    await mail.twoFactorReset(decryptField(user, "email"), decryptField(user, "firstName"));
    console.log(`Authenticator app removed for @${user.handle}. They'll get sign-in codes by email. Recorded in the audit log.`);
  }
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
