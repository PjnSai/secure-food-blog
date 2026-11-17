// Break-glass: create a one-time password reset link and print it here
// instead of emailing it. For someone (usually an admin) who has lost access
// to their email account. Needs server and .env access; the link works once,
// expires in 1 hour, and the event is flagged in the audit log.
//
// Before giving the link to anyone, confirm who they are some other way.
//
// Usage: node scripts/reset-link.js someone@example.com
import { db } from "../db/pool.js";
import { config } from "../config.js";
import { findByEmail } from "../db/users.js";
import { hashToken, randomToken } from "../utils/crypto.js";
import { validateEmail } from "../utils/validation.js";

const email = process.argv[2];
try {
  validateEmail(email);
} catch {
  console.error("Usage: node scripts/reset-link.js someone@example.com");
  process.exit(1);
}

try {
  const user = await findByEmail(email);
  if (!user) throw new Error("No account uses that email.");
  if (user.status === "banned") throw new Error("That account is banned. Reinstate it first if this is intended.");
  const token = randomToken();
  await db.query(
    "UPDATE users SET reset_token_hash = $1, reset_expires = NOW() + INTERVAL '1 hour' WHERE user_id = $2",
    [hashToken(token), user.user_id],
  );
  await db.query(
    "INSERT INTO audit_log (action, target_id, details, flagged) VALUES ('password.reset_link_cli', $1, $2, TRUE)",
    [user.user_id, JSON.stringify({ via: "scripts/reset-link.js", role: user.role })],
  );
  console.log(`One-time reset link for @${user.handle} (expires in 1 hour):\n\n${config.baseUrl}/reset-password/${token}\n`);
  console.log("Their second factor (email code or authenticator app) is still needed after the reset.");
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
