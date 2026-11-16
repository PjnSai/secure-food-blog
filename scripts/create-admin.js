// Break-glass admin recovery.
//
// Makes an existing, confirmed account an admin from the server command
// line. Use it to set up the first admin, or to recover if every admin is
// locked out. It only works for someone who can run commands on the server
// and read its .env file, which is deliberately separate from being an
// admin on the website. Every use is written to the audit log and flagged.
//
// Usage: node scripts/create-admin.js someone@example.com
import { db } from "../db/pool.js";
import { findByEmail } from "../db/users.js";
import { validateEmail } from "../utils/validation.js";

const email = process.argv[2];
try {
  validateEmail(email);
} catch {
  console.error("Usage: node scripts/create-admin.js someone@example.com");
  process.exit(1);
}

try {
  const user = await findByEmail(email);
  if (!user) throw new Error("No account uses that email. Sign up on the website first.");
  if (!user.email_verified) throw new Error("That account hasn't confirmed its email yet.");
  if (user.role === "admin") {
    console.log(`@${user.handle} is already an admin.`);
  } else {
    await db.query("UPDATE users SET role = 'admin', status = 'active', suspended_until = NULL WHERE user_id = $1", [user.user_id]);
    await db.query(
      "INSERT INTO audit_log (actor_id, action, target_id, details, flagged) VALUES (NULL, 'admin.break_glass', $1, $2, TRUE)",
      [user.user_id, JSON.stringify({ via: "scripts/create-admin.js" })],
    );
    console.log(`@${user.handle} is now an admin. This has been recorded in the audit log.`);
  }
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
