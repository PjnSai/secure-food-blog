// Key rotation for ENCRYPTION_KEY and/or EMAIL_INDEX_KEY.
//
// Re-encrypts every user's email, names and authenticator secret under a new
// ENCRYPTION_KEY, and/or recomputes the email blind index under a new
// EMAIL_INDEX_KEY, in ONE database transaction (all or nothing).
//
// The CURRENT keys come from the normal environment (.env), as for the app.
// The NEW keys are given for this one command only:
//
//   npm run secrets                                  # prints fresh keys to copy
//   $env:NEW_ENCRYPTION_KEY = "<64 hex characters>"  # PowerShell; either or both
//   $env:NEW_EMAIL_INDEX_KEY = "<64 hex characters>"
//   npm run rotate-keys                              # DRY RUN: changes nothing
//   npm run rotate-keys -- --apply                   # does it
//
// Procedure (also in docs/security.md):
//   1. Stop the app (or the host service) so nobody signs up or signs in meanwhile.
//   2. npm run backup, and keep the backup AND the old keys until step 5.
//   3. Dry run, then --apply.
//   4. Put the new key(s) in the app's environment (.env / host settings), start the app.
//   5. Check you can sign in; then destroy the old keys and old backups.
// Keys are never printed.
import { withTransaction, db } from "../db/pool.js";
import { config } from "../config.js";
import { rotateAllUsers } from "../utils/keyRotation.js";

const apply = process.argv.includes("--apply");

function newKey(name) {
  const text = process.env[name];
  if (!text) return null;
  if (!/^[0-9a-fA-F]{64}$/.test(text)) throw new Error(`${name} must be 32 bytes written as 64 hexadecimal characters (npm run secrets makes one).`);
  return Buffer.from(text, "hex");
}

try {
  const keys = {
    oldKey: config.encryptionKey,
    oldIndexKey: config.emailIndexKey,
    newKey: newKey("NEW_ENCRYPTION_KEY"),
    newIndexKey: newKey("NEW_EMAIL_INDEX_KEY"),
  };
  if (!keys.newKey && !keys.newIndexKey) throw new Error("Set NEW_ENCRYPTION_KEY and/or NEW_EMAIL_INDEX_KEY first (see the top of scripts/rotate-keys.js).");
  if (keys.newKey?.equals(keys.oldKey)) throw new Error("NEW_ENCRYPTION_KEY is the same as the current key.");
  if (keys.newIndexKey?.equals(keys.oldIndexKey)) throw new Error("NEW_EMAIL_INDEX_KEY is the same as the current key.");
  if ((keys.newKey ?? keys.oldKey).equals(keys.newIndexKey ?? keys.oldIndexKey)) throw new Error("ENCRYPTION_KEY and EMAIL_INDEX_KEY must be different keys.");

  const result = await withTransaction(async client => {
    const outcome = await rotateAllUsers(client, keys, { apply });
    if (apply) {
      await client.query(
        "INSERT INTO audit_log (action, details, flagged) VALUES ('keys.rotated', $1, TRUE)",
        [JSON.stringify({ via: "scripts/rotate-keys.js", encryptionKey: Boolean(keys.newKey), emailIndexKey: Boolean(keys.newIndexKey), users: outcome.rewritten })],
      );
    }
    return outcome;
  });

  console.log(`${apply ? "Rotated" : "Dry run OK (nothing changed)"}: ${result.rewritten} of ${result.users} users.`);
  for (const [column, count] of Object.entries(result.columns)) console.log(`  ${column}: ${count}`);
  if (!apply) console.log("Every row decrypted with the current keys and re-encrypted with the new ones. Run again with --apply to write it.");
  else console.log("Now put the new key(s) in the app's environment and restart it. Keep the old keys and the backup until you have signed in successfully.");
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
