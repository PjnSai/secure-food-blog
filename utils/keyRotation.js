// Re-encrypting personal data under new keys (used by scripts/rotate-keys.js).
//
// Two keys protect the users table:
//   ENCRYPTION_KEY   encrypts email, first name, last name and the
//                    authenticator secret (AES-256-GCM, utils/crypto.js);
//   EMAIL_INDEX_KEY  keys the email "blind index" (email_hash) used to find
//                    an account by email.
// Both can be rotated here, because the data they protect can be decrypted
// with the old key and written again with the new one.
//
// PEPPER cannot be rotated like this: it is mixed into the one-way password
// hashes (and sign-in code and recovery-code hashes), which can't be
// re-computed without every person's password. See docs/security.md.
//
// No database or config import here, so it is easy to test.
import { decrypt, encrypt, emailIndex, mailboxIndex } from "./crypto.js";

// column -> context string. These MUST match the strings used when the data
// is written (db/users.js, routes/account.js); a unit test checks that.
export const ENCRYPTED_COLUMNS = [
  ["email_enc", "users.email"],
  ["first_name_enc", "users.first_name"],
  ["last_name_enc", "users.last_name"],
  ["totp_secret_enc", "users.totp_secret"],
];

// keys: { oldKey, newKey?, oldIndexKey?, newIndexKey? } (Buffers).
// Returns the columns to change for one user row. Throws if anything can't be
// decrypted with the old key (wrong key, or damaged data): the caller then
// changes nothing.
export function rotateRow(row, { oldKey, newKey, newIndexKey }) {
  const changes = {};
  const rotateEncryption = Boolean(newKey) && !newKey.equals(oldKey);
  let email;
  for (const [column, context] of ENCRYPTED_COLUMNS) {
    if (row[column] === null || row[column] === undefined) continue; // e.g. no authenticator set up
    const plain = decrypt(row[column], oldKey, context);
    if (column === "email_enc") email = plain;
    if (rotateEncryption) changes[column] = encrypt(plain, newKey, context);
  }
  if (newIndexKey) {
    if (email === undefined) throw new Error("this account has no email to re-index");
    changes.email_hash = emailIndex(email, newIndexKey);
    changes.mailbox_hash = mailboxIndex(email, newIndexKey);
  }
  return changes;
}

// Rotates every user using a database client that is inside a transaction
// (the caller commits or rolls back). With apply=false nothing is written:
// every row is still decrypted and re-encrypted in memory, so a dry run proves
// the old keys are right and the new ones work.
export async function rotateAllUsers(client, keys, { apply = false } = {}) {
  const { rows } = await client.query(
    `SELECT user_id, email_enc, first_name_enc, last_name_enc, totp_secret_enc FROM users ORDER BY user_id${apply ? " FOR UPDATE" : ""}`,
  );
  const result = { users: rows.length, rewritten: 0, columns: {} };

  // First work out and check every new value. If any user fails, nothing has
  // been written yet.
  const updates = [];
  for (const row of rows) {
    let changes;
    try {
      changes = rotateRow(row, keys);
      // Prove the new values work before anything is written.
      for (const [column, context] of ENCRYPTED_COLUMNS) {
        if (changes[column] !== undefined && decrypt(changes[column], keys.newKey, context) !== decrypt(row[column], keys.oldKey, context)) {
          throw new Error(`${column} did not survive re-encryption`);
        }
      }
    } catch (err) {
      throw new Error(`User ${row.user_id}: ${err.message}. Is the current ENCRYPTION_KEY the one the data was written with? Nothing was changed.`);
    }
    const columns = Object.keys(changes); // only names from the fixed list above
    if (!columns.length) continue;
    for (const column of columns) result.columns[column] = (result.columns[column] ?? 0) + 1;
    result.rewritten += 1;
    updates.push({ userId: row.user_id, columns, values: columns.map(column => changes[column]) });
  }

  if (apply) {
    for (const { userId, columns, values } of updates) {
      await client.query(
        `UPDATE users SET ${columns.map((column, i) => `${column} = $${i + 2}`).join(", ")} WHERE user_id = $1`,
        [userId, ...values],
      );
    }
  }
  return result;
}
