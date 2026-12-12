// Unit tests: re-encrypting a user row under new keys.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { config } from "../../config.js";
import { encryptProfile } from "../../db/users.js";
import { encrypt, decrypt, emailIndex, mailboxIndex } from "../../utils/crypto.js";
import { rotateRow, rotateAllUsers, ENCRYPTED_COLUMNS } from "../../utils/keyRotation.js";

const newKey = () => crypto.randomBytes(32);
const oldKey = config.encryptionKey;
const oldIndexKey = config.emailIndexKey;

// A row exactly as the app writes it (encryptProfile is the app's own code,
// so this also proves the context strings in keyRotation.js match it).
function userRow({ totp = true } = {}) {
  const p = encryptProfile({ email: "Nia.Cook@Example.test", firstName: "Nia", lastName: "Cook" });
  return {
    user_id: crypto.randomUUID(),
    email_hash: p.emailHash, email_enc: p.emailEnc, first_name_enc: p.firstNameEnc, last_name_enc: p.lastNameEnc,
    totp_secret_enc: totp ? encrypt("JBSWY3DPEHPK3PXP", oldKey, "users.totp_secret") : null,
  };
}

test("KR-01 every encrypted column is re-encrypted under the new key and still decrypts to the same text", () => {
  const row = userRow();
  const key = newKey();
  const changes = rotateRow(row, { oldKey, newKey: key });
  assert.deepEqual(Object.keys(changes).sort(), ENCRYPTED_COLUMNS.map(([c]) => c).sort());
  assert.equal(decrypt(changes.email_enc, key, "users.email"), "Nia.Cook@Example.test");
  assert.equal(decrypt(changes.first_name_enc, key, "users.first_name"), "Nia");
  assert.equal(decrypt(changes.last_name_enc, key, "users.last_name"), "Cook");
  assert.equal(decrypt(changes.totp_secret_enc, key, "users.totp_secret"), "JBSWY3DPEHPK3PXP");
  assert.throws(() => decrypt(changes.email_enc, oldKey, "users.email"), "the old key no longer opens the new data");
  assert.notEqual(changes.email_enc, row.email_enc);
  assert.equal(changes.email_hash, undefined, "the index key wasn't rotated");
});

test("KR-02 an account without an authenticator is fine", () => {
  const changes = rotateRow(userRow({ totp: false }), { oldKey, newKey: newKey() });
  assert.equal(changes.totp_secret_enc, undefined);
  assert.ok(changes.email_enc);
});

test("KR-03 rotating only the email index recomputes email_hash and mailbox_hash and leaves the ciphertext alone", () => {
  const row = userRow();
  const indexKey = newKey();
  const changes = rotateRow(row, { oldKey, newIndexKey: indexKey });
  assert.deepEqual(Object.keys(changes).sort(), ["email_hash", "mailbox_hash"]);
  assert.equal(changes.email_hash, emailIndex("nia.cook@example.test", indexKey), "case-insensitive, like the app's lookups");
  assert.notEqual(changes.email_hash, row.email_hash);
  // Without this, after a key rotation every older account would stop
  // matching its inbox and one person could open a second account.
  assert.equal(changes.mailbox_hash, mailboxIndex("nia.cook+x@example.test", indexKey), "same inbox under the new key");
  assert.notEqual(changes.mailbox_hash, mailboxIndex("nia.cook@example.test", oldIndexKey));
});

test("KR-04 both keys at once", () => {
  const key = newKey();
  const indexKey = newKey();
  const changes = rotateRow(userRow(), { oldKey, newKey: key, newIndexKey: indexKey });
  assert.equal(changes.email_hash, emailIndex("Nia.Cook@Example.test", indexKey));
  assert.equal(decrypt(changes.email_enc, key, "users.email"), "Nia.Cook@Example.test");
});

test("KR-05 the wrong current key, or damaged data, is refused instead of producing garbage", () => {
  assert.throws(() => rotateRow(userRow(), { oldKey: newKey(), newKey: newKey() }));
  const row = userRow();
  const bytes = Buffer.from(row.first_name_enc, "base64");
  bytes[14] ^= 1; // flip one bit
  assert.throws(() => rotateRow({ ...row, first_name_enc: bytes.toString("base64") }, { oldKey, newKey: newKey() }));
  // A value moved into another column doesn't decrypt either (context is checked).
  assert.throws(() => rotateRow({ ...userRow(), first_name_enc: userRow().last_name_enc }, { oldKey, newKey: newKey() }));
});

test("KR-06 a dry run writes nothing, and one bad row stops everything before any write", async () => {
  const rows = [userRow(), userRow(), { ...userRow(), email_enc: "AAAA" }];
  const queries = [];
  const client = { query: async sql => { queries.push(sql); return sql.startsWith("SELECT") ? { rows } : { rows: [] }; } };

  await assert.rejects(rotateAllUsers(client, { oldKey, newKey: newKey() }, { apply: true }), /Nothing was changed/);
  assert.ok(queries.every(q => q.startsWith("SELECT")), "no UPDATE was sent");

  queries.length = 0;
  const dry = await rotateAllUsers({ query: async sql => { queries.push(sql); return { rows: rows.slice(0, 2) }; } }, { oldKey, newKey: newKey() });
  assert.equal(dry.users, 2);
  assert.equal(dry.rewritten, 2);
  assert.equal(dry.columns.email_enc, 2);
  assert.equal(queries.length, 1, "only the SELECT ran");
  assert.ok(!queries[0].includes("FOR UPDATE"));
});
