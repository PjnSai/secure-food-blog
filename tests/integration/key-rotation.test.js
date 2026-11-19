// Key rotation against the real database: everything is re-encrypted in one
// transaction, accounts can still be found by email afterwards, and a failure
// leaves the data exactly as it was.
import { test, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { config } from "../../config.js";
import { withTransaction } from "../../db/pool.js";
import { decrypt, emailIndex } from "../../utils/crypto.js";
import { rotateAllUsers } from "../../utils/keyRotation.js";
import { db, startServer, resetDb, createUser } from "./helpers.js";

let server;
before(async () => { server = await startServer(); });
after(async () => { await server?.close(); await db.end(); });
beforeEach(resetDb);

const oldKey = config.encryptionKey;
const oldIndexKey = config.emailIndexKey;

test("KR-10 apply re-encrypts every user and re-indexes emails; the new keys then open everything", async () => {
  const a = await createUser();                  // has an authenticator secret
  const b = await createUser({ totp: false });
  const newKey = crypto.randomBytes(32);
  const newIndexKey = crypto.randomBytes(32);

  const result = await withTransaction(client => rotateAllUsers(client, { oldKey, newKey, newIndexKey }, { apply: true }));
  assert.equal(result.users, 2);
  assert.equal(result.rewritten, 2);
  assert.equal(result.columns.totp_secret_enc, 1);

  const { rows: [rowA] } = await db.query("SELECT * FROM users WHERE user_id = $1", [a.user_id]);
  assert.equal(decrypt(rowA.email_enc, newKey, "users.email"), a.email);
  assert.equal(decrypt(rowA.last_name_enc, newKey, "users.last_name"), decrypt(a.last_name_enc, oldKey, "users.last_name"));
  assert.equal(decrypt(rowA.totp_secret_enc, newKey, "users.totp_secret"), a.secret);
  assert.equal(rowA.email_hash, emailIndex(a.email, newIndexKey));
  assert.throws(() => decrypt(rowA.email_enc, oldKey, "users.email"));
  const found = await db.query("SELECT user_id FROM users WHERE email_hash = $1", [emailIndex(b.email, newIndexKey)]);
  assert.equal(found.rows[0].user_id, b.user_id, "an account is found by its email under the new index key");
  const stale = await db.query("SELECT 1 FROM users WHERE email_hash = $1", [emailIndex(b.email, oldIndexKey)]);
  assert.equal(stale.rows.length, 0);
});

test("KR-11 a dry run changes nothing in the database", async () => {
  const user = await createUser();
  const before = (await db.query("SELECT email_enc, email_hash FROM users WHERE user_id = $1", [user.user_id])).rows[0];
  const result = await withTransaction(client => rotateAllUsers(client, { oldKey, newKey: crypto.randomBytes(32), newIndexKey: crypto.randomBytes(32) }));
  assert.equal(result.rewritten, 1);
  const after = (await db.query("SELECT email_enc, email_hash FROM users WHERE user_id = $1", [user.user_id])).rows[0];
  assert.deepEqual(after, before);
});

test("KR-12 if one user can't be decrypted, the whole rotation is rolled back", async () => {
  const good = await createUser();
  const bad = await createUser();
  await db.query("UPDATE users SET first_name_enc = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' WHERE user_id = $1", [bad.user_id]);
  const before = (await db.query("SELECT email_enc FROM users WHERE user_id = $1", [good.user_id])).rows[0];
  await assert.rejects(
    withTransaction(client => rotateAllUsers(client, { oldKey, newKey: crypto.randomBytes(32) }, { apply: true })),
    /Nothing was changed/,
  );
  const after = (await db.query("SELECT email_enc FROM users WHERE user_id = $1", [good.user_id])).rows[0];
  assert.equal(after.email_enc, before.email_enc, "the other user was left untouched");
});
