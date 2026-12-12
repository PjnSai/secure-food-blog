// Data access for user accounts. Every query is parameterised.
import crypto from "node:crypto";
import { db } from "./pool.js";
import { config } from "../config.js";
import { decrypt, emailIndex, encrypt, mailboxIndex } from "../utils/crypto.js";

const key = config.encryptionKey;

export function encryptProfile({ email, firstName, lastName }) {
  return {
    emailHash: emailIndex(email, config.emailIndexKey),
    mailboxHash: mailboxIndex(email, config.emailIndexKey),
    emailEnc: encrypt(email.trim(), key, "users.email"),
    firstNameEnc: encrypt(firstName, key, "users.first_name"),
    lastNameEnc: encrypt(lastName, key, "users.last_name"),
  };
}

// Decrypts only what a caller asks for, so pages that need a name do not
// also decrypt the email.
export function decryptField(row, field) {
  const map = {
    email: ["email_enc", "users.email"],
    firstName: ["first_name_enc", "users.first_name"],
    lastName: ["last_name_enc", "users.last_name"],
  };
  const [column, context] = map[field];
  return decrypt(row[column], key, context);
}

export function displayName(row) {
  return `${decryptField(row, "firstName")} ${decryptField(row, "lastName")}`;
}

// Random public handle, e.g. "cook7k2m9qx4". Not derived from the person's
// name or sign-up time, so it reveals nothing about them.
export function newHandle() {
  const alphabet = "abcdefghijkmnpqrstuvwxyz23456789";
  const bytes = crypto.randomBytes(8);
  return "cook" + Array.from(bytes, b => alphabet[b % alphabet.length]).join("");
}

export async function findByEmail(email, client = db) {
  const { rows } = await client.query(
    "SELECT * FROM users WHERE email_hash = $1",
    [emailIndex(email, config.emailIndexKey)],
  );
  return rows[0] ?? null;
}

// The account for an inbox: the exact address first, otherwise an account
// whose address reaches the same inbox (you+food@ and you@, or Gmail with
// dots). One indexed query either way, so timing is the same. Used by
// sign-up, sign-in and password reset, so one inbox means one account.
export async function findByInbox(email, client = db) {
  const { rows } = await client.query(
    `SELECT * FROM users WHERE email_hash = $1 OR mailbox_hash = $2
     ORDER BY (email_hash = $1) DESC, created_at LIMIT 1`,
    [emailIndex(email, config.emailIndexKey), mailboxIndex(email, config.emailIndexKey)],
  );
  return rows[0] ?? null;
}

export async function findById(userId, client = db) {
  const { rows } = await client.query("SELECT * FROM users WHERE user_id = $1", [userId]);
  return rows[0] ?? null;
}

export async function findByHandle(handle, client = db) {
  const { rows } = await client.query("SELECT * FROM users WHERE handle = $1", [handle]);
  return rows[0] ?? null;
}

export async function countAdmins(client = db) {
  const { rows } = await client.query(
    "SELECT COUNT(*)::int AS n FROM users WHERE role = 'admin' AND status = 'active'",
  );
  return rows[0].n;
}

// Ends every session belonging to a user, optionally keeping one.
export async function revokeSessions(userId, exceptSid = null, client = db) {
  await client.query(
    `DELETE FROM "session" WHERE sess->>'userId' = $1 AND ($2::text IS NULL OR sid <> $2)`,
    [userId, exceptSid],
  );
}
