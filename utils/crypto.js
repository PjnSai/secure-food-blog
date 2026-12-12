// Encryption of personal data at rest, and the email "blind index".
// Uses only Node's built-in crypto module.
import crypto from "node:crypto";

const ALGORITHM = "aes-256-gcm";
const IV_BYTES = 12;   // NIST SP 800-38D recommended IV length for GCM
const TAG_BYTES = 16;  // full 128-bit authentication tag

// AES-256-GCM. Output = base64(iv | ciphertext | tag).
// A fresh random IV is used every time, so the same email encrypts to a
// different value each time. GCM's tag means any tampering with the stored
// value makes decryption fail instead of returning altered data.
// `context` (e.g. "users.email") is bound as additional authenticated data,
// so a ciphertext copied from one column into another will not decrypt.
export function encrypt(plaintext, key, context = "") {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(Buffer.from(context, "utf8"));
  const body = Buffer.concat([cipher.update(String(plaintext), "utf8"), cipher.final()]);
  return Buffer.concat([iv, body, cipher.getAuthTag()]).toString("base64");
}

export function decrypt(encoded, key, context = "") {
  const data = Buffer.from(encoded, "base64");
  if (data.length < IV_BYTES + TAG_BYTES) throw new Error("Ciphertext is too short.");
  const iv = data.subarray(0, IV_BYTES);
  const tag = data.subarray(data.length - TAG_BYTES);
  const body = data.subarray(IV_BYTES, data.length - TAG_BYTES);
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_BYTES });
  decipher.setAAD(Buffer.from(context, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8");
}

export function normaliseEmail(email) {
  return String(email ?? "").trim().toLowerCase();
}

// The inbox an address delivers to. Many providers ignore anything after a
// "+" (you+food@example.com reaches you@example.com), and Gmail also ignores
// dots, so one person could otherwise open any number of accounts, each with
// its own allowances, from a single inbox. Used only to spot that, never to
// sign in or to send email (mail always goes to the address that was typed).
const DOTLESS_DOMAINS = new Set(["gmail.com", "googlemail.com"]);
export function mailboxAddress(email) {
  const value = normaliseEmail(email);
  const at = value.lastIndexOf("@");
  if (at < 1) return value;
  let local = value.slice(0, at);
  let domain = value.slice(at + 1);
  const plus = local.indexOf("+");
  if (plus > 0) local = local.slice(0, plus);
  if (DOTLESS_DOMAINS.has(domain)) {
    local = local.replace(/\./g, "");
    domain = "gmail.com";
  }
  return `${local}@${domain}`;
}

export function mailboxIndex(email, key) {
  return crypto.createHmac("sha256", key).update(`mailbox:${mailboxAddress(email)}`).digest("hex");
}

// Keyed HMAC of the normalised email. Lets us find an account and enforce
// unique emails with an index, without storing the email in plain text.
// Without the separate EMAIL_INDEX_KEY an attacker with the database cannot
// test guesses against it.
export function emailIndex(email, key) {
  return crypto.createHmac("sha256", key).update(normaliseEmail(email)).digest("hex");
}

// SHA-256 of a random token. Reset/verification links store only this hash,
// so a database leak does not reveal working links.
export function hashToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString("base64url");
}

// Constant-time string comparison (avoids timing side channels).
export function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  if (left.length !== right.length) return false;
  return crypto.timingSafeEqual(left, right);
}

// Show only enough of an email for an admin to recognise it.
export function maskEmail(email) {
  const [local = "", domain = ""] = String(email).split("@");
  const visible = local.slice(0, 1);
  return `${visible}${"*".repeat(Math.max(local.length - 1, 2))}@${domain}`;
}
