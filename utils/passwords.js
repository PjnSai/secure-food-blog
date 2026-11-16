// Password hashing, password policy and breached-password checking.
// Uses only Node's built-in crypto module (scrypt), so there is no compiled
// add-on to install and the same code runs on Windows, Linux and hosting
// platforms.
import crypto from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(crypto.scrypt);

// scrypt settings from the OWASP Password Storage Cheat Sheet
// (N=2^15, r=8, p=3: about 32 MiB of memory per hash). The memory cost is
// what makes scrypt expensive to attack with GPUs or custom hardware.
export const SCRYPT = { N: 2 ** 15, r: 8, p: 3, keyLength: 32, saltBytes: 16 };
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128; // limits hashing work per request (DoS)

// Pepper: HMAC the password with a secret key kept in .env (not in the
// database) before hashing. A stolen database alone can't be attacked
// offline, because the attacker doesn't have the pepper.
function pepperPassword(password, pepper) {
  return crypto.createHmac("sha256", pepper).update(String(password), "utf8").digest();
}

async function derive(password, pepper, salt, { N, r, p, keyLength }) {
  return scrypt(pepperPassword(password, pepper), salt, keyLength, { N, r, p, maxmem: 128 * N * r * 2 });
}

// Stored format: scrypt$N$r$p$salt$hash (salt and hash in base64).
// The settings are stored with each hash so they can be raised later
// without breaking existing accounts.
export async function hashPassword(password, pepper) {
  const salt = crypto.randomBytes(SCRYPT.saltBytes); // unique random salt per password
  const hash = await derive(password, pepper, salt, SCRYPT);
  return ["scrypt", SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString("base64"), hash.toString("base64")].join("$");
}

export async function verifyPassword(password, stored, pepper) {
  const parts = String(stored).split("$");
  if (parts.length !== 6 || parts[0] !== "scrypt") return false;
  const [, nText, rText, pText, saltText, hashText] = parts;
  const [N, r, p] = [Number(nText), Number(rText), Number(pText)];
  // Only accept sane settings, so a tampered hash can't make the server do
  // a huge amount of work (DoS) or skip the work entirely.
  const sane = Number.isInteger(Math.log2(N)) && N >= 2 ** 14 && N <= 2 ** 17 && r >= 1 && r <= 16 && p >= 1 && p <= 8;
  const expected = Buffer.from(hashText, "base64");
  if (!sane || expected.length < 16 || !saltText) return false;
  try {
    const actual = await derive(password, pepper, Buffer.from(saltText, "base64"), { N, r, p, keyLength: expected.length });
    return crypto.timingSafeEqual(actual, expected);
  } catch {
    return false; // fail closed
  }
}

// True when a hash was made with older (weaker) settings, so it can be
// upgraded the next time the user signs in.
export function needsRehash(stored) {
  const [, N, r, p] = String(stored).split("$");
  return Number(N) !== SCRYPT.N || Number(r) !== SCRYPT.r || Number(p) !== SCRYPT.p;
}

// Used when an account does not exist, so a failed sign-in takes the same
// time whether or not the email is registered (anti-enumeration).
let dummyHash;
export async function burnPasswordCheck(password, pepper) {
  dummyHash ??= await hashPassword(crypto.randomBytes(16).toString("hex"), pepper);
  await verifyPassword(password, dummyHash, pepper);
  return false;
}

// Short one-time codes are hashed with a keyed HMAC. A slow hash would add
// nothing for a 6-digit code (only a million possibilities), but without
// the secret key the stored value can't be checked against guesses at all.
export function hashCode(code, pepper) {
  return crypto.createHmac("sha256", `otp:${pepper}`).update(String(code)).digest("hex");
}

export function checkCode(code, storedHash, pepper) {
  const a = Buffer.from(hashCode(code, pepper), "hex");
  const b = Buffer.from(String(storedHash), "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Policy follows NIST SP 800-63B: length matters more than character rules,
// and passwords known from breaches are rejected.
export function passwordProblem(password, { email = "", firstName = "", lastName = "" } = {}) {
  if (typeof password !== "string" || !password) return "Enter a password.";
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters. A short phrase of a few words works well.`;
  }
  if (password.length > MAX_PASSWORD_LENGTH) return `Use ${MAX_PASSWORD_LENGTH} characters or fewer.`;
  const lower = password.toLowerCase();
  const personal = [String(email).split("@")[0], firstName, lastName]
    .map(v => String(v).toLowerCase())
    .filter(v => v.length >= 4);
  if (personal.some(part => lower.includes(part))) {
    return "Your password should not contain your name or email address.";
  }
  if (/^(.)\1+$/.test(password) || new Set(password).size < 4) return "That password is too easy to guess.";
  return null;
}

// Have I Been Pwned "range" API with k-anonymity: only the first 5
// characters of the password's SHA-1 hash leave the server, never the
// password. Fails closed: if the check can't run, the password is refused.
export async function isPwned(password, { enabled = true, fetchImpl = fetch } = {}) {
  if (!enabled) return false;
  const sha1 = crypto.createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);

  let body;
  try {
    const response = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true", "User-Agent": "Secure-Food-Blog" },
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    body = await response.text();
  } catch (err) {
    console.error("Breached-password check unavailable:", err.message);
    const error = new Error("We could not check your password right now. Please try again in a minute.");
    error.expose = true;
    throw error;
  }

  return body.split("\n").some(line => {
    const [hashSuffix, count] = line.trim().split(":");
    return hashSuffix === suffix && Number(count) > 0; // padding rows have a count of 0
  });
}
