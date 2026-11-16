// Password hashing, password policy and breached-password checking.
import bcrypt from "bcrypt";
import crypto from "node:crypto";

export const BCRYPT_COST = 12;
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128; // caps hashing work per request (DoS)

// Pepper first, then bcrypt.
// bcrypt only reads the first 72 bytes of its input. Appending the pepper to
// a long password would push the pepper past that limit and silently drop
// it. HMAC-SHA256(pepper, password) always gives 44 base64 characters, so
// the pepper always counts. bcrypt then adds its own random salt and cost.
function prehash(password, pepper) {
  return crypto.createHmac("sha256", pepper).update(String(password), "utf8").digest("base64");
}

export async function hashPassword(password, pepper) {
  return bcrypt.hash(prehash(password, pepper), BCRYPT_COST);
}

export async function verifyPassword(password, hash, pepper) {
  return bcrypt.compare(prehash(password, pepper), hash);
}

// Hash used when an account does not exist, so a failed login takes the
// same time whether or not the email is registered (anti-enumeration).
let dummyHash;
export async function burnPasswordCheck(password, pepper) {
  dummyHash ??= await hashPassword(crypto.randomBytes(16).toString("hex"), pepper);
  await verifyPassword(password, dummyHash, pepper);
  return false;
}

// Policy follows NIST SP 800-63B: length matters more than character rules,
// and passwords known from breaches are rejected.
export function passwordProblem(password, { email = "", firstName = "", lastName = "" } = {}) {
  if (typeof password !== "string") return "Enter a password.";
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters. A short phrase of a few words works well.`;
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    return `Use ${MAX_PASSWORD_LENGTH} characters or fewer.`;
  }
  const lower = password.toLowerCase();
  const personal = [String(email).split("@")[0], firstName, lastName]
    .map(v => String(v).toLowerCase())
    .filter(v => v.length >= 4);
  if (personal.some(part => lower.includes(part))) {
    return "Your password should not contain your name or email address.";
  }
  if (/^(.)\1+$/.test(password)) return "That password is too easy to guess.";
  return null;
}

// Have I Been Pwned "range" API with k-anonymity: only the first 5
// characters of the SHA-1 hash leave the server, never the password.
// Fails closed: if the check cannot run, the password is not accepted.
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
    return hashSuffix === suffix && Number(count) > 0; // padding rows have count 0
  });
}
