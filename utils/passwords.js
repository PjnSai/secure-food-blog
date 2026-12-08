// Password hashing, password policy and breached-password checking.
// Uses only Node's built-in crypto module (scrypt), so there is no compiled
// add-on to install and the same code runs on Windows, Linux and hosting
// platforms.
import crypto from "node:crypto";
import { promisify } from "node:util";
import { config } from "../config.js";

const scrypt = promisify(crypto.scrypt);

// scrypt settings from the OWASP Password Storage Cheat Sheet
// (N=2^15, r=8, p=3: about 32 MiB of memory per hash). The memory cost is
// what makes scrypt expensive to attack with GPUs or custom hardware.
export const SCRYPT = { N: 2 ** 15, r: 8, p: 3, keyLength: 32, saltBytes: 16 };
// Password rules follow NIST SP 800-63B-4 and NCSC guidance:
// - minimum 8 characters. NIST SP 800-63B-4 allows 8 when the password is
//   only ever one of two factors. Here every sign-in needs a second factor:
//   an emailed code, an authenticator app, or (members only) a trusted
//   browser, whose secret is a random 256-bit token bound to that one
//   browser, stored only as a hash, replaced on every use, ended by any
//   password change or reset, and switched off entirely when an admin sets
//   the trusted-browser days to 0. A password alone never signs anyone in;
//   on top of that, breached passwords are refused (NCSC: length over rules);
// - long passwords allowed (NIST: at least 64), any characters including
//   spaces and emoji, no composition rules ("must include a symbol");
// - blocked if found in data breaches or if it is a context-specific word
//   such as the site name or the person's own name/email;
// - never expire, pasting and password managers allowed.
export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 128; // limits hashing work per request (DoS)

// Unicode normalisation (NFC, as NIST recommends) so the same password typed
// on different devices/keyboards always produces the same bytes.
const normalise = password => String(password).normalize("NFC");

// Pepper: HMAC the password with a secret key kept in .env (not in the
// database) before hashing. A stolen database alone can't be attacked
// offline, because the attacker doesn't have the pepper.
function pepperPassword(password, pepper) {
  return crypto.createHmac("sha256", pepper).update(normalise(password), "utf8").digest();
}

// Hashing is the most expensive thing the server does on a request (about
// 32 MiB and a fraction of a second of CPU each), and it runs on the same
// small thread pool as file and network work. Without a cap, a flood of
// sign-in attempts from many addresses could use all of it. So only a few
// hashes run at once, a short queue waits, and anything beyond that is told
// the site is busy (HTTP 503) instead of being allowed to pile up.
export class BusyError extends Error {
  constructor() {
    super("The site is busy checking passwords right now. Please try again in a few seconds.");
    this.expose = true;
    this.status = 503;
    this.retryAfter = 5;
  }
}

let running = 0;
const waiting = [];

async function withHashSlot(task) {
  if (running >= config.limits.hashConcurrency) {
    if (waiting.length >= config.limits.hashQueueMax) throw new BusyError();
    await new Promise(resolve => waiting.push(resolve)); // the slot is handed over directly
  } else {
    running += 1;
  }
  try {
    return await task();
  } finally {
    const next = waiting.shift();
    if (next) next();
    else running -= 1;
  }
}

async function derive(password, pepper, salt, { N, r, p, keyLength }) {
  return withHashSlot(() => scrypt(pepperPassword(password, pepper), salt, keyLength, { N, r, p, maxmem: 128 * N * r * 2 }));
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
  } catch (err) {
    // "Busy" is not "wrong password": it must not count as a failed sign-in.
    if (err instanceof BusyError) throw err;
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

// Context-specific words (NIST blocklist). The WHOLE password is compared,
// not parts of it, so "my sushi recipes 2024" is fine even if a user is
// called Sushi.
const SERVICE_WORDS = ["securefoodblog", "secure food blog", "foodblog", "food blog", "password", "password1", "recipes", "letmein"];

export function passwordProblem(password, { email = "", firstName = "", lastName = "", handle = "" } = {}) {
  if (typeof password !== "string" || !password) return "Enter a password.";
  const length = [...normalise(password)].length; // count characters, not bytes
  if (length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters. Three random words, like "violin river teapot", works well.`;
  }
  if (length > MAX_PASSWORD_LENGTH) return `Use ${MAX_PASSWORD_LENGTH} characters or fewer.`;
  const plain = normalise(password).toLowerCase().replace(/\s+/g, " ").trim();
  const squashed = plain.replace(/[^\p{L}\p{N}]/gu, "");
  const context = [
    ...SERVICE_WORDS,
    String(email).toLowerCase(),
    String(email).split("@")[0].toLowerCase(),
    String(firstName).toLowerCase(),
    String(lastName).toLowerCase(),
    `${firstName} ${lastName}`.toLowerCase(),
    String(handle).toLowerCase(),
  ].filter(Boolean);
  if (context.some(word => plain === word || squashed === word.replace(/[^\p{L}\p{N}]/gu, ""))) {
    return "That password is too easy to guess because it's your name, email or this site's name. Please choose something else.";
  }
  return null;
}

// Have I Been Pwned "range" API with k-anonymity: only the first 5
// characters of the password's SHA-1 hash leave the server, never the
// password. Fails closed: if the check can't run, the password is refused.
const MAX_PWNED_RESPONSE = 1024 * 1024;
export async function isPwned(password, { enabled = true, fetchImpl = fetch } = {}) {
  if (!enabled) return false;
  const sha1 = crypto.createHash("sha1").update(normalise(password), "utf8").digest("hex").toUpperCase();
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
    // A real answer is about 40 KB. Anything far bigger isn't trusted or
    // scanned (OWASP API10: treat a third-party API's data as untrusted).
    if (body.length > MAX_PWNED_RESPONSE) throw new Error("answer too large");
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
