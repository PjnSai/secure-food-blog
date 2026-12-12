// Browser check on the sign-up, sign-in and forgot-password forms. Free, with
// no outside service, no cookies of its own and nothing to sign up for.
//
// Proof of work (always on). The form carries a puzzle: a random salt and the
// SHA-256 hash of salt:N, where N is a secret number between 0 and
// captchaMaxNumber. The browser (public/js/check.js) tries numbers until it
// finds N, which takes a second or two in the background while the person
// types. The server checks the answer with a single hash. It doesn't tell a
// person from a bot, but it makes every attempt cost the sender real
// processor time, so a script can't send thousands of sign-ups or password
// guesses cheaply, and the server's own expensive work (password hashing,
// email) only starts after the sender has paid.
//
// Each puzzle is signed with SESSION_SECRET and tied to the visitor's form
// cookie (middleware/csrf.js), expires after captchaMinutes, and works once:
// a solved puzzle can't be shared between scripts or replayed.
//
// Cloudflare Turnstile (optional). With TURNSTILE_SITE_KEY and
// TURNSTILE_SECRET_KEY set (a free Cloudflare account, no card), sign-up and
// forgot-password also need Turnstile's "are you human" token. Sign-in only
// does while many sign-ins are failing site-wide (routes/auth.js), so on an
// ordinary day an outage at Cloudflare can't lock members out.
import crypto from "node:crypto";
import { safeEqual } from "./crypto.js";
import { limit } from "./settings.js";
import { config } from "../config.js";

export const POW_FIELD = "_pow";
export const TURNSTILE_FIELD = "cf-turnstile-response";

const sha256 = text => crypto.createHash("sha256").update(text).digest("hex");
const sign = (formKey, salt, challenge, max) => crypto.createHmac("sha256", config.sessionSecret)
  .update(`pow:${formKey}:${salt}:${challenge}:${max}`).digest("base64url").slice(0, 32);

// A new puzzle for this form cookie: "salt|challenge|max|signature".
// The salt starts with its expiry time, so it can't be stretched.
export function issuePuzzle(formKey, now = Date.now()) {
  if (!formKey) return "";
  const max = limit("captchaMaxNumber");
  const salt = `${now + limit("captchaMinutes") * 60_000}.${crypto.randomBytes(12).toString("hex")}`;
  const challenge = sha256(`${salt}:${crypto.randomInt(0, max + 1)}`);
  return [salt, challenge, max, sign(formKey, salt, challenge, max)].join("|");
}

// Answers already accepted (signature -> expiry). Kept until the puzzle
// would have expired anyway, so the set can't grow without bound: at most
// what can be solved in captchaMinutes. A hard cap stops memory growing even
// if that were somehow exceeded (new answers are then refused, fail safe).
const used = new Map();
const USED_MAX = 50_000;
function sweep(now) {
  for (const [sig, expires] of used) if (expires <= now) used.delete(sig);
}

// "ok" or why the answer is refused: "missing", "malformed", "forged",
// "expired", "wrong", "reused", "busy".
export function checkPuzzle(formKey, answer, now = Date.now()) {
  if (typeof answer !== "string" || !answer) return "missing";
  if (answer.length > 200 || !formKey) return "malformed";
  const parts = answer.split("|");
  if (parts.length !== 5) return "malformed";
  const [salt, challenge, maxText, signature, numberText] = parts;
  const saltMatch = /^(\d{10,15})\.[0-9a-f]{24}$/.exec(salt);
  if (!saltMatch || !/^[0-9a-f]{64}$/.test(challenge) || !/^\d{1,8}$/.test(maxText) || !/^\d{1,8}$/.test(numberText)) return "malformed";
  if (!safeEqual(signature, sign(formKey, salt, challenge, Number(maxText)))) return "forged";
  const expires = Number(saltMatch[1]);
  // A puzzle can't claim to last longer than the longest allowed lifetime.
  if (expires <= now || expires > now + 120 * 60_000) return "expired";
  if (Number(numberText) > Number(maxText) || sha256(`${salt}:${Number(numberText)}`) !== challenge) return "wrong";
  if (used.has(signature)) return "reused";
  if (used.size >= USED_MAX) { sweep(now); if (used.size >= USED_MAX) return "busy"; }
  used.set(signature, expires);
  return "ok";
}

// For tests and the script: the number that solves a puzzle string.
export function solvePuzzle(puzzle) {
  const [salt, challenge, max] = puzzle.split("|");
  for (let n = 0; n <= Number(max); n++) {
    if (sha256(`${salt}:${n}`) === challenge) return `${puzzle}|${n}`;
  }
  return null;
}

export const forgetUsedPuzzles = () => used.clear();

// ------------------------------------------------------------ Turnstile

export const turnstile = {
  siteKey: config.turnstile?.siteKey ?? "",
  enabled: Boolean(config.turnstile?.siteKey && config.turnstile?.secretKey),
};

// Tests replace this with a stand-in; nothing else should.
let verifyRequest = async body => {
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(body),
    signal: AbortSignal.timeout(5000),
  });
  return res.json();
};
export const setTurnstileVerifier = fn => { verifyRequest = fn; };

// "ok", "off" (not configured) or why it was refused. A network failure is
// a refusal: sign-up and password reset can wait a minute, and failing open
// would let scripts through whenever Cloudflare can't be reached.
export async function checkTurnstile(token, ip, action) {
  if (!turnstile.enabled) return "off";
  if (typeof token !== "string" || !token || token.length > 2048) return "missing";
  try {
    const result = await verifyRequest({ secret: config.turnstile.secretKey, response: token, remoteip: ip ?? "" });
    if (!result?.success) return "failed";
    if (result.action && action && result.action !== action) return "wrong-action";
    return "ok";
  } catch {
    return "unavailable";
  }
}
