// Cheap checks on the sign-up form that stop scripts making accounts in bulk.
// None of them needs an outside service, and none of them stops a person.
//
//  1. A hidden "trap" field. People never see it; a script that fills in
//     every field does. A filled trap gets the same "check your email" page
//     as a real sign-up, but no account is made and no email is sent, so the
//     script learns nothing from the reply.
//  2. A minimum time. The form carries a stamp: the moment it was shown,
//     signed with SESSION_SECRET and tied to the visitor's session. A script
//     that posts at once, with no stamp, with a made-up stamp, or with one
//     taken from another session, is refused. A stamp expires after 12 hours,
//     so a script can't collect stamps now and use them later.
//  3. Throwaway email domains. A bundled list of known disposable-mail
//     providers (data/disposable-email-domains.txt, from the public-domain
//     "disposable-email-domains" project) is checked, including subdomains.
//     No list is ever complete, so this only raises the cost for a script.
import crypto from "node:crypto";
import fs from "node:fs";
import { limit } from "./settings.js";
import { safeEqual } from "./crypto.js";
import { config } from "../config.js";

export const TRAP_FIELD = "website_url";
export const STAMP_FIELD = "_t";
export const STAMP_MAX_AGE_MS = 12 * 60 * 60 * 1000;

const mac = (sessionId, issuedAt) => crypto.createHmac("sha256", config.sessionSecret)
  .update(`signup-form:${sessionId}:${issuedAt}`).digest("base64url").slice(0, 32);

// The stamp for a form shown to this session at `now`.
export function signupStamp(sessionId, now = Date.now()) {
  return `${now}.${mac(sessionId, now)}`;
}

// Parses and verifies a stamp. { authentic: false } when it is missing,
// malformed or not made for this session; otherwise how old it is.
function readStamp(sessionId, stamp, now) {
  if (typeof stamp !== "string" || stamp.length > 80 || !sessionId) return { authentic: false };
  const [issued, signature, extra] = stamp.split(".");
  if (extra !== undefined || !/^\d{10,15}$/.test(issued ?? "") || !signature) return { authentic: false };
  const issuedAt = Number(issued);
  if (!safeEqual(signature, mac(sessionId, issuedAt))) return { authentic: false };
  return { authentic: true, ageMs: now - issuedAt };
}

// "ok", or why the form is refused: "missing" (no authentic stamp),
// "expired", "from-the-future" (a clock or forgery problem), "too-fast".
export function checkSignupStamp(sessionId, stamp, now = Date.now()) {
  const read = readStamp(sessionId, stamp, now);
  if (!read.authentic) return "missing";
  if (read.ageMs < 0) return "from-the-future";
  if (read.ageMs > STAMP_MAX_AGE_MS) return "expired";
  if (read.ageMs < limit("signupMinSeconds") * 1000) return "too-fast";
  return "ok";
}

// A stamp to put on the form again after a refusal: the submitted one if it
// is genuine and not expired (so waiting out the minimum works), else a new one.
export function stampForForm(sessionId, submitted, now = Date.now()) {
  const read = readStamp(sessionId, submitted, now);
  if (read.authentic && read.ageMs >= 0 && read.ageMs <= STAMP_MAX_AGE_MS) return submitted;
  return signupStamp(sessionId, now);
}

// True when the hidden trap field has anything in it.
export function trapFilled(body) {
  const value = body?.[TRAP_FIELD];
  return value !== undefined && !(typeof value === "string" && value.trim() === "");
}

// ------------------------------------------------------------ throwaway domains

let disposable = null;
function domains() {
  if (disposable) return disposable;
  try {
    const text = fs.readFileSync(new URL("../data/disposable-email-domains.txt", import.meta.url), "utf8");
    disposable = new Set(text.split(/\r?\n/).map(line => line.trim().toLowerCase()).filter(line => line && !line.startsWith("#")));
  } catch (err) {
    // A missing list must not stop people signing up; the other checks still apply.
    console.warn(`Disposable email list not loaded: ${err.message}`);
    disposable = new Set();
  }
  return disposable;
}

export const disposableDomainCount = () => domains().size;

// True when the address is at a known throwaway-mail domain or any
// subdomain of one (a.b.mailinator.com is covered by mailinator.com).
export function isDisposableEmail(email) {
  const host = String(email ?? "").trim().toLowerCase().split("@").pop();
  if (!host || host.length > 255) return false;
  const labels = host.split(".");
  const list = domains();
  for (let i = 0; i < labels.length - 1; i++) {
    if (list.has(labels.slice(i).join("."))) return true;
  }
  return false;
}
