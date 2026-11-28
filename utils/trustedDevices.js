// "Trust this browser" for members, for up to 14 days; an admin can lower the
// number of days or set it to 0 to turn the feature off.
//
// After the password AND a second-factor code, a member can choose to trust
// the browser. It then gets its own cookie (separate from the session) with
// a random 256-bit token; the database keeps only its SHA-256 hash, tied to
// that one account. Next time, after a correct password, the code step is
// skipped if the cookie is valid. The password is always required.
//
// - Admins never get this: the check also looks at the role at sign-in.
// - The token is replaced every time it's used, so a copied cookie stops
//   working after the owner's next sign-in.
// - Trust is cancelled on password change/reset, 2FA changes, "sign out
//   everywhere else", promotion to admin, or from the Account page.
import crypto from "node:crypto";
import { db } from "../db/pool.js";
import { config } from "../config.js";
import { hashToken } from "./crypto.js";
import { limit } from "./settings.js";

// How long a browser stays trusted, set by an admin (0 = feature off, 14 = longest).
export const trustDays = () => limit("trustedBrowserDays");
const MAX_PER_USER = 10;
export const TRUST_COOKIE = config.isProduction ? "__Host-foodblog-trust" : "foodblog.trust";

function cookieOptions(maxAgeMs) {
  return {
    httpOnly: true,                 // JavaScript (and so XSS) can't read it
    secure: config.isProduction,    // HTTPS only in production
    sameSite: "strict",             // only ever needed by this site's own sign-in form
    path: "/",
    maxAge: maxAgeMs,
  };
}

// Small cookie reader (the app doesn't otherwise need a cookie library).
export function readCookie(req, name) {
  for (const part of (req.get("Cookie") ?? "").split(";")) {
    const index = part.indexOf("=");
    if (index > 0 && part.slice(0, index).trim() === name) {
      try {
        return decodeURIComponent(part.slice(index + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

// A short, human label instead of the full User-Agent (less personal data).
export function browserLabel(userAgent = "") {
  const ua = String(userAgent);
  const browser = /Edg\//.test(ua) ? "Edge" : /OPR\//.test(ua) ? "Opera" : /Firefox\//.test(ua) ? "Firefox"
    : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS"
    : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "unknown device";
  return `${browser} on ${os}`;
}

const newToken = () => crypto.randomBytes(32).toString("base64url");

export async function trustThisBrowser(req, res, user) {
  const days = trustDays();
  if (user.role !== "member" || days < 1) return false;
  const token = newToken();
  await db.query(
    `INSERT INTO trusted_devices (user_id, token_hash, label, expires_at)
     VALUES ($1, $2, $3, NOW() + make_interval(days => $4))`,
    [user.user_id, hashToken(token), browserLabel(req.get("User-Agent")), days],
  );
  // Keep only the newest few per account.
  await db.query(
    `DELETE FROM trusted_devices WHERE user_id = $1 AND device_id NOT IN (
       SELECT device_id FROM trusted_devices WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2)`,
    [user.user_id, MAX_PER_USER],
  );
  res.cookie(TRUST_COOKIE, token, cookieOptions(days * 24 * 60 * 60 * 1000));
  return true;
}

// Called only AFTER a correct password. Returns true if this browser is
// trusted for this user, and replaces the token with a fresh one.
export async function useTrustedBrowser(req, res, user) {
  const token = readCookie(req, TRUST_COOKIE);
  const days = trustDays();
  if (!token || user.role !== "member" || days < 1 || !/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
  const fresh = newToken();
  const { rows } = await db.query(
    `UPDATE trusted_devices SET token_hash = $1, last_used_at = NOW()
     WHERE token_hash = $2 AND user_id = $3 AND expires_at > NOW()
       AND created_at > NOW() - make_interval(days => $4)
     RETURNING EXTRACT(EPOCH FROM (expires_at - NOW())) * 1000 AS remaining_ms`,
    [hashToken(fresh), hashToken(token), user.user_id, days],
  );
  if (!rows.length) {
    res.clearCookie(TRUST_COOKIE, cookieOptions(0));
    return false;
  }
  res.cookie(TRUST_COOKIE, fresh, cookieOptions(Math.floor(Number(rows[0].remaining_ms))));
  return true;
}

// True if this browser holds a valid trust cookie for this user. Reads only
// (the token is not rotated), so it can be checked before the password.
export async function isTrustedBrowser(req, user) {
  const token = readCookie(req, TRUST_COOKIE);
  const days = trustDays();
  if (!token || user.role !== "member" || days < 1 || !/^[A-Za-z0-9_-]{43}$/.test(token)) return false;
  const { rows } = await db.query(
    `SELECT 1 FROM trusted_devices WHERE token_hash = $1 AND user_id = $2 AND expires_at > NOW()
       AND created_at > NOW() - make_interval(days => $3)`,
    [hashToken(token), user.user_id, days],
  );
  return rows.length === 1;
}

export async function listTrustedBrowsers(req, userId) {
  const token = readCookie(req, TRUST_COOKIE);
  const currentHash = token ? hashToken(token) : null;
  const { rows } = await db.query(
    `SELECT device_id, label, created_at, last_used_at, expires_at, token_hash = $2 AS current
     FROM trusted_devices WHERE user_id = $1 AND expires_at > NOW()
       AND created_at > NOW() - make_interval(days => $3) ORDER BY last_used_at DESC`,
    [userId, currentHash, trustDays()],
  );
  return rows;
}

export async function forgetTrustedBrowsers(userId, client = db) {
  await client.query("DELETE FROM trusted_devices WHERE user_id = $1", [userId]);
}

export async function forgetTrustedBrowser(userId, deviceId) {
  const { rowCount } = await db.query("DELETE FROM trusted_devices WHERE user_id = $1 AND device_id = $2", [userId, deviceId]);
  return rowCount === 1;
}
