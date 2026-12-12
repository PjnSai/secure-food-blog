// Browsing allowances: who is visiting, and how much of the site they may use.
//
// Signed-out visitors are counted by address (utils/rateLimiter.js ipBucket)
// and get a short preview: a few pages an hour and a day, a limited number of
// photos and searches, and a small amount of data. After that they see a page
// asking them to sign in or create a free account, with the time the preview
// comes back. Members are counted by account, with much higher allowances.
// The numbers are in utils/limitConfig.js ("Browsing allowances").
//
// Photos, cached pages and the data budget are handled BEFORE the session is
// loaded from the database (so a flood of them never wakes it). At that point
// the only thing known about a request is its cookie. A cookie only counts if
// its signature is valid (made with SESSION_SECRET), so a made-up cookie is
// treated as no cookie. A valid cookie is a member's only if that session
// was seen signed in recently (rememberMember, called after the session has
// been loaded and checked). Everything else is treated as signed out, which
// is the stricter choice. After a restart this list is empty, so a member's
// first page (which loads the session) puts them back on it.
//
// Accounts under a week old ("new", newAccountDays) get a fraction of the
// allowances (newAccountPct) and, all together, only a slice of the day's data
// (outNewMembersPct), so accounts made in bulk by a script are worth little.
// Admins are never new.
//
// Hour and day counters are saved across restarts with the other long-window
// limits (utils/quotaState.js). The data counters are per UTC day.
import crypto from "node:crypto";
import { RateLimiter } from "./rateLimiter.js";
import { limit } from "./settings.js";
import { config } from "../config.js";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const MB = 1024 * 1024;

// ------------------------------------------------------------ cookies

// The session id inside a session cookie, if the cookie's signature is valid
// (express-session format: "s:<id>.<HMAC-SHA256 of id, base64 without =>").
export function signedSessionId(cookieHeader, cookieName, secret = config.sessionSecret) {
  if (typeof cookieHeader !== "string" || !cookieHeader || cookieHeader.length > 8192) return null;
  for (const part of cookieHeader.split(";")) {
    const at = part.indexOf("=");
    if (at < 0 || part.slice(0, at).trim() !== cookieName) continue;
    let value;
    try {
      value = decodeURIComponent(part.slice(at + 1).trim());
    } catch {
      return null;
    }
    if (!value.startsWith("s:") || value.length > 300) return null;
    const signed = value.slice(2);
    const dot = signed.lastIndexOf(".");
    if (dot < 1) return null;
    const id = signed.slice(0, dot);
    const expected = crypto.createHmac("sha256", secret).update(id).digest("base64").replace(/=+$/, "");
    const given = signed.slice(dot + 1);
    const a = Buffer.from(given);
    const b = Buffer.from(expected);
    return a.length === b.length && crypto.timingSafeEqual(a, b) ? id : null;
  }
  return null;
}

// ------------------------------------------------------------ members seen signed in

const MAX_MEMBERS = 10_000;
const members = new Map(); // session id -> { userId, isAdmin, isNew, until }

// True for a member account younger than newAccountDays (never for an admin).
export function isNewAccount(user, now = Date.now()) {
  if (!user || user.role === "admin" || !user.created_at) return false;
  return now - new Date(user.created_at).getTime() < limit("newAccountDays") * DAY;
}

export function rememberMember(sessionId, user, now = Date.now()) {
  if (!sessionId || !user) return;
  const idleMs = (user.role === "admin" ? limit("idleMinutesAdmin") : limit("idleMinutesMember")) * MINUTE;
  members.delete(sessionId);
  members.set(sessionId, { userId: user.user_id, isAdmin: user.role === "admin", isNew: isNewAccount(user, now), until: now + idleMs });
  while (members.size > MAX_MEMBERS) members.delete(members.keys().next().value);
}

export function forgetSession(sessionId) {
  if (sessionId) members.delete(sessionId);
}

// { userId, isAdmin, isNew } for a session seen signed in and not idle since, else null.
export function memberForSession(sessionId, now = Date.now()) {
  if (!sessionId) return null;
  const entry = members.get(sessionId);
  if (!entry) return null;
  if (entry.until <= now) {
    members.delete(sessionId);
    return null;
  }
  return entry;
}

// ------------------------------------------------------------ counters

export const previewPagesHour = new RateLimiter({ windowMs: HOUR, max: () => limit("previewPagesPerHour"), id: "preview-pages-hour" });
export const previewPagesDay = new RateLimiter({ windowMs: DAY, max: () => limit("previewPagesPerDay"), id: "preview-pages-day" });
export const previewPhotosHour = new RateLimiter({ windowMs: HOUR, max: () => limit("previewPhotosPerHour"), id: "preview-photos-hour" });
export const previewOtherHour = new RateLimiter({ windowMs: HOUR, max: () => limit("previewOtherPagesPerHour"), id: "preview-other-hour" });
export const previewOtherDay = new RateLimiter({ windowMs: DAY, max: () => limit("previewOtherPagesPerDay"), id: "preview-other-day" });
export const previewSearchesHour = new RateLimiter({ windowMs: HOUR, max: () => limit("previewSearchesPerHour"), id: "preview-searches-hour" });
export const memberPagesMin = new RateLimiter({ windowMs: MINUTE, max: () => limit("memberPagesPerMin") });
export const memberPagesHour = new RateLimiter({ windowMs: HOUR, max: () => limit("memberPagesPerHour"), id: "member-pages-hour" });
export const memberPagesDay = new RateLimiter({ windowMs: DAY, max: () => limit("memberPagesPerDay"), id: "member-pages-day" });
export const memberPhotosHour = new RateLimiter({ windowMs: HOUR, max: () => limit("memberPhotosPerHour"), id: "member-photos-hour" });
export const memberSearchesHour = new RateLimiter({ windowMs: HOUR, max: () => limit("memberSearchesPerHour"), id: "member-searches-hour" });

// New accounts: the same limits scaled down by newAccountPct (never below 1).
const scaled = key => () => Math.max(1, Math.floor(limit(key) * limit("newAccountPct") / 100));
export const newPagesHour = new RateLimiter({ windowMs: HOUR, max: scaled("memberPagesPerHour"), id: "new-pages-hour" });
export const newPagesDay = new RateLimiter({ windowMs: DAY, max: scaled("memberPagesPerDay"), id: "new-pages-day" });
export const newPhotosHour = new RateLimiter({ windowMs: HOUR, max: scaled("memberPhotosPerHour"), id: "new-photos-hour" });
export const newSearchesHour = new RateLimiter({ windowMs: HOUR, max: scaled("memberSearchesPerHour"), id: "new-searches-hour" });

const ALL = [previewPagesHour, previewPagesDay, previewOtherHour, previewOtherDay, previewPhotosHour, previewSearchesHour,
  memberPagesMin, memberPagesHour, memberPagesDay, memberPhotosHour, memberSearchesHour,
  newPagesHour, newPagesDay, newPhotosHour, newSearchesHour];
setInterval(() => ALL.forEach(l => l.sweep()), MINUTE).unref();

const resetIn = (limiter, key, now = Date.now()) => {
  limiter.claim(key, now);
  const entry = limiter.hits.get(key);
  return entry && entry.resetAt > now ? Math.max(1, Math.ceil((entry.resetAt - now) / 1000)) : 0;
};

// Counts one page against an hour and a day limiter together. A refused page
// is not counted (so waiting for the hour to pass really frees it), and an
// hour refusal doesn't use up the day.
function takeTwo(hour, day, key) {
  if (hour.isBlocked(key)) return { ok: false, window: "hour", retryAfter: resetIn(hour, key) };
  if (day.isBlocked(key)) return { ok: false, window: "day", retryAfter: resetIn(day, key) };
  hour.hit(key);
  day.hit(key);
  return { ok: true, ...left(hour, day, key) };
}

function left(hour, day, key) {
  const hourLeft = Math.max(0, hour.max - hour.used(key));
  const dayLeft = Math.max(0, day.max - day.used(key));
  const pct = limit("usageNoticePct") / 100;
  const nearHour = hour.used(key) >= hour.max * pct;
  const nearDay = day.used(key) >= day.max * pct;
  return { hourLeft, dayLeft, near: nearHour || nearDay, nearWindow: dayLeft <= hourLeft ? "day" : "hour" };
}

// A signed-out visitor's page view (address = ipBucket(req.ip)).
export const takePreviewPage = address => takeTwo(previewPagesHour, previewPagesDay, address);

// A signed-out visitor's other page: sign-up, password reset, about, the
// legal pages, a page that doesn't exist. They stay open after the preview,
// within this separate, smaller count.
export const takeOtherPage = address => takeTwo(previewOtherHour, previewOtherDay, address);

// A member's page view. The per-minute limit applies to everyone; admins
// skip the hour and day counts so they can always deal with a problem.
export function takeMemberPage(userId, { isAdmin = false, isNew = false } = {}) {
  const minute = memberPagesMin.hit(userId);
  if (!minute.allowed) return { ok: false, window: "minute", retryAfter: minute.retryAfterSeconds };
  if (isAdmin) return { ok: true, near: false };
  return isNew ? takeTwo(newPagesHour, newPagesDay, userId) : takeTwo(memberPagesHour, memberPagesDay, userId);
}

// One photo for a member (key = user id) or a signed-out address.
export function takePhoto({ userId = null, address, isNew = false }) {
  const result = userId ? (isNew ? newPhotosHour : memberPhotosHour).hit(userId) : previewPhotosHour.hit(address);
  return result.allowed;
}

// One search. Returns { ok, retryAfter }.
export function takeSearch({ userId = null, address, isNew = false }) {
  const result = userId ? (isNew ? newSearchesHour : memberSearchesHour).hit(userId) : previewSearchesHour.hit(address);
  return { ok: result.allowed, retryAfter: result.retryAfterSeconds };
}

// ------------------------------------------------------------ data per member / signed-out address

const MAX_KEYS = 20_000;
let dataDay = -1;
let memberBytes = new Map();
let previewBytes = new Map();
let newMemberBytes = 0; // all new accounts together, today

function rollOver(now) {
  const today = Math.floor(now / DAY);
  if (today === dataDay) return;
  dataDay = today;
  memberBytes = new Map();
  previewBytes = new Map();
  newMemberBytes = 0;
}

function add(map, key, bytes) {
  if (map.has(key) || map.size < MAX_KEYS) map.set(key, (map.get(key) ?? 0) + bytes);
}

// Records what one reply sent, against the member or the signed-out address.
export function recordVisitorBytes({ userId = null, address, bytes, isNew = false, now = Date.now() }) {
  rollOver(now);
  if (userId) {
    add(memberBytes, userId, bytes);
    if (isNew) newMemberBytes += bytes;
  } else add(previewBytes, address, bytes);
}

// What all new accounts together have been sent today.
export function newMemberBytesToday(now = Date.now()) {
  rollOver(now);
  return newMemberBytes;
}

// True once this member or signed-out address has used today's data share:
// photos are then sent as the small placeholder (pages still work, within
// their own limits). When the table is full, an unknown key counts as over
// (fail closed).
export function visitorDataUsedUp({ userId = null, address, isNew = false, now = Date.now() }) {
  rollOver(now);
  const [map, key, max] = userId
    ? [memberBytes, userId, isNew ? limit("memberMbPerDay") * limit("newAccountPct") / 100 : limit("memberMbPerDay")]
    : [previewBytes, address, limit("previewMbPerDay")];
  const used = map.get(key);
  if (used === undefined) return map.size >= MAX_KEYS;
  return used >= max * MB;
}

// True once a signed-out address has been sent previewStopMbPerDay today in
// all (pages, sign-in, styles, scripts, photos, refusals): it then gets
// nothing until midnight UTC. An address the table has no room for is not
// stopped here (fail open on purpose: otherwise a botnet filling the table
// would stop every real visitor from even signing in); the site-wide
// signed-out share still holds them all.
export function signedOutAddressStopped(address, now = Date.now()) {
  rollOver(now);
  return (previewBytes.get(address) ?? 0) >= limit("previewStopMbPerDay") * MB;
}

export function visitorBytesToday({ userId = null, address }) {
  rollOver(Date.now());
  return (userId ? memberBytes.get(userId) : previewBytes.get(address)) ?? 0;
}

// For tests: everything back to zero.
export function resetVisitors() {
  members.clear();
  for (const l of ALL) { l.hits.clear(); l.restored.clear(); }
  dataDay = -1;
  rollOver(Date.now());
}
