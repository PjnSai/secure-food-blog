// Fixed-window rate limiter, written without a library.
// Counters live in memory, which suits a single-server deployment. Each
// limiter has a cap on how many keys it tracks so an attacker cannot
// exhaust memory by sending requests from many addresses.
//
// Limiters with a window of 15 minutes or more that are given an `id` are
// also saved to the database (table limiter_state) by housekeeping and on
// shutdown, and loaded again after a restart (utils/quotaState.js). So a
// restart, or the free host putting the app to sleep, doesn't give anyone a
// fresh allowance of sign-ups, emails or sign-in attempts.
//
// Many keys contain an IP address or an account id. They are saved as keyed
// hashes, not as they are, so the table never holds anyone's address (UK
// GDPR data minimisation): a saved count is matched to its key again the
// next time that key is checked.
import crypto from "node:crypto";

const SAVED = new Map(); // id -> limiter
let hashKey = null;
const storedKey = key => {
  hashKey ??= process.env.SESSION_SECRET
    ? crypto.createHash("sha256").update(`limiter-state:${process.env.SESSION_SECRET}`).digest()
    : crypto.randomBytes(32);
  return `h:${crypto.createHmac("sha256", hashKey).update(key).digest("base64url").slice(0, 32)}`;
};
const MAX_SAVED_KEYS = 5000;
export const LONG_WINDOW_MS = 15 * 60_000;

export class RateLimiter {
  constructor({ windowMs, max, maxKeys = 50_000, now = () => Date.now(), id = null }) {
    this.windowMs = windowMs;
    this._max = max; // a number, or a function returning one (so an admin can change it live)
    this.maxKeys = maxKeys;
    this.now = now;
    this.hits = new Map();
    this.restored = new Map(); // saved counts not yet matched to a key (stored key -> entry)
    this.id = id;
    if (id && windowMs >= LONG_WINDOW_MS) {
      if (SAVED.has(id)) throw new Error(`Two rate limiters share the id ${id}`);
      SAVED.set(id, this);
    }
  }

  static saved() {
    return SAVED;
  }

  // Live counters worth keeping: [stored key, count, resetAt], busiest
  // first, capped. Saved counts not yet matched are kept too, so two restarts
  // in a row don't lose them.
  snapshot(now = this.now()) {
    const live = [];
    for (const [key, entry] of this.hits) if (entry.resetAt > now) live.push([storedKey(key), entry.count, entry.resetAt]);
    for (const [key, entry] of this.restored) if (entry.resetAt > now) live.push([key, entry.count, entry.resetAt]);
    live.sort((a, b) => b[1] - a[1]);
    return live.slice(0, MAX_SAVED_KEYS);
  }

  // A saved count for this key (from before a restart) joins the live one.
  claim(key, now = this.now()) {
    if (!this.restored.size) return;
    const stored = storedKey(key);
    const saved = this.restored.get(stored);
    if (!saved) return;
    this.restored.delete(stored);
    if (saved.resetAt <= now) return;
    const entry = this.hits.get(key);
    if (entry && entry.resetAt > now) entry.count = Math.max(entry.count, saved.count);
    else this.hits.set(key, { count: saved.count, resetAt: saved.resetAt });
  }

  // Merges saved counters back in. Never lowers a live count, and ignores
  // anything malformed or already expired (a tampered row can only ever make
  // limits stricter for the keys in it, never looser).
  restore(entries, now = this.now()) {
    if (!Array.isArray(entries)) return 0;
    let restored = 0;
    for (const item of entries.slice(0, MAX_SAVED_KEYS)) {
      if (!Array.isArray(item) || item.length !== 3) continue;
      const [key, count, resetAt] = item;
      if (typeof key !== "string" || key.length > 200 || !Number.isInteger(count) || count < 1) continue;
      if (!Number.isFinite(resetAt) || resetAt <= now || resetAt > now + this.windowMs) continue;
      if (key.startsWith("h:")) {
        const waiting = this.restored.get(key);
        if (waiting) waiting.count = Math.max(waiting.count, count);
        else if (this.restored.size < MAX_SAVED_KEYS) this.restored.set(key, { count, resetAt });
        restored += 1;
        continue;
      }
      // Rows saved before keys were hashed: used as they are.
      const entry = this.hits.get(key);
      if (entry && entry.resetAt > now) {
        entry.count = Math.max(entry.count, count);
      } else if (this.hits.size < this.maxKeys) {
        this.hits.set(key, { count, resetAt });
      }
      restored += 1;
    }
    return restored;
  }

  get max() {
    return typeof this._max === "function" ? this._max() : this._max;
  }

  // Records one attempt. Returns { allowed, retryAfterSeconds }.
  hit(key) {
    const now = this.now();
    this.claim(key, now);
    let entry = this.hits.get(key);
    if (!entry || entry.resetAt <= now) {
      if (!entry && this.hits.size >= this.maxKeys) this.sweep(now);
      if (!entry && this.hits.size >= this.maxKeys) {
        // Table full: fail closed rather than stop limiting.
        return { allowed: false, retryAfterSeconds: Math.ceil(this.windowMs / 1000) };
      }
      entry = { count: 0, resetAt: now + this.windowMs };
      this.hits.set(key, entry);
    }
    entry.count += 1;
    const max = this.max;
    return {
      allowed: entry.count <= max,
      // True only for the first refused attempt in a window, so callers can
      // log a block once instead of writing a log row for every request in
      // a flood (which would turn the limiter into a database load).
      firstBlocked: entry.count === max + 1,
      retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }

  // True when the key has used up its allowance in the current window
  // (without counting another attempt).
  isBlocked(key) {
    this.claim(key);
    const entry = this.hits.get(key);
    return Boolean(entry && entry.resetAt > this.now() && entry.count >= this.max);
  }

  reset(key) {
    this.hits.delete(key);
  }

  // How many attempts the key has used in the current window (0 when none).
  used(key) {
    this.claim(key);
    const entry = this.hits.get(key);
    return entry && entry.resetAt > this.now() ? entry.count : 0;
  }

  // Gives one attempt back (for example after a correct password), so the
  // limit counts mistakes and real costs, not people using the site normally.
  // Never goes below zero, so it can't be used to bank extra attempts.
  refund(key) {
    this.claim(key);
    const entry = this.hits.get(key);
    if (entry && entry.resetAt > this.now() && entry.count > 0) entry.count -= 1;
  }

  sweep(now = this.now()) {
    for (const [key, entry] of this.hits) if (entry.resetAt <= now) this.hits.delete(key);
    for (const [key, entry] of this.restored) if (entry.resetAt <= now) this.restored.delete(key);
  }
}

// The key used to rate-limit a client address. IPv4 addresses are used as
// they are. An IPv6 user is usually given a whole /64 block (18 billion
// billion addresses), so limiting single IPv6 addresses would let one
// person dodge every limit by changing address. IPv6 addresses are grouped
// by their first 64 bits instead.
export function ipBucket(ip) {
  const value = String(ip ?? "").split("%")[0];          // drop a zone id like %eth0
  const mapped = value.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (mapped) return mapped[1];                           // IPv4 written as IPv6
  if (!value.includes(":")) return value;
  const [head, tail] = value.split("::");
  const front = head ? head.split(":") : [];
  const back = tail === undefined ? [] : tail ? tail.split(":") : [];
  const missing = tail === undefined ? 0 : Math.max(0, 8 - front.length - back.length);
  const groups = [...front, ...Array(missing).fill("0"), ...back];
  return `${groups.slice(0, 4).map(g => (Number.parseInt(g, 16) || 0).toString(16)).join(":")}::/64`;
}
