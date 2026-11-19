// Fixed-window rate limiter, written without a library.
// Counters live in memory, which suits a single-server deployment. Each
// limiter has a cap on how many keys it tracks so an attacker cannot
// exhaust memory by sending requests from many addresses.
export class RateLimiter {
  constructor({ windowMs, max, maxKeys = 50_000, now = () => Date.now() }) {
    this.windowMs = windowMs;
    this._max = max; // a number, or a function returning one (so an admin can change it live)
    this.maxKeys = maxKeys;
    this.now = now;
    this.hits = new Map();
  }

  get max() {
    return typeof this._max === "function" ? this._max() : this._max;
  }

  // Records one attempt. Returns { allowed, retryAfterSeconds }.
  hit(key) {
    const now = this.now();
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
    const entry = this.hits.get(key);
    return Boolean(entry && entry.resetAt > this.now() && entry.count >= this.max);
  }

  reset(key) {
    this.hits.delete(key);
  }

  sweep(now = this.now()) {
    for (const [key, entry] of this.hits) if (entry.resetAt <= now) this.hits.delete(key);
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
