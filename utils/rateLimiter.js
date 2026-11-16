// Fixed-window rate limiter, written without a library.
// Counters live in memory, which suits a single-server deployment. Each
// limiter has a cap on how many keys it tracks so an attacker cannot
// exhaust memory by sending requests from many addresses.
export class RateLimiter {
  constructor({ windowMs, max, maxKeys = 50_000, now = () => Date.now() }) {
    this.windowMs = windowMs;
    this.max = max;
    this.maxKeys = maxKeys;
    this.now = now;
    this.hits = new Map();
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
    return {
      allowed: entry.count <= this.max,
      retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }

  reset(key) {
    this.hits.delete(key);
  }

  sweep(now = this.now()) {
    for (const [key, entry] of this.hits) if (entry.resetAt <= now) this.hits.delete(key);
  }
}
