// Unit tests: hand-written rate limiter.
import { test } from "node:test";
import assert from "node:assert/strict";
import { RateLimiter } from "../../utils/rateLimiter.js";

test("allows up to the limit then blocks", () => {
  const limiter = new RateLimiter({ windowMs: 60_000, max: 3 });
  assert.equal(limiter.hit("ip").allowed, true);
  assert.equal(limiter.hit("ip").allowed, true);
  assert.equal(limiter.hit("ip").allowed, true);
  const blocked = limiter.hit("ip");
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSeconds > 0);
});

test("different keys are counted separately", () => {
  const limiter = new RateLimiter({ windowMs: 60_000, max: 1 });
  assert.equal(limiter.hit("a").allowed, true);
  assert.equal(limiter.hit("b").allowed, true);
  assert.equal(limiter.hit("a").allowed, false);
});

test("the window resets after it expires", () => {
  let now = 0;
  const limiter = new RateLimiter({ windowMs: 1000, max: 1, now: () => now });
  assert.equal(limiter.hit("k").allowed, true);
  assert.equal(limiter.hit("k").allowed, false);
  now = 1001;
  assert.equal(limiter.hit("k").allowed, true);
});

test("fails closed when the key table is full (memory exhaustion attack)", () => {
  const limiter = new RateLimiter({ windowMs: 60_000, max: 5, maxKeys: 2 });
  limiter.hit("a");
  limiter.hit("b");
  assert.equal(limiter.hit("c").allowed, false);
});

test("a block is reported as 'first' only once per window (so floods aren't logged row by row)", async () => {
  const { RateLimiter } = await import("../../utils/rateLimiter.js");
  const limiter = new RateLimiter({ windowMs: 1000, max: 2, now: () => 0 });
  const results = Array.from({ length: 6 }, () => limiter.hit("ip"));
  assert.deepEqual(results.map(r => r.allowed), [true, true, false, false, false, false]);
  assert.deepEqual(results.map(r => r.firstBlocked), [false, false, true, false, false, false]);
});

test("isBlocked checks without counting another attempt", async () => {
  const { RateLimiter } = await import("../../utils/rateLimiter.js");
  let now = 0;
  const limiter = new RateLimiter({ windowMs: 1000, max: 2, now: () => now });
  assert.equal(limiter.isBlocked("a"), false);
  limiter.hit("a");
  assert.equal(limiter.isBlocked("a"), false);
  limiter.hit("a");
  assert.equal(limiter.isBlocked("a"), true);
  assert.equal(limiter.isBlocked("a"), true, "checking twice doesn't change anything");
  now = 1000;
  assert.equal(limiter.isBlocked("a"), false, "unblocked when the window ends");
});

test("IPv6 clients are limited per /64 network, IPv4 per address", async () => {
  const { ipBucket } = await import("../../utils/rateLimiter.js");
  assert.equal(ipBucket("203.0.113.7"), "203.0.113.7");
  assert.equal(ipBucket("::ffff:203.0.113.7"), "203.0.113.7", "IPv4 written as IPv6");
  const a = ipBucket("2001:db8:abcd:12:1111:2222:3333:4444");
  const b = ipBucket("2001:db8:abcd:12::9");
  const c = ipBucket("2001:0db8:abcd:0012:ffff::1%eth0");
  assert.equal(a, "2001:db8:abcd:12::/64");
  assert.equal(b, a, "another address in the same /64 shares the limit");
  assert.equal(c, a, "leading zeros and zone ids don't create a new key");
  assert.notEqual(ipBucket("2001:db8:abcd:13::1"), a, "a different /64 is counted separately");
  assert.equal(ipBucket("::1"), "0:0:0:0::/64");
});

test("the rate-limit middleware counts a whole IPv6 /64 as one client", async t => {
  const saved = process.env.RATE_LIMIT;
  process.env.RATE_LIMIT = "on";
  t.after(() => { process.env.RATE_LIMIT = saved; });
  const { rateLimit } = await import("../../middleware/rateLimit.js");
  const limit = rateLimit({ name: "unit-ipv6", windowMs: 60_000, max: 1 });
  const fakeRes = () => {
    const res = { code: 200, headers: {} };
    res.set = (k, v) => { res.headers[k] = v; return res; };
    res.status = code => { res.code = code; return res; };
    res.render = () => res;
    return res;
  };
  const run = ip => new Promise(resolve => {
    const res = fakeRes();
    limit({ ip, path: "/x" }, res, () => resolve("allowed"));
    if (res.code === 429) resolve("blocked");
  });
  assert.equal(await run("2001:db8:1:2::10"), "allowed");
  assert.equal(await run("2001:db8:1:2::99"), "blocked", "same /64, different address");
  assert.equal(await run("2001:db8:1:3::10"), "allowed", "a different network has its own allowance");
});
