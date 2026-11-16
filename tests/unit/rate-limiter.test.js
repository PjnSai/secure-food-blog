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
