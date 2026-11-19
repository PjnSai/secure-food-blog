// Unit tests: adjustable limits (utils/limitConfig.js) and the rate limiter's
// support for a limit that can change while the server runs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { resolveLimits, clampLimit, ADMIN_EDITABLE, SWITCH_KEYS, limitEnvName } from "../../utils/limitConfig.js";
import { RateLimiter } from "../../utils/rateLimiter.js";

test("LC-01 the free-tier profile is the default and is stricter than standard", () => {
  const free = resolveLimits({});
  const std = resolveLimits({ DEPLOY_PROFILE: "standard" });
  assert.equal(free.profile, "free-tier");
  assert.equal(resolveLimits({ DEPLOY_PROFILE: "nonsense" }).profile, "free-tier", "unknown profile falls back to the strict one");
  for (const key of Object.keys(free.values)) {
    if (key.startsWith("healthCheck") || key.startsWith("sessionPrune") || key === "maxFailedLogins" || key === "lockMinutes" || key === "codeLockMinutes" || key === "emailReserve") continue;
    if (key === "commentCooldownSec" || key === "auditKeepDays" || key === "auditKeepFlaggedDays") continue;
    assert.ok(free.values[key] <= std.values[key], `${key}: free ${free.values[key]} should not exceed standard ${std.values[key]}`);
  }
});

test("LC-02 environment overrides are clamped to the allowed range", () => {
  const env = { [limitEnvName("dailyRecipes")]: "100000", [limitEnvName("maxFailedCodes")]: "0", [limitEnvName("rateLoginPer15Min")]: "abc" };
  const { values, defs } = resolveLimits(env);
  assert.equal(values.dailyRecipes, defs.dailyRecipes.max);
  assert.equal(values.maxFailedCodes, defs.maxFailedCodes.min);
  assert.equal(values.rateLoginPer15Min, defs.rateLoginPer15Min.free, "a value that isn't a number is ignored");
});

test("LC-03 the 2FA attempt limits never exceed the NIST maximum of 100", () => {
  const { values, defs } = resolveLimits({ [limitEnvName("maxCodeStreak")]: "100000" });
  assert.ok(values.maxCodeStreak <= 100);
  assert.ok(defs.maxFailedCodes.max <= 100);
});

test("LC-04 security-critical limits cannot be changed from the admin page", () => {
  for (const key of ["maxFailedLogins", "lockMinutes", "maxFailedCodes", "codeLockMinutes", "maxCodeStreak", "hashConcurrency", "rateLoginPer15Min", "rateCodePer15Min"]) {
    assert.ok(!ADMIN_EDITABLE.includes(key), `${key} must be environment-only`);
  }
  assert.deepEqual([...SWITCH_KEYS].sort(), ["commentsOpen", "searchOpen", "signupsOpen", "uploadsOpen"]);
});

test("LC-05 admin values are clamped and junk is refused", () => {
  assert.equal(clampLimit("dailyRecipes", 10_000), resolveLimits({}).defs.dailyRecipes.max);
  assert.equal(clampLimit("dailyRecipes", -5), resolveLimits({}).defs.dailyRecipes.min);
  assert.equal(clampLimit("dailyRecipes", "x"), null);
  assert.equal(clampLimit("notAKey", 3), null);
});

test("LC-06 the email reserve can never swallow the whole daily budget", () => {
  const { values } = resolveLimits({ [limitEnvName("emailDailyBudget")]: "100", [limitEnvName("emailReserve")]: "100" });
  assert.ok(values.emailReserve <= values.emailDailyBudget / 2);
});

test("LC-07 a rate limiter can take its limit from a function, re-read on every hit", () => {
  let max = 2;
  const limiter = new RateLimiter({ windowMs: 60_000, max: () => max });
  assert.equal(limiter.hit("a").allowed, true);
  assert.equal(limiter.hit("a").allowed, true);
  assert.equal(limiter.hit("a").allowed, false);
  max = 5; // an admin raised the limit
  assert.equal(limiter.hit("a").allowed, true);
});

test("LC-08 photo storage limits: per account fits inside the site cap, both adjustable, within a small free database", () => {
  for (const profile of ["free-tier", "standard"]) {
    const { values } = resolveLimits({ DEPLOY_PROFILE: profile });
    assert.ok(values.maxUserImageMb <= values.maxTotalImageMb, profile);
    assert.ok(values.maxImageKb / 1024 <= values.maxUserImageMb, "one photo fits in an account's allowance");
  }
  const free = resolveLimits({}).values;
  assert.ok(free.maxTotalImageMb <= 512, "free-tier photo cap leaves room in a 1 GB database for everything else");
  assert.equal(free.maxImageKb, 1024);
  assert.ok(ADMIN_EDITABLE.includes("maxUserImageMb") && ADMIN_EDITABLE.includes("maxTotalImageMb"));
  assert.equal(clampLimit("maxTotalImageMb", 1), resolveLimits({}).defs.maxTotalImageMb.min, "can't be set so low that uploads silently stop");
});
