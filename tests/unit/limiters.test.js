// Every rate limiter with limiting ON, plus the free-tier protections that
// don't need a database. The integration tests switch rate limiting off
// (RATE_LIMIT=off, honoured only in test mode); this file proves the
// limiters themselves work and that the switch is ignored anywhere else.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { limits } from "../../middleware/rateLimit.js";
import { safeNext } from "../../middleware/auth.js";
import { config } from "../../config.js";
import { cachePut, cacheGet, cacheDelete, cacheStats, resetPhotoBudget, secondsToReset } from "../../utils/imageCache.js";
import { hashPassword, verifyPassword, BusyError } from "../../utils/passwords.js";
import { generateSecret, hotp, currentStep, verifyTotp } from "../../utils/totp.js";
import { resolveLimits } from "../../utils/limitConfig.js";

const savedEnv = { RATE_LIMIT: process.env.RATE_LIMIT, NODE_ENV: process.env.NODE_ENV };
beforeEach(() => {
  process.env.RATE_LIMIT = "";
  for (const middleware of Object.values(limits)) middleware.limiter.hits.clear();
});
afterEach(() => Object.assign(process.env, savedEnv));

function fakeReq({ ip = "203.0.113.7", userId = null } = {}) {
  return { ip, path: "/test", method: "POST", user: userId ? { user_id: userId } : undefined, get: () => "" };
}
function fakeRes() {
  return {
    code: 200, headers: {},
    set(name, value) { this.headers[name] = value; return this; },
    status(code) { this.code = code; return this; },
    type() { return this; },
    send() { this.sent = true; return this; },
    render(view, data) { this.rendered = data; return this; },
  };
}
// Runs one request through a middleware; true if it was let through.
function passes(middleware, req) {
  let passed = false;
  const res = fakeRes();
  middleware(req, res, () => { passed = true; });
  return { passed, res };
}

test("RL-01 every limiter lets its allowance through, then refuses with 429 and Retry-After", () => {
  for (const [name, middleware] of Object.entries(limits)) {
    const max = middleware.limiter.max;
    assert.ok(Number.isInteger(max) && max > 0, `${name} has a positive whole-number limit`);
    const req = fakeReq({ userId: "00000000-0000-4000-8000-000000000001" });
    for (let i = 0; i < max; i++) assert.ok(passes(middleware, req).passed, `${name}: request ${i + 1} of ${max} allowed`);
    const { passed, res } = passes(middleware, req);
    assert.equal(passed, false, `${name}: request ${max + 1} refused`);
    assert.equal(res.code, 429, `${name} answers 429`);
    assert.ok(Number(res.headers["Retry-After"]) >= 1, `${name} says when to retry`);
  }
});

test("RL-02 the limiters use the deployed free-tier values from utils/limitConfig.js", () => {
  const free = resolveLimits({}).values;
  const expected = {
    global: free.rateGlobalPerMin, assets: free.rateAssetsPerMin, photos: free.ratePhotosPerMin,
    login: free.rateLoginPer15Min, otp: free.rateCodePer15Min, signup: free.rateSignupPerHour,
    signupDay: free.rateSignupPerDay, signupSite: free.rateSignupSiteHour, signupSiteDay: free.rateSignupSiteDay,
    passwordReset: free.rateResetPerHour, write: free.rateWritePer10Min, search: free.rateSearchPerMin,
    searchSite: free.rateSearchSitePerMin, upload: free.rateUploadPerHour, newSession: free.rateNewSession10Min,
    newSessionSite: free.rateNewSessionSiteHour, cspReport: free.rateCspReportPerMin,
  };
  assert.equal(config.deployProfile, "free-tier");
  for (const [name, value] of Object.entries(expected)) assert.equal(limits[name].limiter.max, value, name);
});

test("RL-03 site-wide limiters count every address together; per-address ones don't", () => {
  const max = limits.signupSite.limiter.max;
  for (let i = 0; i < max; i++) assert.ok(passes(limits.signupSite, fakeReq({ ip: `198.51.100.${i + 1}` })).passed);
  assert.equal(passes(limits.signupSite, fakeReq({ ip: "192.0.2.200" })).passed, false, "a new address is still refused");
  for (let i = 0; i < limits.login.limiter.max; i++) passes(limits.login, fakeReq({ ip: "192.0.2.1" }));
  assert.equal(passes(limits.login, fakeReq({ ip: "192.0.2.1" })).passed, false);
  assert.ok(passes(limits.login, fakeReq({ ip: "192.0.2.2" })).passed, "another address has its own allowance");
});

test("RL-04 per-account limiters follow the account, not the address", () => {
  const user = "00000000-0000-4000-8000-000000000002";
  for (let i = 0; i < limits.write.limiter.max; i++) passes(limits.write, fakeReq({ ip: `198.51.100.${i % 200}`, userId: user }));
  assert.equal(passes(limits.write, fakeReq({ ip: "192.0.2.99", userId: user })).passed, false, "changing address doesn't help");
});

test("RL-05 RATE_LIMIT=off only works in test mode; anywhere else limits stay on", () => {
  process.env.RATE_LIMIT = "off";
  process.env.NODE_ENV = "test";
  for (let i = 0; i < limits.login.limiter.max + 5; i++) assert.ok(passes(limits.login, fakeReq()).passed);
  limits.login.limiter.hits.clear();
  process.env.NODE_ENV = "production";
  for (let i = 0; i < limits.login.limiter.max; i++) passes(limits.login, fakeReq());
  assert.equal(passes(limits.login, fakeReq()).passed, false, "RATE_LIMIT=off is ignored in production");
  process.env.NODE_ENV = "development";
  assert.equal(passes(limits.login, fakeReq()).passed, false, "and in development");
});

test("RL-06 limits are strict: none of the free-tier rate limits is above its standard value", () => {
  const free = resolveLimits({}).values;
  const standard = resolveLimits({ DEPLOY_PROFILE: "standard" }).values;
  for (const key of Object.keys(free).filter(k => k.startsWith("rate"))) {
    assert.ok(free[key] <= standard[key], `${key}: free ${free[key]} <= standard ${standard[key]}`);
  }
});

// ------------------------------------------------------------ photo cache

test("PC-01 the photo cache keeps recent photos and drops the least recently used past its size", () => {
  resetPhotoBudget();
  const MB = 1024 * 1024;
  const capacityMb = config.limits.photoCacheMb;
  const size = Math.floor(capacityMb / 10) * MB; // ten photos fill the cache
  const photo = i => Buffer.alloc(size, i);
  for (let i = 0; i < 10; i++) cachePut(`p${i}`, "image/png", photo(i));
  assert.ok(cacheGet("p0"), "photo 0 is still cached (and now most recently used)");
  cachePut("p10", "image/png", photo(10));
  assert.equal(cacheGet("p1"), null, "the least recently used photo was dropped");
  assert.ok(cacheGet("p0"), "the recently used one stayed");
  assert.ok(cacheStats().bytes <= capacityMb * MB, "never over its size");
  cacheDelete(["p0"]);
  assert.equal(cacheGet("p0"), null, "a deleted photo leaves the cache at once");
  resetPhotoBudget();
});

test("PC-02 a photo bigger than an eighth of the cache isn't cached; budgets reset at midnight UTC", () => {
  resetPhotoBudget();
  cachePut("huge", "image/png", Buffer.alloc(Math.ceil(config.limits.photoCacheMb / 8 * 1024 * 1024) + 1));
  assert.equal(cacheGet("huge"), null);
  assert.equal(secondsToReset(new Date("2026-11-27T23:59:30Z")), 30);
  assert.equal(secondsToReset(new Date("2026-11-27T00:00:00Z")), 86_400);
});

// ------------------------------------------------------------ other pure checks

test("SN-01 'return to page' accepts only plain same-site paths (open redirect variants)", () => {
  for (const ok of ["/recipes/new", "/browse?q=cake&page=2", "/u/abc123"]) assert.equal(safeNext(ok), ok);
  for (const bad of ["//evil.example", "/\\evil.example", "https://evil.example", "/%0d%0aSet-Cookie:x", "/\tevil", "/\nevil",
    "javascript:alert(1)", "/login?next=/admin", "evil.example", "", null, "/" + "a".repeat(400)]) {
    const result = safeNext(bad);
    assert.ok(result === null || (!result.startsWith("//") && !result.includes(":") && !/[\\\t\n\r]/.test(result)), String(bad));
  }
  assert.equal(safeNext("//evil.example"), null);
  assert.equal(safeNext("/\\evil.example"), null);
  assert.equal(safeNext("https://evil.example"), null);
});

test("TO-01 an authenticator code two steps away is refused (only one step of drift)", () => {
  const secret = generateSecret();
  const now = currentStep();
  assert.notEqual(verifyTotp(secret, hotp(secret, now + 1)), null, "one step ahead is accepted");
  assert.equal(verifyTotp(secret, hotp(secret, now + 2)), null, "two steps ahead is refused");
  assert.equal(verifyTotp(secret, hotp(secret, now - 2)), null, "two steps behind is refused");
});

test("HB-01 when the hashing queue is full the answer is 'busy' (503), and it is never reported as a wrong password", async () => {
  const pepper = "x".repeat(32);
  const stored = await hashPassword("correct horse battery", pepper);
  const slots = config.limits.hashConcurrency + config.limits.hashQueueMax;
  const filling = Array.from({ length: slots }, () => hashPassword("fill the queue", pepper));
  await assert.rejects(verifyPassword("correct horse battery", stored, pepper), err => err instanceof BusyError && err.status === 503 && err.retryAfter > 0);
  await Promise.all(filling);
  assert.equal(await verifyPassword("correct horse battery", stored, pepper), true, "works again once the queue drains");
});

// ------------------------------------------------------------ error pages

test("EH-01 an unexpected error shows a generic page: no message, stack or file names reach the user", async () => {
  const { errorHandler } = await import("../../index.js");
  const res = fakeRes();
  res.headersSent = false;
  const err = new Error("relation \"users\" violates SECRET_KEY=abc at /srv/app/routes/auth.js:42");
  const original = console.error;
  console.error = () => {};
  try { errorHandler(err, { method: "GET", path: "/x" }, res, () => {}); } finally { console.error = original; }
  assert.equal(res.code, 500);
  const shown = JSON.stringify(res.rendered);
  assert.doesNotMatch(shown, /SECRET_KEY|relation|auth\.js|\bat \//);
  assert.match(shown, /something went wrong on our side/);
});

test("EH-02 a database that is down, suspended or out of quota gives a calm 503 'back soon' page", async () => {
  const { errorHandler, isDatabaseDown } = await import("../../index.js");
  for (const err of [{ code: "ECONNREFUSED" }, { code: "57P01" }, { code: "53300" },
    { message: "Your project has exceeded the compute time quota" }, { message: "timeout exceeded when trying to connect" }]) {
    assert.ok(isDatabaseDown(err), JSON.stringify(err));
  }
  for (const err of [{ code: "23505" }, { message: "syntax error" }, null]) assert.equal(isDatabaseDown(err), false);
  const res = fakeRes();
  const original = console.error;
  console.error = () => {};
  try { errorHandler(Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }), { method: "GET", path: "/" }, res, () => {}); } finally { console.error = original; }
  assert.equal(res.code, 503);
  assert.equal(res.headers["Retry-After"], "60");
  assert.match(JSON.stringify(res.rendered), /Back soon/);
});

test("EH-03 when the database is waking, a form's answer page never reloads itself (that would resend or 404) and says nothing was saved", async () => {
  const { errorHandler } = await import("../../index.js");
  const original = console.error;
  console.error = () => {};
  const post = fakeRes();
  const get = fakeRes();
  try {
    errorHandler(Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }), { method: "POST", path: "/recipes/x/comments" }, post, () => {});
    errorHandler(Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" }), { method: "GET", path: "/" }, get, () => {});
  } finally { console.error = original; }
  assert.equal(post.code, 503);
  assert.equal(JSON.stringify(post.rendered).includes("autoRetry"), false, "no automatic reload after a form");
  assert.match(JSON.stringify(post.rendered), /nothing was changed/);
  assert.match(JSON.stringify(get.rendered), /"autoRetry":20/, "a page view does retry by itself");
});

test("IV-01 hidden control and right-to-left override characters are removed from text; emoji joiners are kept", async () => {
  const { validateComment, validateRecipe } = await import("../../utils/validation.js");
  assert.equal(validateComment("nice‮txt.exe\u0000 dish"), "nicetxt.exe dish");
  assert.equal(validateComment("family 👨‍👩‍👧 dinner\nline two"), "family 👨‍👩‍👧 dinner\nline two");
  const r = validateRecipe({ title: "Ca⁦ke⁩", description: "Ten words of description here.", ingredients: "1 egg", steps: "Mix.", prep_time: "1", cook_time: "1", servings: "1" });
  assert.equal(r.title, "Cake");
});

// ------------------------------------------------------------ database wake-up

test("WK-01 a database that is waking up is retried (1 s, then 3 s), but a query that reached the database is never repeated", async () => {
  const { withConnectRetry, isConnectFailure } = await import("../../db/pool.js");
  const waits = [];
  const sleep = async ms => { waits.push(ms); };
  let calls = 0;
  const wakes = await withConnectRetry(async () => {
    calls += 1;
    if (calls < 3) throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
    return "ok";
  }, { sleep });
  assert.equal(wakes, "ok");
  assert.deepEqual(waits, [1000, 3000]);

  calls = 0;
  await assert.rejects(withConnectRetry(async () => { calls += 1; throw new Error("timeout exceeded when trying to connect"); }, { sleep }), /timeout exceeded/);
  assert.equal(calls, 3, "gives up after two retries");

  for (const err of [Object.assign(new Error("duplicate key"), { code: "23505" }),
    Object.assign(new Error("Connection terminated unexpectedly"), { code: "ECONNRESET", sqlSent: true })]) {
    calls = 0;
    await assert.rejects(withConnectRetry(async () => { calls += 1; throw err; }, { sleep }));
    assert.equal(calls, 1, `not retried: ${err.message}`);
    assert.equal(isConnectFailure(err), false);
  }
});

// ------------------------------------------------------------ documentation stays true

test("DC-01 every limit has a written reason, and docs/limits.md and the test catalogue match the code", async () => {
  const { execFileSync } = await import("node:child_process");
  for (const script of ["scripts/limits-doc.js", "scripts/test-catalogue.js"]) {
    assert.doesNotThrow(() => execFileSync(process.execPath, [script, "--check"], { stdio: "pipe" }), `${script} --check`);
  }
});
