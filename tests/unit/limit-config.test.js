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
  assert.deepEqual([...SWITCH_KEYS].sort(), ["commentsOpen", "previewOpen", "searchOpen", "signupsOpen", "uploadsOpen"]);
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
  assert.equal(free.maxImageKb, 90, "about 20 photos fit in an account's 2 MB, and each view is cheap against Render's 5 GB a month");
  assert.ok(ADMIN_EDITABLE.includes("maxUserImageMb") && ADMIN_EDITABLE.includes("maxTotalImageMb"));
  assert.equal(clampLimit("maxTotalImageMb", 1), resolveLimits({}).defs.maxTotalImageMb.min, "can't be set so low that uploads silently stop");
});

// The free-tier values are the strict ones. Other tests read limits from the
// config, so they would still pass if someone loosened a value; this test
// pins ceilings so that loosening a limit is a visible, deliberate change
// (edit the number here in the same commit and say why).
const FREE_TIER_CEILINGS = {
  dailyRecipes: 5,
  dailyComments: 20,
  maxRecipesPerUser: 20,
  maxCommentsPerUser: 300,
  hourlyRecipes: 2,
  hourlyRecipeEdits: 10,
  hourlyComments: 10,
  dailyPhotoSaves: 12,
  maxSavedRecipes: 200,
  hourlySaves: 30,
  dailySaves: 100,
  activityRowsPerUser: 300,
  maxOpenReports: 5,
  maxFollowing: 200,
  maxBlocked: 100,
  dailyRecipeEdits: 20,
  dailyDeletionToggles: 3,
  rateGlobalPerMin: 60,
  rateAssetsPerMin: 200,
  ratePhotosPerMin: 60,
  rateLoginPer15Min: 8,
  rateCodePer15Min: 8,
  rateSignupPerHour: 3,
  rateSignupPerDay: 5,
  rateSignupSiteHour: 10,
  rateSignupSiteDay: 60,
  rateResetPerHour: 5,
  rateWritePer10Min: 20,
  rateSearchPerMin: 10,
  rateSearchSitePerMin: 30,
  rateUploadPerHour: 6,
  captchaMinutes: 30,
  rateCspReportPerMin: 20,
  cspRowsPerHour: 50,
  accountEmailsPerHour: 3,
  accountEmailsPerDay: 6,
  loginCodesPerDay: 10,
  triesPerCode: 5,
  stepUpMaxWrong: 5,
  failedLoginsSiteHour: 300,
  anonymousSessionMin: 60,
  maxSessionsPerUser: 10,
  maxFailedLogins: 5,
  maxFailedCodes: 8,
  maxCodeStreak: 30,
  maxImageKb: 90,
  maxThumbKb: 12,
  maxUserImageMb: 2,
  // Raised from 400 on purpose: 200 full accounts take 400 MB, and 50 MB is
  // left for everyone else (still under half the room before growth pauses, LC-21).
  maxTotalImageMb: 450,
  maxExtraImages: 3,
  maxConcurrentUploads: 2,
  photoCacheMb: 64,
  photoDbMbPerDay: 120,
  photoDbMbPerAddressDay: 15,
  anonPagesPerDay: 3000,
  anonPagesPerAddressDay: 150,
  anonAwakeMinutesPerDay: 240,
  hashConcurrency: 1,
  hashQueueMax: 6,
  maxBrowsePage: 50,
  // Mailjet free sends 200 a day (Brevo's 300 before 5 Dec 2026).
  emailDailyBudget: 150,
  emailReserve: 60,
  outMbPerDay: 150,
  outMbPerAddressDay: 25,
  outSignedOutPct: 40,
  previewPagesPerHour: 10,
  previewPagesPerDay: 20,
  previewPhotosPerHour: 80,
  previewSearchesPerHour: 5,
  previewMbPerDay: 2,
  memberPagesPerMin: 60,
  memberPagesPerHour: 120,
  memberPagesPerDay: 400,
  memberPhotosPerHour: 400,
  memberSearchesPerHour: 20,
  memberMbPerDay: 4,
  dbAwakeMinutesPerDay: 720,
  dbWarnPct: 80,
  dbFullPct: 90,
  orphanImageHours: 2,
  unconfirmedDays: 2,
  closedReportDays: 90,
  closedRequestDays: 90,
  deletionGraceDays: 30,
  counterKeepDays: 3,
};

test("LC-20 no abuse-related free-tier limit is looser than its pinned ceiling", () => {
  const free = resolveLimits({ DEPLOY_PROFILE: "free-tier" }).values;
  for (const [key, ceiling] of Object.entries(FREE_TIER_CEILINGS)) {
    assert.ok(key in free, `${key} still exists`);
    assert.ok(free[key] <= ceiling, `${key} is ${free[key]}, ceiling ${ceiling}`);
  }
});

// The provider allowances checked against the providers' pages on 4 Dec 2026.
// If a provider changes them, change these numbers and this test says which
// limits no longer fit.
const FREE_PLANS = {
  renderOutboundMbPerMonth: 5 * 1024,  // Render Hobby workspace
  neonCuHoursPerMonth: 100,            // Neon Free, per project
  neonComputeCu: 0.25,                 // fixed smallest size (set min = max = 0.25 CU)
  neonEgressMbPerMonth: 5 * 1024,      // Neon Free, per project
  neonStorageMb: 1024,                 // Neon Free, per project
  mailjetEmailsPerDay: 200,            // Mailjet Free (in use since 5 Dec 2026)
};

test("LC-27 the browser check on sign-up, sign-in and reset is at least this strong (a bigger number is stricter)", () => {
  const free = resolveLimits({ DEPLOY_PROFILE: "free-tier" }).values;
  assert.ok(free.captchaMaxNumber >= 500_000, `captchaMaxNumber is ${free.captchaMaxNumber}`);
  assert.equal(resolveLimits({ LIMIT_CAPTCHA_MAX_NUMBER: "1" }).values.captchaMaxNumber, 10_000, "can't be set below the floor");
});

test("LC-21 the free-tier limits keep a 31-day month inside every free plan, so no provider can suspend the site mid-month", () => {
  const L = resolveLimits({ DEPLOY_PROFILE: "free-tier" }).values;
  const month = 31;
  assert.ok(L.outMbPerDay * month < FREE_PLANS.renderOutboundMbPerMonth,
    `outbound: ${L.outMbPerDay * month} MB a month must stay under ${FREE_PLANS.renderOutboundMbPerMonth}`);
  const cuHours = (L.dbAwakeMinutesPerDay / 60) * FREE_PLANS.neonComputeCu * month;
  assert.ok(cuHours < FREE_PLANS.neonCuHoursPerMonth, `database time: ${cuHours} CU-hours a month must stay under ${FREE_PLANS.neonCuHoursPerMonth}`);
  assert.ok(L.anonAwakeMinutesPerDay <= L.dbAwakeMinutesPerDay, "signed-out visitors' share is part of the whole day's database time");
  assert.ok(L.photoDbMbPerDay * month < FREE_PLANS.neonEgressMbPerMonth * 0.8, "photo reads leave 20% of Neon's transfer for pages");
  assert.ok(L.maxTotalImageMb < FREE_PLANS.neonStorageMb * L.dbFullPct / 100 * 0.5, "photos can use at most half the room before growth pauses");
  assert.ok(L.dbSizeMb <= FREE_PLANS.neonStorageMb, "the size guard measures against the real plan size");
  assert.ok(L.emailDailyBudget < FREE_PLANS.mailjetEmailsPerDay, "emails stop before Mailjet's daily cap");
  for (const key of ["outMbPerDay", "dbAwakeMinutesPerDay"]) {
    assert.equal(resolveLimits({}).defs[key].admin, false, `${key} can't be raised from a (possibly hijacked) admin session`);
  }
});

test("LC-22 the free-tier limits let 200 completely full accounts fit the free 1 GB database, with room left for everything else", async () => {
  const { TEXT_LIMITS } = await import("../../utils/validation.js");
  const L = resolveLimits({ DEPLOY_PROFILE: "free-tier" }).values;
  const MB = 1024 * 1024;
  const OVERHEAD = 1.3;                 // row headers and index entries on top of the text itself
  const smallRowsMb = 0.25;             // follows, blocks, trusted browsers, sessions, activity rows
  const fullAccountMb = L.maxUserImageMb
    + (L.maxRecipesPerUser * TEXT_LIMITS.recipeBytes * OVERHEAD) / MB
    + (L.maxCommentsPerUser * TEXT_LIMITS.commentBytes * OVERHEAD) / MB
    + smallRowsMb;
  const systemMb = 120;                 // audit log, settings, counters, indexes, free space
  const usableMb = FREE_PLANS.neonStorageMb * L.dbFullPct / 100;
  assert.ok(200 * L.maxUserImageMb <= L.maxTotalImageMb, `200 full photo allowances (${200 * L.maxUserImageMb} MB) fit the site's photo cap (${L.maxTotalImageMb} MB)`);
  assert.ok(200 * fullAccountMb + systemMb < usableMb, `200 full accounts (${Math.round(200 * fullAccountMb)} MB) + ${systemMb} MB fit before growth pauses (${usableMb} MB)`);
  assert.ok(L.maxRecipesPerUser * (L.maxImageKb + L.maxThumbKb) / 1024 <= L.maxUserImageMb * 1.1, "one photo per recipe, for every recipe, roughly fits the photo allowance");
});

test("LC-23 every limit an admin can change is in exactly one Settings section, and every section has a title and says what it affects", async () => {
  const { ADMIN_SECTIONS } = await import("../../utils/limitConfig.js");
  const listed = ADMIN_SECTIONS.flatMap(s => s.keys);
  assert.deepEqual([...listed].sort(), [...ADMIN_EDITABLE].sort(), "no admin limit is missing from a section, and no section lists a limit admins can't change");
  assert.equal(new Set(listed).size, listed.length, "no limit appears in two sections");
  for (const s of ADMIN_SECTIONS) {
    assert.ok(s.id && s.title && s.affects && s.keys.length, s.id);
  }
  assert.equal(new Set(ADMIN_SECTIONS.map(s => s.id)).size, ADMIN_SECTIONS.length, "section ids are unique (they are page anchors)");
});

test("LC-24 the browsing allowances fit the free data budget: signed-out visitors are held well below members, and nobody alone can use a large part of the day", () => {
  const L = resolveLimits({ DEPLOY_PROFILE: "free-tier" }).values;
  // A signed-out address's whole day stays a small slice of the signed-out share.
  const signedOutShareMb = L.outMbPerDay * L.outSignedOutPct / 100;
  assert.ok(L.previewStopMbPerDay > L.previewMbPerDay, "the hard stop comes after the photo placeholders");
  assert.ok(L.previewStopMbPerDay * 10 <= signedOutShareMb, `ten stopped signed-out addresses (${L.previewStopMbPerDay * 10} MB) fit the signed-out share (${signedOutShareMb} MB)`);
  assert.ok(L.previewOtherPagesPerHour <= L.previewOtherPagesPerDay && L.previewOtherPagesPerDay * 4 <= L.memberPagesPerDay, "other pages for signed-out visitors stay small");
  assert.ok(L.previewMbPerDay * 10 <= signedOutShareMb, `ten maxed-out signed-out addresses (${L.previewMbPerDay * 10} MB) fit the signed-out share (${signedOutShareMb} MB)`);
  assert.ok(L.memberMbPerDay * 10 <= L.outMbPerDay * L.budgetMembersPct / 100, "ten maxed-out members fit before the admins-only stage");
  assert.ok(L.previewMbPerDay < L.memberMbPerDay && L.memberMbPerDay <= L.outMbPerAddressDay, "signed-out < member <= one whole address (several members can share a network)");
  // Signed-out allowances are far below members'.
  for (const [preview, member] of [["previewPagesPerHour", "memberPagesPerHour"], ["previewPagesPerDay", "memberPagesPerDay"],
    ["previewPhotosPerHour", "memberPhotosPerHour"], ["previewSearchesPerHour", "memberSearchesPerHour"]]) {
    assert.ok(L[preview] * 4 <= L[member], `${preview} (${L[preview]}) is at most a quarter of ${member} (${L[member]})`);
  }
  // The preview is enough to judge the site (a browse page has 12 thumbnails), never enough to scrape it.
  assert.ok(L.previewPhotosPerHour >= L.recipesPerPage * 5, "photos for at least 5 browse pages an hour");
  assert.ok(L.previewPagesPerDay <= L.anonPagesPerAddressDay, "the preview is stricter than the older per-address database ceiling");
  assert.ok(L.memberPagesPerHour <= L.memberPagesPerMin * 60 && L.memberPagesPerDay <= L.memberPagesPerHour * 24, "each window is tighter than the one below it");
  for (const key of ["memberPagesPerMin", "usageNoticePct"]) {
    assert.equal(resolveLimits({}).defs[key].admin, false, `${key} is set on the server only`);
  }
});
