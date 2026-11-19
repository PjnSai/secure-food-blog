// Every limit and abuse control in one place.
//
// Three layers decide the value actually used:
//   1. the profile (DEPLOY_PROFILE): "free-tier" (default, strict) or "standard";
//   2. an environment override named LIMIT_<NAME> (e.g. LIMIT_DAILY_RECIPES=3);
//   3. for the items marked adminEditable, a value set by an administrator on
//      the admin Settings page (stored in site_settings).
// Whatever the source, a value is always forced into [min, max]. A mistyped
// or tampered setting therefore cannot switch a protection off or set it to
// something absurd. Security-critical items (lockouts, hashing, sessions) are
// never adminEditable, so a hijacked admin session cannot weaken them.
//
// This file has no imports, so scripts (like the capacity calculator) can
// use it without any secrets or database.

// name: [free-tier value, standard value, min, max, unit/description]
const DEFS = {
  // ---- Per-account daily and total quotas (checked in the database) ----
  dailyRecipes:        { free: 5,   std: 20,   min: 1,  max: 20,   admin: true,  text: "New recipes per account per 24 hours" },
  dailyComments:       { free: 30,  std: 100,  min: 5,  max: 100,  admin: true,  text: "Comments per account per 24 hours" },
  maxRecipesPerUser:   { free: 40,  std: 200,  min: 5,  max: 200,  admin: true,  text: "Recipes one account can own in total" },
  maxOpenReports:      { free: 10,  std: 20,   min: 3,  max: 20,   admin: false, text: "Unreviewed reports one account can have open" },
  maxFollowing:        { free: 200, std: 1000, min: 20, max: 1000, admin: true,  text: "People one account can follow" },
  commentCooldownSec:  { free: 15,  std: 5,    min: 2,  max: 120,  admin: true,  text: "Seconds between two comments by one account" },
  // ---- Rate limits: [max actions per window], windows are fixed in code ----
  rateGlobalPerMin:    { free: 200, std: 300,  min: 60, max: 600,  admin: false, text: "Requests per minute per address (whole site)" },
  rateAssetsPerMin:    { free: 400, std: 600,  min: 100, max: 1200, admin: false, text: "Image/CSS/JS requests per minute per address" },
  rateLoginPer15Min:   { free: 10,  std: 20,   min: 5,  max: 30,   admin: false, text: "Sign-in attempts per 15 minutes per address" },
  rateCodePer15Min:    { free: 10,  std: 20,   min: 5,  max: 30,   admin: false, text: "Code-entry/resend attempts per 15 minutes per address" },
  rateSignupPerHour:   { free: 3,   std: 10,   min: 1,  max: 10,   admin: false, text: "Sign-ups per hour per address" },
  rateSignupSiteHour:  { free: 20,  std: 60,   min: 5,  max: 120,  admin: true,  text: "Sign-ups per hour for the WHOLE site" },
  rateResetPerHour:    { free: 5,   std: 10,   min: 2,  max: 10,   admin: false, text: "Password-reset requests per hour per address" },
  rateWritePer10Min:   { free: 30,  std: 60,   min: 10, max: 60,   admin: true,  text: "Posts/follows/reports etc. per 10 minutes per account" },
  rateSearchPerMin:    { free: 20,  std: 60,   min: 5,  max: 60,   admin: true,  text: "Searches per minute per address" },
  rateUploadPerHour:   { free: 10,  std: 30,   min: 3,  max: 30,   admin: true,  text: "Recipe form uploads per hour per account" },
  rateNewSession10Min: { free: 20,  std: 60,   min: 5,  max: 100,  admin: false, text: "New anonymous sessions per 10 minutes per address" },
  // ---- Sign-in protection ----
  maxFailedLogins:     { free: 5,   std: 5,    min: 3,  max: 10,   admin: false, text: "Wrong passwords before sign-in pauses" },
  lockMinutes:         { free: 15,  std: 15,   min: 5,  max: 60,   admin: false, text: "Minutes sign-in pauses after too many wrong passwords" },
  maxFailedCodes:      { free: 8,   std: 10,   min: 3,  max: 10,   admin: false, text: "Wrong 2FA codes (per account) before code entry pauses" },
  codeLockMinutes:     { free: 15,  std: 15,   min: 5,  max: 60,   admin: false, text: "Minutes code entry pauses after too many wrong codes" },
  maxCodeStreak:       { free: 30,  std: 50,   min: 10, max: 100,  admin: false, text: "Consecutive wrong codes before a 24-hour pause (NIST: at most 100)" },
  // ---- Uploads and memory ----
  maxImageKb:          { free: 1024, std: 5120, min: 256, max: 5120, admin: true, text: "Largest accepted image, in KB" },
  maxUserImageMb:      { free: 20,  std: 100,  min: 1,  max: 500,  admin: true,  text: "Photos one account can store in total, in MB" },
  maxTotalImageMb:     { free: 400, std: 2000, min: 20, max: 20000, admin: true, text: "Photos the whole site can store in the database, in MB (free database: 1 GB in all)" },
  maxExtraImages:      { free: 3,   std: 5,    min: 0,  max: 5,    admin: true,  text: "Extra photos per recipe (plus one main photo)" },
  maxConcurrentUploads:{ free: 2,   std: 4,    min: 1,  max: 4,    admin: false, text: "Uploads being read at the same time" },
  // ---- CPU / database protection ----
  hashConcurrency:     { free: 2,   std: 4,    min: 1,  max: 4,    admin: false, text: "Password hashes computed at the same time" },
  hashQueueMax:        { free: 12,  std: 40,   min: 2,  max: 100,  admin: false, text: "Hashes allowed to wait before the site answers 'busy'" },
  maxBrowsePage:       { free: 50,  std: 200,  min: 5,  max: 1000, admin: false, text: "Deepest results page that can be requested" },
  dbPoolMax:           { free: 5,   std: 10,   min: 2,  max: 20,   admin: false, text: "Database connections the app keeps open" },
  // ---- Email budget (the provider's daily cap is the real limit) ----
  emailDailyBudget:    { free: 250, std: 400,  min: 20, max: 5000, admin: false, text: "Emails the app will send per day (keep below the provider's cap)" },
  emailReserve:        { free: 60,  std: 60,   min: 0,  max: 1000, admin: false, text: "Part of the budget kept for sign-in codes and security mail" },
  // ---- Housekeeping ----
  auditKeepDays:       { free: 30,  std: 90,   min: 30, max: 365,  admin: false, text: "Days ordinary audit-log rows are kept (database floor: 30)" },
  auditKeepFlaggedDays:{ free: 120, std: 365,  min: 90, max: 730,  admin: false, text: "Days flagged audit-log rows are kept (database floor: 90)" },
  healthCheckCacheSec: { free: 300, std: 5,    min: 5,  max: 900,  admin: false, text: "Seconds the /healthz database check is reused" },
  sessionPruneMin:     { free: 60,  std: 15,   min: 5,  max: 240,  admin: false, text: "Minutes between deleting expired sessions" },
};

// Kill switches an administrator can flip on the Settings page (1 = on).
// They are the "graceful degradation" tools for an attack or a full database.
const SWITCHES = {
  signupsOpen:  { text: "New sign-ups accepted" },
  uploadsOpen:  { text: "New recipes and photo uploads accepted" },
  commentsOpen: { text: "New comments accepted" },
  searchOpen:   { text: "Search accepted" },
};

export const PROFILES = ["free-tier", "standard"];

function clamp(def, value) {
  const n = Math.trunc(Number(value));
  if (!Number.isFinite(n)) return null;
  return Math.min(def.max, Math.max(def.min, n));
}

const toEnvName = key => `LIMIT_${key.replace(/[A-Z]/g, c => `_${c}`).toUpperCase()}`;

// Returns { profile, values, defs }. Unknown profiles fall back to the
// strict one (fail safe).
export function resolveLimits(env = process.env) {
  const profile = PROFILES.includes(env.DEPLOY_PROFILE) ? env.DEPLOY_PROFILE : "free-tier";
  const values = {};
  for (const [key, def] of Object.entries(DEFS)) {
    const base = profile === "standard" ? def.std : def.free;
    const override = env[toEnvName(key)];
    const chosen = override !== undefined && override !== "" ? clamp(def, override) : null;
    values[key] = chosen ?? base;
  }
  // The reserve can never exceed the budget.
  values.emailReserve = Math.min(values.emailReserve, Math.floor(values.emailDailyBudget / 2));
  return { profile, values, defs: DEFS, switches: SWITCHES };
}

export const ADMIN_EDITABLE = Object.keys(DEFS).filter(key => DEFS[key].admin);
export const SWITCH_KEYS = Object.keys(SWITCHES);
export const limitDefinition = key => DEFS[key];
export const switchDefinition = key => SWITCHES[key];
export const clampLimit = (key, value) => (DEFS[key] ? clamp(DEFS[key], value) : null);
export const limitEnvName = toEnvName;
