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
  dailyComments:       { free: 20,  std: 100,  min: 5,  max: 100,  admin: true,  text: "Comments per account per 24 hours" },
  maxRecipesPerUser:   { free: 20,  std: 200,  min: 5,  max: 200,  admin: true,  text: "Recipes one account can own in total" },
  maxCommentsPerUser:  { free: 300, std: 2000, min: 20, max: 5000, admin: true,  text: "Comments one account can keep in total (delete an old one to post more)" },
  hourlyRecipes:       { free: 2,   std: 10,   min: 1,  max: 20,   admin: true,  text: "New recipes per account per hour" },
  hourlyRecipeEdits:   { free: 10,  std: 50,   min: 2,  max: 100,  admin: true,  text: "Recipe edits per account per hour" },
  hourlyComments:      { free: 10,  std: 60,   min: 2,  max: 100,  admin: true,  text: "Comments per account per hour" },
  maxSavedRecipes:     { free: 200, std: 1000, min: 20, max: 2000, admin: true,  text: "Recipes one account can keep in its saved list (remove one to save more)" },
  hourlySaves:         { free: 30,  std: 100,  min: 5,  max: 500,  admin: true,  text: "Recipes saved to your list per account per hour" },
  dailySaves:          { free: 100, std: 500,  min: 10, max: 2000, admin: true,  text: "Recipes saved to your list per account per 24 hours" },
  activityRowsPerUser: { free: 300, std: 1000, min: 100, max: 5000, admin: false, text: "Recipe and comment events kept per account for My activity (older ones are removed; security events are kept separately)" },
  dailyPhotoSaves:     { free: 12,  std: 60,   min: 3,  max: 200,  admin: true,  text: "Recipe saves with photos (new or edited) per account per 24 hours" },
  trustedBrowserDays:  { free: 14, std: 14,   min: 0,  max: 14,   admin: true,  text: "Days a member can trust a browser to skip the sign-in code (0 turns the feature off)" },
  maxOpenReports:      { free: 5,  std: 20,   min: 3,  max: 20,   admin: false, text: "Unreviewed reports one account can have open" },
  maxFollowing:        { free: 200, std: 1000, min: 20, max: 1000, admin: true,  text: "People one account can follow" },
  maxBlocked:          { free: 100, std: 1000, min: 20, max: 2000, admin: false, text: "People one account can block" },
  dailyRecipeEdits:    { free: 20,  std: 100,  min: 5,  max: 200,  admin: true,  text: "Recipe edits per account per 24 hours" },
  dailyDeletionToggles:{ free: 3,   std: 5,    min: 1,  max: 10,   admin: false, text: "Account-deletion requests or cancellations per account per 24 hours" },
  commentCooldownSec:  { free: 15,  std: 5,    min: 2,  max: 120,  admin: true,  text: "Seconds between two comments by one account" },
  // ---- Rate limits: [max actions per window], windows are fixed in code ----
  rateGlobalPerMin:    { free: 60, std: 300,  min: 60, max: 600,  admin: false, text: "Requests per minute per address (whole site)" },
  rateAssetsPerMin:    { free: 200, std: 600,  min: 100, max: 1200, admin: false, text: "CSS/JS/logo/photo requests per minute per address" },
  ratePhotosPerMin:    { free: 60,  std: 120,  min: 20, max: 600,  admin: false, text: "Photo requests per minute per address" },
  rateLoginPer15Min:   { free: 8,  std: 20,   min: 5,  max: 30,   admin: false, text: "Sign-in attempts per 15 minutes per address" },
  rateCodePer15Min:    { free: 8,  std: 20,   min: 5,  max: 30,   admin: false, text: "Code-entry/resend attempts per 15 minutes per address" },
  rateSignupPerHour:   { free: 3,   std: 10,   min: 1,  max: 10,   admin: false, text: "Sign-ups per hour per address" },
  rateSignupPerDay:    { free: 5,   std: 20,   min: 1,  max: 50,   admin: false, text: "Sign-ups per day per address" },
  rateSignupSiteHour:  { free: 10,  std: 60,   min: 5,  max: 120,  admin: true,  text: "Sign-ups per hour for the WHOLE site" },
  signupMinSeconds:    { free: 2,   std: 2,    min: 1,  max: 30,   admin: false, text: "Seconds a sign-up form must have been open before it is accepted (a script posts it at once)" },
  rateSignupSiteDay:   { free: 60,  std: 300,  min: 10, max: 1000, admin: true,  text: "Sign-ups per day for the WHOLE site (each one costs an email)" },
  rateResetPerHour:    { free: 5,   std: 10,   min: 2,  max: 10,   admin: false, text: "Password-reset requests per hour per address" },
  rateWritePer10Min:   { free: 20,  std: 60,   min: 10, max: 60,   admin: true,  text: "Posts/follows/reports etc. per 10 minutes per account" },
  rateSearchPerMin:    { free: 10,  std: 60,   min: 5,  max: 60,   admin: true,  text: "Searches per minute per address" },
  rateSearchSitePerMin:{ free: 30,  std: 300,  min: 20, max: 1000, admin: true,  text: "Searches per minute for the WHOLE site" },
  rateUploadPerHour:   { free: 6,   std: 30,   min: 3,  max: 30,   admin: true,  text: "Recipe form saves with photos (new or edited) per hour per account" },
  captchaMaxNumber:    { free: 500000, std: 500000, min: 10000, max: 5000000, admin: false, text: "Browser check strength on sign-up, sign-in and forgot password: the browser tries up to this many answers (about 1-3 seconds on a phone, done while the person types)" },
  captchaMinutes:      { free: 30,  std: 30,   min: 5,  max: 120,  admin: false, text: "Minutes a browser-check puzzle stays valid (each one works once)" },
  rateCspReportPerMin: { free: 20,  std: 20,   min: 5,  max: 60,   admin: false, text: "CSP violation reports per minute per address" },
  cspRowsPerHour:      { free: 50,  std: 50,   min: 10, max: 200,  admin: false, text: "CSP violation rows written per hour for the whole site" },
  // ---- Email per address / account (each one costs from the daily email budget) ----
  accountEmailsPerHour:{ free: 3,   std: 3,    min: 1,  max: 5,    admin: false, text: "Account emails (confirm, reset, 'already registered') per email address per hour" },
  accountEmailsPerDay: { free: 6,   std: 10,   min: 2,  max: 20,   admin: false, text: "Account emails per email address per day" },
  loginCodesPerDay:    { free: 10,  std: 20,   min: 3,  max: 50,   admin: false, text: "Emailed sign-in codes per account per day" },
  codeResendSec:       { free: 60,  std: 60,   min: 30, max: 300,  admin: false, text: "Seconds before another sign-in code can be sent" },
  // ---- Sign-in step lifetimes ----
  codeLifetimeMin:     { free: 5,   std: 5,    min: 2,  max: 10,   admin: false, text: "Minutes an emailed sign-in code works" },
  triesPerCode:        { free: 5,   std: 5,    min: 3,  max: 10,   admin: false, text: "Wrong tries allowed on one emailed code" },
  signInStepMin:       { free: 10,  std: 10,   min: 5,  max: 15,   admin: false, text: "Minutes allowed between the password and the code step" },
  stepUpMaxWrong:      { free: 5,   std: 10,   min: 3,  max: 10,   admin: false, text: "Wrong passwords on re-entry forms per 15 minutes per account" },
  failedLoginsSiteHour:{ free: 300, std: 1000, min: 50, max: 5000, admin: false, text: "Failed sign-ins per hour (whole site) before every sign-in is slowed and admins are told" },
  // ---- Sessions (NIST SP 800-63B-4 reauthentication; OWASP session management) ----
  idleMinutesMember:   { free: 30,  std: 30,   min: 5,  max: 60,   admin: false, text: "Minutes of inactivity before a member is signed out" },
  idleMinutesAdmin:    { free: 15,  std: 15,   min: 5,  max: 30,   admin: false, text: "Minutes of inactivity before an admin is signed out" },
  absoluteHours:       { free: 8,   std: 8,    min: 1,  max: 12,   admin: false, text: "Hours before every session ends, active or not" },
  maxSessionsPerUser:  { free: 10,  std: 20,   min: 3,  max: 50,   admin: false, text: "Signed-in sessions one account can hold at once (the oldest is signed out when a new one starts)" },
  anonymousSessionMin: { free: 60,  std: 60,   min: 10, max: 120,  admin: false, text: "Minutes a signed-out visitor's form cookie, and a sign-in waiting for its code, last" },
  // ---- Sign-in protection ----
  maxFailedLogins:     { free: 5,   std: 5,    min: 3,  max: 10,   admin: false, text: "Wrong passwords before sign-in pauses" },
  lockMinutes:         { free: 15,  std: 15,   min: 5,  max: 60,   admin: false, text: "Minutes sign-in pauses after too many wrong passwords" },
  maxFailedCodes:      { free: 8,   std: 10,   min: 3,  max: 10,   admin: false, text: "Wrong 2FA codes (per account) before code entry pauses" },
  codeLockMinutes:     { free: 15,  std: 15,   min: 5,  max: 60,   admin: false, text: "Minutes code entry pauses after too many wrong codes" },
  maxCodeStreak:       { free: 30,  std: 50,   min: 10, max: 100,  admin: false, text: "Consecutive wrong codes before a 24-hour pause (NIST: at most 100)" },
  // ---- Uploads and memory ----
  maxImageKb:          { free: 90,  std: 5120, min: 50, max: 5120, admin: true, text: "Largest accepted photo, in KB (the browser shrinks photos to fit)" },
  maxThumbKb:          { free: 12,  std: 40,   min: 4,  max: 100,  admin: false, text: "Largest accepted thumbnail (the small picture on recipe cards), in KB" },
  maxUserImageMb:      { free: 2,   std: 100,  min: 1,  max: 500,  admin: true,  text: "Photos (and their thumbnails) one account can store in total, in MB" },
  maxTotalImageMb:     { free: 450, std: 2000, min: 20, max: 20000, admin: true, text: "Photos the whole site can store in the database, in MB (free database: 1 GB in all)" },
  maxExtraImages:      { free: 3,   std: 5,    min: 0,  max: 5,    admin: true,  text: "Extra photos per recipe (plus one main photo)" },
  maxConcurrentUploads:{ free: 2,   std: 4,    min: 1,  max: 4,    admin: false, text: "Uploads being read at the same time" },
  // ---- Photo serving (Neon free: 5 GB transfer a month; every photo read from the database counts) ----
  photoCacheMb:        { free: 64,  std: 128,  min: 0,  max: 512,  admin: false, text: "Recently viewed photos kept in memory, in MB (served without the database)" },
  photoDbMbPerDay:     { free: 120, std: 2000, min: 10, max: 100000, admin: true, text: "Photo data read from the database per day for the whole site, in MB" },
  photoDbMbPerAddressDay: { free: 15, std: 100, min: 2, max: 2000, admin: false, text: "Photo data read from the database per day for one address, in MB" },
  // ---- Bots and signed-out traffic (Neon free: 100 compute-hours a month; the database stays awake ~5 min after each query) ----
  pageCacheSec:        { free: 900, std: 900,  min: 0,  max: 3600, admin: false, text: "Seconds a signed-out visitor's page (home, browse, one recipe) is reused from memory (0 = off)" },
  pageCacheEntries:    { free: 150, std: 500,  min: 20, max: 2000, admin: false, text: "Pages kept in the signed-out page cache" },
  anonPagesPerDay:     { free: 3000, std: 30000, min: 200, max: 200000, admin: true, text: "Signed-out page views built from the database per day for the WHOLE site (cached pages are free)" },
  anonPagesPerAddressDay: { free: 150, std: 1000, min: 20, max: 5000, admin: true, text: "Signed-out page views built from the database per day for ONE address (stops one visitor using the whole site budget)" },
  anonAwakeMinutesPerDay: { free: 240, std: 1440, min: 30, max: 1440, admin: true, text: "Minutes of each day (in 5-minute slots) signed-out visitors may keep the database awake" },
  // ---- Browsing allowances (utils/visitors.js). Signed-out visitors are counted by
  // address and get a short preview, then a page asking them to sign in or create
  // a free account. Members are counted by account. Pages are home, browse,
  // search, a recipe and a profile. Sign-in, sign-up, password reset, about and
  // the legal pages stay reachable after the preview (people need them to sign
  // up), but have their own smaller count, and every signed-out address has a
  // hard daily data stop covering everything it is sent.
  previewPagesPerHour:  { free: 10,  std: 60,   min: 5,  max: 60,   admin: true,  text: "Pages a signed-out address may view per hour (then 'create a free account')" },
  previewPagesPerDay:   { free: 20,  std: 200,  min: 10, max: 300,  admin: true,  text: "Pages a signed-out address may view per 24 hours" },
  previewPhotosPerHour: { free: 80,  std: 600,  min: 30, max: 600,  admin: true,  text: "Photos sent to a signed-out address per hour (a browse page has 12 thumbnails; then placeholders)" },
  previewSearchesPerHour:{ free: 5,  std: 60,   min: 3,  max: 60,   admin: true,  text: "Searches a signed-out address may run per hour" },
  previewMbPerDay:      { free: 2,   std: 25,   min: 1,  max: 25,   admin: true,  text: "Data sent to a signed-out address per day, in MB (then photos become placeholders)" },
  previewOtherPagesPerHour: { free: 20, std: 60, min: 10, max: 300, admin: true, text: "Other pages (sign-up, password reset, about, privacy, terms, not-found) a signed-out address may open per hour; sign-in itself is not counted" },
  previewOtherPagesPerDay:  { free: 40, std: 200, min: 20, max: 1000, admin: true, text: "The same per 24 hours" },
  previewStopMbPerDay:  { free: 5,   std: 50,   min: 2,  max: 100,  admin: true,  text: "Everything sent to a signed-out address per day, in MB (pages, sign-in, styles, scripts, photos, refusals): past this the address gets nothing until midnight UTC" },
  memberPagesPerMin:    { free: 20,  std: 120,  min: 20, max: 300,  admin: false, text: "Pages one member may open per minute" },
  memberPagesPerHour:   { free: 120, std: 1000, min: 60, max: 3000, admin: true,  text: "Pages one member may open per hour (admins are not limited)" },
  memberPagesPerDay:    { free: 400,  std: 5000, min: 200, max: 10000, admin: true, text: "Pages one member may open per 24 hours (admins are not limited)" },
  memberPhotosPerHour:  { free: 400, std: 3000, min: 100, max: 5000, admin: true,  text: "Photos sent to one member per hour (then placeholders)" },
  memberSearchesPerHour:{ free: 20,  std: 300,  min: 10, max: 600,  admin: true,  text: "Searches one member may run per hour" },
  memberMbPerDay:       { free: 4,   std: 100,  min: 2,  max: 100,  admin: true,  text: "Data sent to one member per day, in MB (then photos become placeholders)" },
  newAccountDays:       { free: 7,   std: 7,    min: 1,  max: 30,   admin: true,  text: "Days an account counts as new (new accounts get smaller allowances and share a daily data cap)" },
  newAccountPct:        { free: 50,  std: 100,  min: 25, max: 100,  admin: true,  text: "Browsing allowances of a new account as a % of an established member's (pages, photos, searches, data)" },
  outNewMembersPct:     { free: 20,  std: 100,  min: 5,  max: 100,  admin: true,  text: "Share of the day's data (%) that all new accounts together may use, before new accounts rest until midnight" },
  usageNoticePct:       { free: 80,  std: 80,   min: 50, max: 95,   admin: false, text: "Share of a browsing allowance (%) after which a small notice says how much is left" },
  // ---- Hosting quotas (graceful pause instead of the host suspending the site for the month) ----
  outMbPerDay:         { free: 150, std: 30000, min: 20, max: 100000, admin: false, text: "Data the site sends to visitors per day, whole site, in MB (Render Hobby: 5 GB a month)" },
  outMbPerAddressDay:  { free: 25,  std: 1000, min: 2,  max: 5000, admin: true,  text: "Data the site sends to one address per day, in MB (then its photos become placeholders; at twice this the address is paused)" },
  outSignedOutPct:     { free: 40,  std: 100,  min: 20, max: 100,  admin: false, text: "Share of the daily data budget signed-out visitors may use (the rest is kept for members), %" },
  renderResetDay:      { free: 1,   std: 1,    min: 1,  max: 28,   admin: true,  text: "Day of the month Render's data allowance resets (see its usage page)" },
  neonResetDay:        { free: 1,   std: 1,    min: 1,  max: 28,   admin: true,  text: "Day of the month Neon's compute and data allowances reset (see its usage page)" },
  carryMode:           { free: 1,   std: 1,    min: 0,  max: 3,    admin: true,  text: "Carry-over of unused monthly allowance: 0 = off (same share every day), 1 = weekly spread, 2 = pot (any later day may draw on it), 3 = each week's leftover spread over the rest of the month" },
  carryMaxDays:        { free: 3,   std: 3,    min: 1,  max: 7,    admin: true,  text: "Most daily shares of a monthly allowance one day may use (unused days carry over up to this)" },
  carrySpreadDays:     { free: 7,   std: 7,    min: 1,  max: 7,    admin: true,  text: "Weekly spread: last week's leftover is shared equally over this many days of the next week" },
  budgetWarnPct:       { free: 70,  std: 70,   min: 50, max: 90,   admin: false, text: "Share of a day's data or database time (%) at which admins are emailed" },
  budgetMembersPct:    { free: 90,  std: 90,   min: 70, max: 95,   admin: false, text: "Share of a day's data or database time (%) after which only admins can use the site" },
  dbAwakeMinutesPerDay:{ free: 720, std: 1440, min: 60, max: 1440, admin: false,  text: "Minutes a day anything may keep the database awake (Neon free: 100 CU-hours a month)" },
  dbSizeMb:            { free: 1024, std: 10240, min: 256, max: 100000, admin: false, text: "Database size the host plan allows, in MB" },
  dbWarnPct:           { free: 80,  std: 80,   min: 50, max: 95,   admin: false, text: "Database fullness (%) at which admins are emailed" },
  dbFullPct:           { free: 90,  std: 90,   min: 60, max: 98,   admin: false, text: "Database fullness (%) at which new sign-ups, recipes, photos and comments pause" },
  // ---- CPU / database protection ----
  hashConcurrency:     { free: 1,   std: 4,    min: 1,  max: 4,    admin: false, text: "Password hashes computed at the same time (0.1 CPU: one at a time)" },
  hashQueueMax:        { free: 6,   std: 40,   min: 2,  max: 100,  admin: false, text: "Hashes allowed to wait before the site answers 'busy'" },
  maxBrowsePage:       { free: 50,  std: 200,  min: 5,  max: 1000, admin: false, text: "Deepest results page that can be requested (every paged list)" },
  // ---- Page sizes ----
  recipesPerPage:      { free: 12, std: 12, min: 6, max: 48, admin: false, text: "Recipes shown on one page of browse, search and profile lists" },
  commentsPerPage:     { free: 50, std: 50, min: 10, max: 100, admin: false, text: "Comments shown on one page of a recipe" },
  adminRowsPerPage:    { free: 25, std: 25, min: 10, max: 100, admin: false, text: "Members shown on one page of the admin member list" },
  reportsPerPage:      { free: 25, std: 25, min: 10, max: 100, admin: false, text: "Reports shown on one page of the admin report queue" },
  auditRowsPerPage:    { free: 50, std: 50, min: 10, max: 200, admin: false, text: "Rows shown on one page of the admin audit log" },
  dbPoolMax:           { free: 5,   std: 10,   min: 2,  max: 20,   admin: false, text: "Database connections the app keeps open" },
  // ---- Email budget (the provider's daily cap is the real limit; Mailjet free: 200 a day) ----
  emailDailyBudget:    { free: 150, std: 400,  min: 20, max: 5000, admin: false, text: "Emails the app will send per day (keep below the provider's cap)" },
  emailReserve:        { free: 60,  std: 60,   min: 0,  max: 1000, admin: false, text: "Part of the budget kept for sign-in codes and security mail" },
  // ---- Housekeeping (garbage collection; strict on the free tier) ----
  orphanImageHours:    { free: 2,   std: 24,   min: 1,  max: 72,   admin: false, text: "Hours before a photo not attached to any recipe is deleted" },
  unconfirmedDays:     { free: 2,   std: 7,    min: 2,  max: 30,   admin: false, text: "Days before a sign-up whose email was never confirmed is deleted (links last 24 hours)" },
  closedReportDays:    { free: 90,  std: 365,  min: 30, max: 730,  admin: false, text: "Days a dismissed or actioned report is kept" },
  closedRequestDays:   { free: 90,  std: 365,  min: 30, max: 730,  admin: false, text: "Days a decided or expired two-admin request is kept" },
  deletionGraceDays:   { free: 30,  std: 30,   min: 7,  max: 30,   admin: false, text: "Days after a member asks for deletion before the account is erased automatically (UK GDPR: within a month)" },
  counterKeepDays:     { free: 3,   std: 7,    min: 2,  max: 30,   admin: false, text: "Days daily counters are kept" },
  auditKeepDays:       { free: 30,  std: 90,   min: 30, max: 365,  admin: false, text: "Days ordinary audit-log rows are kept (database floor: 30)" },
  auditKeepFlaggedDays:{ free: 120, std: 365,  min: 90, max: 730,  admin: false, text: "Days flagged audit-log rows are kept (database floor: 90)" },
  // ---- Audit log (stops failed or blocked requests filling the database) ----
  auditAnonPerMin:     { free: 30,  std: 60,   min: 5,  max: 600,  admin: false, text: "Audit rows per minute from one signed-out address" },
  auditAnonPerHour:    { free: 500, std: 2000, min: 100, max: 20000, admin: false, text: "Audit rows per hour from signed-out visitors (whole site)" },
  flagAlertCount:      { free: 25,  std: 25,   min: 5,  max: 500,  admin: false, text: "Flagged events in 10 minutes that trigger an admin email" },
  // ---- Housekeeping (run on real requests, so an idle database can sleep) ----
  healthCheckCacheSec: { free: 300, std: 5,    min: 5,  max: 900,  admin: false, text: "Seconds the /healthz database check is reused" },
  settingsRefreshSec:  { free: 60,  std: 60,   min: 10, max: 600,  admin: false, text: "Seconds before admin-changed settings are re-read (on the next request)" },
  maintenanceMin:      { free: 60,  std: 60,   min: 10, max: 1440, admin: false, text: "Minutes between housekeeping runs (on the next request)" },
  // ---- Request size and timeouts ----
  formKb:              { free: 100, std: 100,  min: 20, max: 500,  admin: false, text: "Largest ordinary form, in KB" },
  headersTimeoutSec:   { free: 20,  std: 20,   min: 5,  max: 60,   admin: false, text: "Seconds a client has to send its request headers (Slowloris)" },
  requestTimeoutSec:   { free: 60,  std: 60,   min: 10, max: 300,  admin: false, text: "Seconds a client has to send a whole request" },
};

// Kill switches an administrator can flip on the Settings page (1 = on).
// They are the "graceful degradation" tools for an attack or a full database.
const SWITCHES = {
  signupsOpen:  { text: "New sign-ups accepted" },
  uploadsOpen:  { text: "New recipes and photo uploads accepted" },
  commentsOpen: { text: "New comments accepted" },
  searchOpen:   { text: "Search accepted" },
  previewOpen:  { text: "Signed-out visitors may browse (turn off to make the whole site sign-in only)" },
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

// How the admin Settings page groups the limits it lets admins change, so
// related limits sit together and each section says what it affects. Every
// admin-editable limit is in exactly one section (test LC-23).
export const ADMIN_SECTIONS = [
  { id: "recipes", title: "Recipes", affects: "Members creating and editing recipes.",
    keys: ["maxRecipesPerUser", "hourlyRecipes", "dailyRecipes", "hourlyRecipeEdits", "dailyRecipeEdits"] },
  { id: "photos", title: "Photos", affects: "Uploading photos, how much each account and the whole site may store, and how much photo data the database may send a day.",
    keys: ["maxImageKb", "maxExtraImages", "maxUserImageMb", "maxTotalImageMb", "rateUploadPerHour", "dailyPhotoSaves", "photoDbMbPerDay"] },
  { id: "comments", title: "Comments", affects: "Members posting comments.",
    keys: ["maxCommentsPerUser", "hourlyComments", "dailyComments", "commentCooldownSec"] },
  { id: "saved", title: "Saved recipes and following", affects: "Members saving recipes, following other cooks, and other quick actions.",
    keys: ["maxSavedRecipes", "hourlySaves", "dailySaves", "maxFollowing", "rateWritePer10Min"] },
  { id: "search", title: "Search", affects: "Everyone searching, per address and for the whole site.",
    keys: ["rateSearchPerMin", "rateSearchSitePerMin"] },
  { id: "signups", title: "Sign-ups and sign-in", affects: "New accounts for the whole site (each costs an email) and how long a member may skip the sign-in code on a trusted browser. Login attempts and lock-outs are not here: they are set on the server only.",
    keys: ["rateSignupSiteHour", "rateSignupSiteDay", "trustedBrowserDays"] },
  { id: "visitors", title: "Signed-out visitors and data per address", affects: "People browsing without signing in (their free preview), and how much data one address may use in a day.",
    keys: ["previewPagesPerHour", "previewPagesPerDay", "previewPhotosPerHour", "previewSearchesPerHour", "previewMbPerDay",
      "previewOtherPagesPerHour", "previewOtherPagesPerDay", "previewStopMbPerDay",
      "anonPagesPerDay", "anonPagesPerAddressDay", "anonAwakeMinutesPerDay", "outMbPerAddressDay"] },
  { id: "browsing", title: "Members browsing", affects: "How many pages, photos, searches and how much data one signed-in member may use. Admins are not limited by the hourly and daily page counts.",
    keys: ["memberPagesPerHour", "memberPagesPerDay", "memberPhotosPerHour", "memberSearchesPerHour", "memberMbPerDay",
      "newAccountDays", "newAccountPct", "outNewMembersPct"] },
  { id: "carry", title: "Monthly free plans: carry-over", affects: "How unused data and database time from quiet days is passed on to later days. Set the reset days to match the Render and Neon usage pages.",
    keys: ["renderResetDay", "neonResetDay", "carryMode", "carryMaxDays", "carrySpreadDays"] },
];
export const SWITCH_KEYS = Object.keys(SWITCHES);
export const limitDefinition = key => DEFS[key];
export const switchDefinition = key => SWITCHES[key];
export const clampLimit = (key, value) => (DEFS[key] ? clamp(DEFS[key], value) : null);
export const limitEnvName = toEnvName;
