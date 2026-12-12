// Writes docs/limits.md from utils/limitConfig.js, with the reason for each
// value, so the document can never drift from the code. Run: npm run limits-doc
// A limit without a reason here makes the script fail: every limit must be justified.
import fs from "node:fs";
import { resolveLimits } from "../utils/limitConfig.js";

const free = resolveLimits({ DEPLOY_PROFILE: "free-tier" });
const std = resolveLimits({ DEPLOY_PROFILE: "standard" }).values;

// Bases: NIST SP 800-63B-4 (authentication), OWASP ASVS 5 and API Security
// Top 10 2023 (API4 resource consumption, API6 business flows), NCSC
// (password and denial-of-service guidance), and the free-tier allowances:
// Neon 1 GB storage / 100 CU-hours / 5 GB transfer a month, Mailjet 200 emails a
// day, Render 512 MB RAM / 0.1 CPU / 5 GB outbound data a month (Hobby).
const WHY = {
  dailyRecipes: "A keen cook posts one or two a day; 5 stops one account flooding the site (API6). Each recipe can carry 4 photos of database storage.",
  dailyComments: "20 comments a day is far above normal use but stops comment spam (API6).",
  maxRecipesPerUser: "20 recipes, each with a photo and thumbnail (about 100 KB), fill one account's 2 MB photo allowance. Sized so 200 full accounts fit the free database (see Per-account storage).",
  maxCommentsPerUser: "300 comments of up to 1 KB is at most about 0.4 MB per account with indexes; deleting an old comment makes room, so the database can't grow without end.",
  maxSavedRecipes: "200 saved recipes is about 12 KB per account; a full list means removing one to save another, so the list can't grow without end.",
  hourlySaves: "Saving is cheap, but a script saving and removing in a loop writes to the database; 30 an hour is plenty for a person.",
  dailySaves: "Caps the same over a day.",
  activityRowsPerUser: "My activity reads your own recipe and comment events from the audit log; keeping the newest 300 per account (about 0.1 MB) stops a busy account growing the log. Sign-in and security events are kept separately under the audit log's own floors (30 days, 120 flagged).",
  hourlyRecipes: "A burst of new recipes is spread over the day, so one account can't post its whole daily allowance (and its photo data) in minutes.",
  hourlyRecipeEdits: "Stops scripted rewriting: editing a recipe costs database writes and, with photos, upload data.",
  hourlyComments: "Spreads comments out (with the 15-second gap) so a thread can't be flooded in one go.",
  dailyPhotoSaves: "Each save with photos sends up to about 400 KB (4 photos); 12 a day stops churning photos (upload, delete, upload) from using the data allowance.",
  maxOpenReports: "Stops one account burying admins in reports (admin workload is the scarce resource).",
  maxFollowing: "Caps feed query cost and follow-spam.",
  maxBlocked: "Blocks are cheap rows, but without a cap one account could add thousands a day.",
  dailyRecipeEdits: "Edits can replace photos; 20 a day allows real editing but not photo churn.",
  dailyDeletionToggles: "Each request notifies admins; 3 a day allows changing one's mind.",
  commentCooldownSec: "Slows floods without bothering a person typing replies.",
  rateGlobalPerMin: "A page view is one request (assets are counted separately); 60 a minute is one page a second, beyond reading speed (API4).",
  rateAssetsPerMin: "CSS/JS are cached for a day; this bounds Render bandwidth from one address.",
  ratePhotosPerMin: "A browse page shows 12 photos, so 5 pages a minute stays usable; each uncached photo is a Neon read.",
  rateLoginPer15Min: "Slows password guessing from one address (NCSC, OWASP ASVS 6.3); per-account lock-outs cover distributed guessing.",
  rateCodePer15Min: "Slows 2FA code guessing from one address; per-code and per-account limits also apply.",
  rateSignupPerHour: "Each sign-up costs an email and a password hash on a 0.1 CPU server.",
  rateSignupPerDay: "Stops one address creating a stock of accounts slowly.",
  rateSignupSiteHour: "Each sign-up costs one of ~90 ordinary emails a day (Mailjet 200, app budget 150, 60 reserved for sign-in codes).",
  signupMinSeconds: "A person needs a couple of seconds to fill in the sign-up form; a script posting it instantly is refused. Kept low so password managers still work.",
  rateSignupSiteDay: "Keeps sign-ups inside the daily email budget so sign-in codes always get through.",
  rateResetPerHour: "Reset emails cost the budget and can be used to flood an inbox.",
  rateWritePer10Min: "Follows, comments, reports and deletes: 2 a minute is plenty for a person (API6).",
  rateSearchPerMin: "Each search scans every recipe (no index yet) and uses database compute hours.",
  rateSearchSitePerMin: "Caps total search cost so a distributed bot can't use the month's compute.",
  rateUploadPerHour: "Each save can carry 4 photos (4 MB) that are parsed in memory.",
  captchaMaxNumber: "Each sign-up, sign-in or reset attempt costs the sender this much hashing before the server does any expensive work; a person never notices (solved while they type).",
  captchaMinutes: "Long enough to fill in a form; short enough that solved puzzles can't be stockpiled.",
  rateCspReportPerMin: "Browsers can send bursts of reports; they need no sign-in, so the limit is low.",
  cspRowsPerHour: "Stops CSP reports filling the audit log.",
  accountEmailsPerHour: "Stops the sign-up and reset forms being used to flood someone's inbox.",
  accountEmailsPerDay: "Same, over a day.",
  loginCodesPerDay: "Email codes cost the budget; frequent users should use an app or trusted browser.",
  codeResendSec: "One new code a minute: long enough to stop floods, short enough if mail is slow.",
  codeLifetimeMin: "NIST SP 800-63B-4 recommends short-lived out-of-band codes; 5 minutes allows slow email.",
  triesPerCode: "A 6-digit code with 5 tries gives a 1 in 200,000 chance per code.",
  signInStepMin: "Time allowed between password and code before starting again.",
  stepUpMaxWrong: "Password re-entry forms are only reached by a signed-in session, so 5 wrong guesses means a stolen session is guessing.",
  failedLoginsSiteHour: "Credential stuffing from many addresses slips under per-address limits; above 300 an hour sign-in is slowed and admins are told.",
  idleMinutesMember: "OWASP session guidance: 15-30 minutes idle for low-risk apps.",
  idleMinutesAdmin: "Admins can do more, so a shorter idle limit (OWASP: high-value sessions 2-5 / 15 minutes).",
  absoluteHours: "NIST SP 800-63B-4 reauthentication: a session ends after a working day even if active.",
  anonymousSessionMin: "Signed-out sessions only hold a form token; short-lived so they don't pile up.",
  maxFailedLogins: "NCSC and NIST: throttle rather than lock permanently; 5 then a pause.",
  lockMinutes: "Long enough to stop guessing, short enough not to lock the owner out for long.",
  maxFailedCodes: "Per-account code failures across sessions and addresses.",
  codeLockMinutes: "As for passwords.",
  maxCodeStreak: "NIST SP 800-63B-4 allows at most 100 consecutive failures; 30 then a 24-hour pause.",
  maxImageKb: "The browser shrinks photos to 1000 px and just under 90 KB before upload, so about 20 fit in an account's 2 MB and each view is cheap against Render's 5 GB a month.",
  maxThumbKb: "Recipe cards load a 360 px thumbnail of about 10 KB instead of the photo, so a page of 12 cards costs about 120 KB instead of about 1 MB.",
  maxUserImageMb: "2 MB per account (photos and thumbnails): 200 full accounts use 400 MB of the 450 MB photo cap.",
  maxTotalImageMb: "450 MB holds 200 full accounts' photos plus 50 MB for everyone else, and stays under half of the room before the database pauses growth (90% of 1 GB).",
  maxExtraImages: "1 main + 3 extra photos per recipe.",
  maxConcurrentUploads: "Uploads are parsed in memory; 2 at once keeps peak memory a few MB on 512 MB RAM.",
  photoCacheMb: "Popular photos are read from Neon once, not once per visitor (transfer budget).",
  photoDbMbPerDay: "Neon free allows 5 GB transfer a month (about 166 MB a day); 120 MB for photos leaves room for pages.",
  photoDbMbPerAddressDay: "One address can't use the whole day's photo budget.",
  pageCacheSec: "15 minutes is longer than Neon's 5-minute idle time, so a bot re-reading one page can't keep the database awake; any signed-in change empties the cache at once, so content is never stale for readers.",
  pageCacheEntries: "150 pages is about 5 MB, small next to Render's 512 MB, and enough for every page a small site has; the cache key is validated, so a bot can't add more.",
  anonPagesPerDay: "3,000 uncached signed-out views a day is about 60 MB of Neon transfer (inside the ~166 MB a day) and far above real use for a portfolio site; the rest get a calm 'busy today' page.",
  trustedBrowserDays: "NIST SP 800-63B-4 allows remembering a second factor on a browser for a limited time. 14 days is the longest allowed; an admin can lower it, or set 0 to switch the feature off for everyone. Lowering it applies at once to browsers already trusted, and 0 makes every sign-in need a code. Members only; admins never get it.",
  anonPagesPerAddressDay: "One address can use at most 5% of the site's daily budget, so a single bot or person cannot make the page unavailable for everyone else (API4, API6). 150 pages is far above real browsing; the address then gets a friendly 'taking a break' page until midnight UTC.",
  anonAwakeMinutesPerDay: "4 hours a day is 30% of Neon's ~400 awake hours a month, leaving the rest for members, sign-in, photos and admin; counts 5-minute slots, which is what compute hours really measure.",
  hashConcurrency: "scrypt needs 32 MiB and most of a 0.1 CPU; one at a time gives the same throughput with less memory.",
  hashQueueMax: "Beyond this, people are told the site is busy (503) instead of waiting minutes.",
  maxBrowsePage: "Deep OFFSET pages cost the database; 50 pages of 12 is 600 recipes.",
  recipesPerPage: "OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap.",
  commentsPerPage: "OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap.",
  adminRowsPerPage: "OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap.",
  reportsPerPage: "OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap.",
  auditRowsPerPage: "OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap.",
  dbPoolMax: "Neon free allows a limited number of connections; 5 is enough for one small server.",
  outMbPerDay: "Render Hobby includes 5 GB of outbound data a month and suspends the site for the rest of the month when it runs out (no payment method). 150 MB x 31 days = 4.65 GB, so the worst case is a paused day, never a lost month (API4).",
  outMbPerAddressDay: "A real visit is a few MB (pages, styles, photos, mostly cached by the browser); 25 MB stops one address using a sixth of the day (API4, NCSC DoS guidance).",
  outSignedOutPct: "Signed-out visitors can use 40% of the day's data; the other 60% is kept for members, so a scraping run or a burst of new visitors can't lock real members out. Only a cookie with a valid signature counts as a session.",
  dbAwakeMinutesPerDay: "Neon free: 100 CU-hours a month = 400 hours at 0.25 CU, about 12.9 hours a day. 12 hours (counted pessimistically) keeps a month under the cap, so the database is never suspended mid-month (API4).",
  dbSizeMb: "Neon free allows 1 GB per project; inserts fail once it is full.",
  dbWarnPct: "Admins get a day's notice to clear space before anything pauses.",
  dbFullPct: "Pausing growth at 90% leaves room for sessions, logs and edits, so the database never hits the hard limit mid-request.",
  orphanImageHours: "A photo not attached within 2 hours belongs to a failed or abandoned save; photos are the largest rows (UK GDPR data minimisation).",
  unconfirmedDays: "Confirmation links last 24 hours; an unconfirmed sign-up is removed a day after its last link died, so bots can't fill the users table and nobody holds an email they don't own.",
  closedReportDays: "Closed reports are kept 90 days for appeals and repeat-offender checks, then removed (UK GDPR storage limitation); the audit log keeps the decision.",
  closedRequestDays: "Decided two-admin requests are kept 90 days; the audit log keeps the record after that.",
  deletionGraceDays: "UK GDPR Article 12(3)/17: erasure without undue delay and within one month; 30 days lets a member change their mind and admins act first. Admins are never removed automatically.",
  counterKeepDays: "Only today's counters are used; 3 days kept for checking a spike, then removed. The monthly budgets' rows (data, database time, photo reads) are kept 40 days for carry-over.",
  emailDailyBudget: "Mailjet free sends 200 a day (Brevo 300): 150 keeps a margin for retries and mail sent outside the app. Set LIMIT_EMAIL_DAILY_BUDGET for another provider.",
  previewPagesPerHour: "A signed-out visitor can look round (a few browse pages and recipes) but can't read the site page by page; after 10 an hour they are asked to create a free account (OWASP API6, automated threats OAT-011 scraping).",
  previewPagesPerDay: "Caps a whole day of signed-out browsing from one address at two hours' worth, so a slow scraper gets at most 20 pages a day.",
  previewPhotosPerHour: "A browse page has 12 thumbnails: 80 covers six browse pages an hour (more than the 10-page preview needs), while stopping photo-only scraping. Revalidations (304) are free.",
  previewSearchesPerHour: "Searching scans every recipe; signed-out visitors get a few tries, members get six times more.",
  previewOtherPagesPerHour: "A person who used the preview still needs sign-up, the terms, the privacy notice and password reset, a handful of times; a script looping over them is stopped after this.",
  previewOtherPagesPerDay: "Twice the hourly count: enough for a few attempts at signing up in a day.",
  previewStopMbPerDay: "A hard ceiling on everything one signed-out address can cost in a day (about 2.5 times the preview's own data), so a script can't use the signed-out share through pages that aren't counted as preview (sign-in, styles, refusals). Twelve such addresses are needed to use the signed-out share.",
  previewMbPerDay: "About 20 pages with thumbnails and a few full photos; ten such addresses use 20 of the 60 MB signed-out share.",
  memberPagesPerMin: "One page every three seconds, for a whole minute, is already quick clicking; stops a script with a stolen or throwaway account (API4).",
  memberPagesPerHour: "Two pages a minute for a whole hour: a long, steady reading session. More than that is a script. Admins are exempt.",
  memberPagesPerDay: "About three hours of non-stop browsing; a heavy evening of real use fits, daily scraping from one account does not. Admins are exempt.",
  memberPhotosPerHour: "About thirty browse pages of fresh thumbnails an hour (browsers keep ones they have seen); then placeholders, pages still work.",
  memberSearchesPerHour: "A search every three minutes for a whole hour, on top of the per-minute limits.",
  memberMbPerDay: "About four first-time visits, or a heavy day of returning ones (a typical member uses about 1 MB); about 33 members at this cap fill the members' share, so one account can't use the day (API4).",
  maxSessionsPerUser: "Each sign-in is a database row for up to 8 hours; 10 covers phone, laptop and a few browsers, and stops a script with stolen credentials filling the session table (OWASP ASVS 7.4, API4).",
  newAccountDays: "Accounts made in bulk by a script are the usual way to multiply allowances, so a new account is treated as new for a week.",
  newAccountPct: "While an account is new it gets only this share of a member's page, photo, search and data allowances, so many new accounts add little load.",
  outNewMembersPct: "All new accounts together can use only this share of the day's data, so a flood of new accounts cannot starve established members.",
  usageNoticePct: "People are told how much is left before they reach a limit, not only when they hit it.",
  renderResetDay: "Carry-over must restart on the day Render resets your monthly data, or saved-up days could overlap Render's next month. Copy it from Render's usage page.",
  neonResetDay: "As above for Neon's compute hours and data transfer. Copy it from the Neon project's usage page.",
  carryMaxDays: "Unused days of a monthly allowance carry over, but one day may use at most this many daily shares, so a bad day can't spend a week's savings.",
  carryMode: "Lets the owner choose how saved-up allowance is used: spread over the next week (the default), a pot any day can draw on (best for one planned busy day), spread over the rest of the month (smoothest), or off.",
  carrySpreadDays: "How many days of the next week share last week's leftover: 7 spreads it evenly, fewer front-loads it.",
  budgetWarnPct: "Admins hear about a busy day while there is still room to act (switch features off, find the cause).",
  budgetMembersPct: "The last part of each day is kept for admins, so they can always sign in and see what happened; it is inside the safe daily figure, so it can't push a month over.",
  emailReserve: "60 kept for sign-in codes and security mail so bots can't stop people signing in.",
  auditKeepDays: "UK GDPR storage limitation: keep ordinary logs no longer than needed (database floor 30 days).",
  auditKeepFlaggedDays: "Flagged security events kept longer for investigations (database floor 90 days).",
  auditAnonPerMin: "Failed or blocked requests from one address can't fill the 1 GB database with log rows.",
  auditAnonPerHour: "Same for many addresses; the excess is counted in one summary row an hour.",
  flagAlertCount: "Many flagged events in 10 minutes usually means an attack; admins are emailed at most hourly.",
  healthCheckCacheSec: "The host's health checks reuse one database check, so they can't keep the database awake.",
  settingsRefreshSec: "Admin changes apply within a minute, read on real requests only.",
  maintenanceMin: "Hourly clean-up of expired data (data minimisation), run on a real visit.",
  formKb: "Ordinary forms are short text; larger bodies are refused before parsing.",
  headersTimeoutSec: "Slowloris protection: a client must send its headers promptly.",
  requestTimeoutSec: "A whole request must arrive within a minute.",
};

const missing = Object.keys(free.defs).filter(key => !WHY[key]);
if (missing.length) {
  console.error(`No justification for: ${missing.join(", ")}`);
  process.exit(1);
}

const v = free.values;
const { TEXT_LIMITS: TL } = await import("../utils/validation.js");
const fullMb = Math.round((v.maxUserImageMb + (v.maxRecipesPerUser * TL.recipeBytes * 1.3 + v.maxCommentsPerUser * TL.commentBytes * 1.3) / 1048576 + 0.25) * 100) / 100;
const rows = Object.entries(free.defs).map(([key, def]) =>
  `| \`${key}\` | ${def.text} | **${free.values[key]}** | ${std[key]} | ${def.min}-${def.max} | ${def.admin ? "yes" : "no"} | ${WHY[key]} |`);

const doc = `# Limits and why they are set where they are

Generated from \`utils/limitConfig.js\` by \`npm run limits-doc\`: don't edit by hand.

Every limit has a strict **free-tier** value (the default, used in production by
\`render.yaml\`), a **standard** value for paid hosting, and an allowed range.
Any value can be overridden with an environment variable \`LIMIT_<NAME>\`
(for example \`LIMIT_DAILY_RECIPES=3\`), and the ones marked *admin* can also be
changed on the admin Settings page. Whatever the source, a value is forced into
its range, so a typo or a hijacked admin session can't switch a protection off.
Security-critical limits (sign-in, lock-outs, hashing, sessions) are never
admin-editable.

Bases: NIST SP 800-63B-4, OWASP ASVS 5, OWASP API Security Top 10 2023 (API4
unrestricted resource consumption, API6 sensitive business flows), NCSC
guidance, and the free allowances: Neon 1 GB storage, 100 CU-hours and 5 GB
transfer a month; Mailjet 200 emails a day; Render 512 MB RAM and 0.1 CPU.

When a person reaches a limit they are told plainly and calmly what happened and
when they can try again (a \`Retry-After\` header and a short message, keeping what
they typed where possible). Sign-in and code limits keep the generic failure
message, so they don't help an attacker.

| Name | What it limits | Free tier | Standard | Range | Admin | Why |
|---|---|---|---|---|---|---|
${rows.join("\n")}

## Per-account storage (200 full accounts)

Each account has lifetime maximums, so one person can't fill the free 1 GB
database: to add more, they delete something old. People see their use on the
recipe and comment forms and in the message after every save or delete.

| What | Most per account | Most per account in bytes |
|---|---|---|
| Recipes | ${v.maxRecipesPerUser} | text at most ${TL.recipeBytes / 1000} KB each (title ${TL.title}, description ${TL.description}, ${TL.ingredients} ingredients of ${TL.ingredientChars}, ${TL.steps} steps of ${TL.stepChars} characters) |
| Photos and thumbnails | ${v.maxUserImageMb} MB | each photo up to ${v.maxImageKb} KB, each thumbnail up to ${v.maxThumbKb} KB, 1 main + ${v.maxExtraImages} extra per recipe |
| Comments | ${v.maxCommentsPerUser} | ${TL.commentChars} characters and ${TL.commentBytes} bytes each |
| Following / blocked | ${v.maxFollowing} / ${v.maxBlocked} | a few bytes each |

A completely full account is about ${fullMb} MB with indexes, so 200 of them
take about ${Math.round(fullMb * 200)} MB of the ${Math.round(1024 * v.dbFullPct / 100)} MB the database
may grow to before posting pauses (test LC-22). Photos for 200 full accounts
use ${200 * v.maxUserImageMb} MB of the ${v.maxTotalImageMb} MB photo cap.

## Daily budgets from the free plans

Each provider's monthly allowance is split into a safe daily share (about 7-10%
spare, so a busy day can't tip the month over). Admins see today's use of each
one on the admin dashboard.

| Free plan | Monthly | Daily share used by the app | Carries over? |
|---|---|---|---|
| Render data out | 5 GB | ${v.outMbPerDay} MB (\`outMbPerDay\`) | Yes |
| Neon compute | 100 CU-hours (400 h at 0.25 CU) | ${v.dbAwakeMinutesPerDay / 60} hours (\`dbAwakeMinutesPerDay\`) | Yes |
| Neon data transfer | 5 GB | ${v.photoDbMbPerDay} MB of photo reads (\`photoDbMbPerDay\`) | Yes |
| Neon storage | 1 GB in total | warn at ${v.dbWarnPct}%, pause growth at ${v.dbFullPct}% | Not daily |
| Email provider (Mailjet) | 200 a day | ${v.emailDailyBudget} (\`emailDailyBudget\`) | No: the cap is daily |
| Render running time | 750 hours | always on fits (744 h) | Nothing to limit |

**Carry-over (monthly plans only).** Chosen on the admin Settings page
(\`carryMode\`):

- **Weekly spread (1, default):** within a week, what a day doesn't use moves to
  the next day. At the end of a week, the leftover is shared equally over the
  first ${v.carrySpreadDays} days of the next week (\`carrySpreadDays\`). Once it is
  used, days go back to the plain daily share. A day that overshoots is paid
  back by the next days.
- **Pot (2):** everything unused so far this period can be drawn on by any
  later day.
- **Rest of the month (3):** as weekly spread, but each week's leftover is
  shared equally over every day left until the provider's reset, adding to what
  earlier weeks are already spreading. Smoother, with smaller boosts.
- **Off (0):** every day gets the plain daily share.

In every mode one day may use at most ${v.carryMaxDays} daily shares
(\`carryMaxDays\`), and a period can never pass daily share x its days. Weeks
count from each provider's reset day (\`renderResetDay\`, \`neonResetDay\`, set
on the admin Settings page); anything left at the reset is dropped. Daily limits
such as emails, sign-ups and sign-in codes are never carried over.

Example (Render, 150 MB a day, weekly spread): Monday uses 50 MB, so Tuesday may
use 250 MB. Week 1 uses 600 of its 1,050 MB, so each day of week 2 gets
150 + 450/7 = about 214 MB; once week 2 has used that, week 3 is back to 150 MB.

**Stages of each day's data and database time:**

| Used today | What happens |
|---|---|
| ${v.budgetWarnPct}% | Admins are emailed (once a day) |
| ${v.outSignedOutPct}% of data | Signed-out visitors are refused (sign-in stays open) |
| ${v.budgetMembersPct}% | Only admins can use the site; members see "Resting until midnight" |
| 100% | Everything that needs the budget pauses until midnight UTC |
`;

const target = new URL("../docs/limits.md", import.meta.url);
if (process.argv.includes("--check")) {
  const current = fs.existsSync(target) ? fs.readFileSync(target, "utf8").replace(/\r\n/g, "\n") : "";
  if (current !== doc) {
    console.error("docs/limits.md is out of date: run npm run limits-doc");
    process.exit(1);
  }
  console.log("docs/limits.md is up to date.");
} else {
  fs.writeFileSync(target, doc);
  console.log(`docs/limits.md written (${rows.length} limits).`);
}
