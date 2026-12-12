# Limits and why they are set where they are

Generated from `utils/limitConfig.js` by `npm run limits-doc`: don't edit by hand.

Every limit has a strict **free-tier** value (the default, used in production by
`render.yaml`), a **standard** value for paid hosting, and an allowed range.
Any value can be overridden with an environment variable `LIMIT_<NAME>`
(for example `LIMIT_DAILY_RECIPES=3`), and the ones marked *admin* can also be
changed on the admin Settings page. Whatever the source, a value is forced into
its range, so a typo or a hijacked admin session can't switch a protection off.
Security-critical limits (sign-in, lock-outs, hashing, sessions) are never
admin-editable.

Bases: NIST SP 800-63B-4, OWASP ASVS 5, OWASP API Security Top 10 2023 (API4
unrestricted resource consumption, API6 sensitive business flows), NCSC
guidance, and the free allowances: Neon 1 GB storage, 100 CU-hours and 5 GB
transfer a month; Mailjet 200 emails a day; Render 512 MB RAM and 0.1 CPU.

When a person reaches a limit they are told plainly and calmly what happened and
when they can try again (a `Retry-After` header and a short message, keeping what
they typed where possible). Sign-in and code limits keep the generic failure
message, so they don't help an attacker.

| Name | What it limits | Free tier | Standard | Range | Admin | Why |
|---|---|---|---|---|---|---|
| `dailyRecipes` | New recipes per account per 24 hours | **5** | 20 | 1-20 | yes | A keen cook posts one or two a day; 5 stops one account flooding the site (API6). Each recipe can carry 4 photos of database storage. |
| `dailyComments` | Comments per account per 24 hours | **20** | 100 | 5-100 | yes | 20 comments a day is far above normal use but stops comment spam (API6). |
| `maxRecipesPerUser` | Recipes one account can own in total | **20** | 200 | 5-200 | yes | 20 recipes, each with a photo and thumbnail (about 100 KB), fill one account's 2 MB photo allowance. Sized so 200 full accounts fit the free database (see Per-account storage). |
| `maxCommentsPerUser` | Comments one account can keep in total (delete an old one to post more) | **300** | 2000 | 20-5000 | yes | 300 comments of up to 1 KB is at most about 0.4 MB per account with indexes; deleting an old comment makes room, so the database can't grow without end. |
| `hourlyRecipes` | New recipes per account per hour | **2** | 10 | 1-20 | yes | A burst of new recipes is spread over the day, so one account can't post its whole daily allowance (and its photo data) in minutes. |
| `hourlyRecipeEdits` | Recipe edits per account per hour | **10** | 50 | 2-100 | yes | Stops scripted rewriting: editing a recipe costs database writes and, with photos, upload data. |
| `hourlyComments` | Comments per account per hour | **10** | 60 | 2-100 | yes | Spreads comments out (with the 15-second gap) so a thread can't be flooded in one go. |
| `maxSavedRecipes` | Recipes one account can keep in its saved list (remove one to save more) | **200** | 1000 | 20-2000 | yes | 200 saved recipes is about 12 KB per account; a full list means removing one to save another, so the list can't grow without end. |
| `hourlySaves` | Recipes saved to your list per account per hour | **30** | 100 | 5-500 | yes | Saving is cheap, but a script saving and removing in a loop writes to the database; 30 an hour is plenty for a person. |
| `dailySaves` | Recipes saved to your list per account per 24 hours | **100** | 500 | 10-2000 | yes | Caps the same over a day. |
| `activityRowsPerUser` | Recipe and comment events kept per account for My activity (older ones are removed; security events are kept separately) | **300** | 1000 | 100-5000 | no | My activity reads your own recipe and comment events from the audit log; keeping the newest 300 per account (about 0.1 MB) stops a busy account growing the log. Sign-in and security events are kept separately under the audit log's own floors (30 days, 120 flagged). |
| `dailyPhotoSaves` | Recipe saves with photos (new or edited) per account per 24 hours | **12** | 60 | 3-200 | yes | Each save with photos sends up to about 400 KB (4 photos); 12 a day stops churning photos (upload, delete, upload) from using the data allowance. |
| `trustedBrowserDays` | Days a member can trust a browser to skip the sign-in code (0 turns the feature off) | **14** | 14 | 0-14 | yes | NIST SP 800-63B-4 allows remembering a second factor on a browser for a limited time. 14 days is the longest allowed; an admin can lower it, or set 0 to switch the feature off for everyone. Lowering it applies at once to browsers already trusted, and 0 makes every sign-in need a code. Members only; admins never get it. |
| `maxOpenReports` | Unreviewed reports one account can have open | **5** | 20 | 3-20 | no | Stops one account burying admins in reports (admin workload is the scarce resource). |
| `maxFollowing` | People one account can follow | **200** | 1000 | 20-1000 | yes | Caps feed query cost and follow-spam. |
| `maxBlocked` | People one account can block | **100** | 1000 | 20-2000 | no | Blocks are cheap rows, but without a cap one account could add thousands a day. |
| `dailyRecipeEdits` | Recipe edits per account per 24 hours | **20** | 100 | 5-200 | yes | Edits can replace photos; 20 a day allows real editing but not photo churn. |
| `dailyDeletionToggles` | Account-deletion requests or cancellations per account per 24 hours | **3** | 5 | 1-10 | no | Each request notifies admins; 3 a day allows changing one's mind. |
| `commentCooldownSec` | Seconds between two comments by one account | **15** | 5 | 2-120 | yes | Slows floods without bothering a person typing replies. |
| `rateGlobalPerMin` | Requests per minute per address (whole site) | **60** | 300 | 60-600 | no | A page view is one request (assets are counted separately); 60 a minute is one page a second, beyond reading speed (API4). |
| `rateAssetsPerMin` | CSS/JS/logo/photo requests per minute per address | **200** | 600 | 100-1200 | no | CSS/JS are cached for a day; this bounds Render bandwidth from one address. |
| `ratePhotosPerMin` | Photo requests per minute per address | **60** | 120 | 20-600 | no | A browse page shows 12 photos, so 5 pages a minute stays usable; each uncached photo is a Neon read. |
| `rateLoginPer15Min` | Sign-in attempts per 15 minutes per address | **8** | 20 | 5-30 | no | Slows password guessing from one address (NCSC, OWASP ASVS 6.3); per-account lock-outs cover distributed guessing. |
| `rateCodePer15Min` | Code-entry/resend attempts per 15 minutes per address | **8** | 20 | 5-30 | no | Slows 2FA code guessing from one address; per-code and per-account limits also apply. |
| `rateSignupPerHour` | Sign-ups per hour per address | **3** | 10 | 1-10 | no | Each sign-up costs an email and a password hash on a 0.1 CPU server. |
| `rateSignupPerDay` | Sign-ups per day per address | **5** | 20 | 1-50 | no | Stops one address creating a stock of accounts slowly. |
| `rateSignupSiteHour` | Sign-ups per hour for the WHOLE site | **10** | 60 | 5-120 | yes | Each sign-up costs one of ~90 ordinary emails a day (Mailjet 200, app budget 150, 60 reserved for sign-in codes). |
| `signupMinSeconds` | Seconds a sign-up form must have been open before it is accepted (a script posts it at once) | **2** | 2 | 1-30 | no | A person needs a couple of seconds to fill in the sign-up form; a script posting it instantly is refused. Kept low so password managers still work. |
| `rateSignupSiteDay` | Sign-ups per day for the WHOLE site (each one costs an email) | **60** | 300 | 10-1000 | yes | Keeps sign-ups inside the daily email budget so sign-in codes always get through. |
| `rateResetPerHour` | Password-reset requests per hour per address | **5** | 10 | 2-10 | no | Reset emails cost the budget and can be used to flood an inbox. |
| `rateWritePer10Min` | Posts/follows/reports etc. per 10 minutes per account | **20** | 60 | 10-60 | yes | Follows, comments, reports and deletes: 2 a minute is plenty for a person (API6). |
| `rateSearchPerMin` | Searches per minute per address | **10** | 60 | 5-60 | yes | Each search scans every recipe (no index yet) and uses database compute hours. |
| `rateSearchSitePerMin` | Searches per minute for the WHOLE site | **30** | 300 | 20-1000 | yes | Caps total search cost so a distributed bot can't use the month's compute. |
| `rateUploadPerHour` | Recipe form saves with photos (new or edited) per hour per account | **6** | 30 | 3-30 | yes | Each save can carry 4 photos (4 MB) that are parsed in memory. |
| `captchaMaxNumber` | Browser check strength on sign-up, sign-in and forgot password: the browser tries up to this many answers (about 1-3 seconds on a phone, done while the person types) | **500000** | 500000 | 10000-5000000 | no | Each sign-up, sign-in or reset attempt costs the sender this much hashing before the server does any expensive work; a person never notices (solved while they type). |
| `captchaMinutes` | Minutes a browser-check puzzle stays valid (each one works once) | **30** | 30 | 5-120 | no | Long enough to fill in a form; short enough that solved puzzles can't be stockpiled. |
| `rateCspReportPerMin` | CSP violation reports per minute per address | **20** | 20 | 5-60 | no | Browsers can send bursts of reports; they need no sign-in, so the limit is low. |
| `cspRowsPerHour` | CSP violation rows written per hour for the whole site | **50** | 50 | 10-200 | no | Stops CSP reports filling the audit log. |
| `accountEmailsPerHour` | Account emails (confirm, reset, 'already registered') per email address per hour | **3** | 3 | 1-5 | no | Stops the sign-up and reset forms being used to flood someone's inbox. |
| `accountEmailsPerDay` | Account emails per email address per day | **6** | 10 | 2-20 | no | Same, over a day. |
| `loginCodesPerDay` | Emailed sign-in codes per account per day | **10** | 20 | 3-50 | no | Email codes cost the budget; frequent users should use an app or trusted browser. |
| `codeResendSec` | Seconds before another sign-in code can be sent | **60** | 60 | 30-300 | no | One new code a minute: long enough to stop floods, short enough if mail is slow. |
| `codeLifetimeMin` | Minutes an emailed sign-in code works | **5** | 5 | 2-10 | no | NIST SP 800-63B-4 recommends short-lived out-of-band codes; 5 minutes allows slow email. |
| `triesPerCode` | Wrong tries allowed on one emailed code | **5** | 5 | 3-10 | no | A 6-digit code with 5 tries gives a 1 in 200,000 chance per code. |
| `signInStepMin` | Minutes allowed between the password and the code step | **10** | 10 | 5-15 | no | Time allowed between password and code before starting again. |
| `stepUpMaxWrong` | Wrong passwords on re-entry forms per 15 minutes per account | **5** | 10 | 3-10 | no | Password re-entry forms are only reached by a signed-in session, so 5 wrong guesses means a stolen session is guessing. |
| `failedLoginsSiteHour` | Failed sign-ins per hour (whole site) before every sign-in is slowed and admins are told | **300** | 1000 | 50-5000 | no | Credential stuffing from many addresses slips under per-address limits; above 300 an hour sign-in is slowed and admins are told. |
| `idleMinutesMember` | Minutes of inactivity before a member is signed out | **30** | 30 | 5-60 | no | OWASP session guidance: 15-30 minutes idle for low-risk apps. |
| `idleMinutesAdmin` | Minutes of inactivity before an admin is signed out | **15** | 15 | 5-30 | no | Admins can do more, so a shorter idle limit (OWASP: high-value sessions 2-5 / 15 minutes). |
| `absoluteHours` | Hours before every session ends, active or not | **8** | 8 | 1-12 | no | NIST SP 800-63B-4 reauthentication: a session ends after a working day even if active. |
| `maxSessionsPerUser` | Signed-in sessions one account can hold at once (the oldest is signed out when a new one starts) | **10** | 20 | 3-50 | no | Each sign-in is a database row for up to 8 hours; 10 covers phone, laptop and a few browsers, and stops a script with stolen credentials filling the session table (OWASP ASVS 7.4, API4). |
| `anonymousSessionMin` | Minutes a signed-out visitor's form cookie, and a sign-in waiting for its code, last | **60** | 60 | 10-120 | no | Signed-out sessions only hold a form token; short-lived so they don't pile up. |
| `maxFailedLogins` | Wrong passwords before sign-in pauses | **5** | 5 | 3-10 | no | NCSC and NIST: throttle rather than lock permanently; 5 then a pause. |
| `lockMinutes` | Minutes sign-in pauses after too many wrong passwords | **15** | 15 | 5-60 | no | Long enough to stop guessing, short enough not to lock the owner out for long. |
| `maxFailedCodes` | Wrong 2FA codes (per account) before code entry pauses | **8** | 10 | 3-10 | no | Per-account code failures across sessions and addresses. |
| `codeLockMinutes` | Minutes code entry pauses after too many wrong codes | **15** | 15 | 5-60 | no | As for passwords. |
| `maxCodeStreak` | Consecutive wrong codes before a 24-hour pause (NIST: at most 100) | **30** | 50 | 10-100 | no | NIST SP 800-63B-4 allows at most 100 consecutive failures; 30 then a 24-hour pause. |
| `maxImageKb` | Largest accepted photo, in KB (the browser shrinks photos to fit) | **90** | 5120 | 50-5120 | yes | The browser shrinks photos to 1000 px and just under 90 KB before upload, so about 20 fit in an account's 2 MB and each view is cheap against Render's 5 GB a month. |
| `maxThumbKb` | Largest accepted thumbnail (the small picture on recipe cards), in KB | **12** | 40 | 4-100 | no | Recipe cards load a 360 px thumbnail of about 10 KB instead of the photo, so a page of 12 cards costs about 120 KB instead of about 1 MB. |
| `maxUserImageMb` | Photos (and their thumbnails) one account can store in total, in MB | **2** | 100 | 1-500 | yes | 2 MB per account (photos and thumbnails): 200 full accounts use 400 MB of the 450 MB photo cap. |
| `maxTotalImageMb` | Photos the whole site can store in the database, in MB (free database: 1 GB in all) | **450** | 2000 | 20-20000 | yes | 450 MB holds 200 full accounts' photos plus 50 MB for everyone else, and stays under half of the room before the database pauses growth (90% of 1 GB). |
| `maxExtraImages` | Extra photos per recipe (plus one main photo) | **3** | 5 | 0-5 | yes | 1 main + 3 extra photos per recipe. |
| `maxConcurrentUploads` | Uploads being read at the same time | **2** | 4 | 1-4 | no | Uploads are parsed in memory; 2 at once keeps peak memory a few MB on 512 MB RAM. |
| `photoCacheMb` | Recently viewed photos kept in memory, in MB (served without the database) | **64** | 128 | 0-512 | no | Popular photos are read from Neon once, not once per visitor (transfer budget). |
| `photoDbMbPerDay` | Photo data read from the database per day for the whole site, in MB | **120** | 2000 | 10-100000 | yes | Neon free allows 5 GB transfer a month (about 166 MB a day); 120 MB for photos leaves room for pages. |
| `photoDbMbPerAddressDay` | Photo data read from the database per day for one address, in MB | **15** | 100 | 2-2000 | no | One address can't use the whole day's photo budget. |
| `pageCacheSec` | Seconds a signed-out visitor's page (home, browse, one recipe) is reused from memory (0 = off) | **900** | 900 | 0-3600 | no | 15 minutes is longer than Neon's 5-minute idle time, so a bot re-reading one page can't keep the database awake; any signed-in change empties the cache at once, so content is never stale for readers. |
| `pageCacheEntries` | Pages kept in the signed-out page cache | **150** | 500 | 20-2000 | no | 150 pages is about 5 MB, small next to Render's 512 MB, and enough for every page a small site has; the cache key is validated, so a bot can't add more. |
| `anonPagesPerDay` | Signed-out page views built from the database per day for the WHOLE site (cached pages are free) | **3000** | 30000 | 200-200000 | yes | 3,000 uncached signed-out views a day is about 60 MB of Neon transfer (inside the ~166 MB a day) and far above real use for a portfolio site; the rest get a calm 'busy today' page. |
| `anonPagesPerAddressDay` | Signed-out page views built from the database per day for ONE address (stops one visitor using the whole site budget) | **150** | 1000 | 20-5000 | yes | One address can use at most 5% of the site's daily budget, so a single bot or person cannot make the page unavailable for everyone else (API4, API6). 150 pages is far above real browsing; the address then gets a friendly 'taking a break' page until midnight UTC. |
| `anonAwakeMinutesPerDay` | Minutes of each day (in 5-minute slots) signed-out visitors may keep the database awake | **240** | 1440 | 30-1440 | yes | 4 hours a day is 30% of Neon's ~400 awake hours a month, leaving the rest for members, sign-in, photos and admin; counts 5-minute slots, which is what compute hours really measure. |
| `previewPagesPerHour` | Pages a signed-out address may view per hour (then 'create a free account') | **10** | 60 | 5-60 | yes | A signed-out visitor can look round (a few browse pages and recipes) but can't read the site page by page; after 10 an hour they are asked to create a free account (OWASP API6, automated threats OAT-011 scraping). |
| `previewPagesPerDay` | Pages a signed-out address may view per 24 hours | **20** | 200 | 10-300 | yes | Caps a whole day of signed-out browsing from one address at two hours' worth, so a slow scraper gets at most 20 pages a day. |
| `previewPhotosPerHour` | Photos sent to a signed-out address per hour (a browse page has 12 thumbnails; then placeholders) | **80** | 600 | 30-600 | yes | A browse page has 12 thumbnails: 80 covers six browse pages an hour (more than the 10-page preview needs), while stopping photo-only scraping. Revalidations (304) are free. |
| `previewSearchesPerHour` | Searches a signed-out address may run per hour | **5** | 60 | 3-60 | yes | Searching scans every recipe; signed-out visitors get a few tries, members get six times more. |
| `previewMbPerDay` | Data sent to a signed-out address per day, in MB (then photos become placeholders) | **2** | 25 | 1-25 | yes | About 20 pages with thumbnails and a few full photos; ten such addresses use 20 of the 60 MB signed-out share. |
| `previewOtherPagesPerHour` | Other pages (sign-up, password reset, about, privacy, terms, not-found) a signed-out address may open per hour; sign-in itself is not counted | **20** | 60 | 10-300 | yes | A person who used the preview still needs sign-up, the terms, the privacy notice and password reset, a handful of times; a script looping over them is stopped after this. |
| `previewOtherPagesPerDay` | The same per 24 hours | **40** | 200 | 20-1000 | yes | Twice the hourly count: enough for a few attempts at signing up in a day. |
| `previewStopMbPerDay` | Everything sent to a signed-out address per day, in MB (pages, sign-in, styles, scripts, photos, refusals): past this the address gets nothing until midnight UTC | **5** | 50 | 2-100 | yes | A hard ceiling on everything one signed-out address can cost in a day (about 2.5 times the preview's own data), so a script can't use the signed-out share through pages that aren't counted as preview (sign-in, styles, refusals). Twelve such addresses are needed to use the signed-out share. |
| `memberPagesPerMin` | Pages one member may open per minute | **20** | 120 | 20-300 | no | One page every three seconds, for a whole minute, is already quick clicking; stops a script with a stolen or throwaway account (API4). |
| `memberPagesPerHour` | Pages one member may open per hour (admins are not limited) | **120** | 1000 | 60-3000 | yes | Two pages a minute for a whole hour: a long, steady reading session. More than that is a script. Admins are exempt. |
| `memberPagesPerDay` | Pages one member may open per 24 hours (admins are not limited) | **400** | 5000 | 200-10000 | yes | About three hours of non-stop browsing; a heavy evening of real use fits, daily scraping from one account does not. Admins are exempt. |
| `memberPhotosPerHour` | Photos sent to one member per hour (then placeholders) | **400** | 3000 | 100-5000 | yes | About thirty browse pages of fresh thumbnails an hour (browsers keep ones they have seen); then placeholders, pages still work. |
| `memberSearchesPerHour` | Searches one member may run per hour | **20** | 300 | 10-600 | yes | A search every three minutes for a whole hour, on top of the per-minute limits. |
| `memberMbPerDay` | Data sent to one member per day, in MB (then photos become placeholders) | **4** | 100 | 2-100 | yes | About four first-time visits, or a heavy day of returning ones (a typical member uses about 1 MB); about 33 members at this cap fill the members' share, so one account can't use the day (API4). |
| `newAccountDays` | Days an account counts as new (new accounts get smaller allowances and share a daily data cap) | **7** | 7 | 1-30 | yes | Accounts made in bulk by a script are the usual way to multiply allowances, so a new account is treated as new for a week. |
| `newAccountPct` | Browsing allowances of a new account as a % of an established member's (pages, photos, searches, data) | **50** | 100 | 25-100 | yes | While an account is new it gets only this share of a member's page, photo, search and data allowances, so many new accounts add little load. |
| `outNewMembersPct` | Share of the day's data (%) that all new accounts together may use, before new accounts rest until midnight | **20** | 100 | 5-100 | yes | All new accounts together can use only this share of the day's data, so a flood of new accounts cannot starve established members. |
| `usageNoticePct` | Share of a browsing allowance (%) after which a small notice says how much is left | **80** | 80 | 50-95 | no | People are told how much is left before they reach a limit, not only when they hit it. |
| `outMbPerDay` | Data the site sends to visitors per day, whole site, in MB (Render Hobby: 5 GB a month) | **150** | 30000 | 20-100000 | no | Render Hobby includes 5 GB of outbound data a month and suspends the site for the rest of the month when it runs out (no payment method). 150 MB x 31 days = 4.65 GB, so the worst case is a paused day, never a lost month (API4). |
| `outMbPerAddressDay` | Data the site sends to one address per day, in MB (then its photos become placeholders; at twice this the address is paused) | **25** | 1000 | 2-5000 | yes | A real visit is a few MB (pages, styles, photos, mostly cached by the browser); 25 MB stops one address using a sixth of the day (API4, NCSC DoS guidance). |
| `outSignedOutPct` | Share of the daily data budget signed-out visitors may use (the rest is kept for members), % | **40** | 100 | 20-100 | no | Signed-out visitors can use 40% of the day's data; the other 60% is kept for members, so a scraping run or a burst of new visitors can't lock real members out. Only a cookie with a valid signature counts as a session. |
| `renderResetDay` | Day of the month Render's data allowance resets (see its usage page) | **1** | 1 | 1-28 | yes | Carry-over must restart on the day Render resets your monthly data, or saved-up days could overlap Render's next month. Copy it from Render's usage page. |
| `neonResetDay` | Day of the month Neon's compute and data allowances reset (see its usage page) | **1** | 1 | 1-28 | yes | As above for Neon's compute hours and data transfer. Copy it from the Neon project's usage page. |
| `carryMode` | Carry-over of unused monthly allowance: 0 = off (same share every day), 1 = weekly spread, 2 = pot (any later day may draw on it), 3 = each week's leftover spread over the rest of the month | **1** | 1 | 0-3 | yes | Lets the owner choose how saved-up allowance is used: spread over the next week (the default), a pot any day can draw on (best for one planned busy day), spread over the rest of the month (smoothest), or off. |
| `carryMaxDays` | Most daily shares of a monthly allowance one day may use (unused days carry over up to this) | **3** | 3 | 1-7 | yes | Unused days of a monthly allowance carry over, but one day may use at most this many daily shares, so a bad day can't spend a week's savings. |
| `carrySpreadDays` | Weekly spread: last week's leftover is shared equally over this many days of the next week | **7** | 7 | 1-7 | yes | How many days of the next week share last week's leftover: 7 spreads it evenly, fewer front-loads it. |
| `budgetWarnPct` | Share of a day's data or database time (%) at which admins are emailed | **70** | 70 | 50-90 | no | Admins hear about a busy day while there is still room to act (switch features off, find the cause). |
| `budgetMembersPct` | Share of a day's data or database time (%) after which only admins can use the site | **90** | 90 | 70-95 | no | The last part of each day is kept for admins, so they can always sign in and see what happened; it is inside the safe daily figure, so it can't push a month over. |
| `dbAwakeMinutesPerDay` | Minutes a day anything may keep the database awake (Neon free: 100 CU-hours a month) | **720** | 1440 | 60-1440 | no | Neon free: 100 CU-hours a month = 400 hours at 0.25 CU, about 12.9 hours a day. 12 hours (counted pessimistically) keeps a month under the cap, so the database is never suspended mid-month (API4). |
| `dbSizeMb` | Database size the host plan allows, in MB | **1024** | 10240 | 256-100000 | no | Neon free allows 1 GB per project; inserts fail once it is full. |
| `dbWarnPct` | Database fullness (%) at which admins are emailed | **80** | 80 | 50-95 | no | Admins get a day's notice to clear space before anything pauses. |
| `dbFullPct` | Database fullness (%) at which new sign-ups, recipes, photos and comments pause | **90** | 90 | 60-98 | no | Pausing growth at 90% leaves room for sessions, logs and edits, so the database never hits the hard limit mid-request. |
| `hashConcurrency` | Password hashes computed at the same time (0.1 CPU: one at a time) | **1** | 4 | 1-4 | no | scrypt needs 32 MiB and most of a 0.1 CPU; one at a time gives the same throughput with less memory. |
| `hashQueueMax` | Hashes allowed to wait before the site answers 'busy' | **6** | 40 | 2-100 | no | Beyond this, people are told the site is busy (503) instead of waiting minutes. |
| `maxBrowsePage` | Deepest results page that can be requested (every paged list) | **50** | 200 | 5-1000 | no | Deep OFFSET pages cost the database; 50 pages of 12 is 600 recipes. |
| `recipesPerPage` | Recipes shown on one page of browse, search and profile lists | **12** | 12 | 6-48 | no | OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap. |
| `commentsPerPage` | Comments shown on one page of a recipe | **50** | 50 | 10-100 | no | OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap. |
| `adminRowsPerPage` | Members shown on one page of the admin member list | **25** | 25 | 10-100 | no | OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap. |
| `reportsPerPage` | Reports shown on one page of the admin report queue | **25** | 25 | 10-100 | no | OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap. |
| `auditRowsPerPage` | Rows shown on one page of the admin audit log | **50** | 50 | 10-200 | no | OWASP API4 (unrestricted resource consumption): a capped page size keeps one request cheap. |
| `dbPoolMax` | Database connections the app keeps open | **5** | 10 | 2-20 | no | Neon free allows a limited number of connections; 5 is enough for one small server. |
| `emailDailyBudget` | Emails the app will send per day (keep below the provider's cap) | **150** | 400 | 20-5000 | no | Mailjet free sends 200 a day (Brevo 300): 150 keeps a margin for retries and mail sent outside the app. Set LIMIT_EMAIL_DAILY_BUDGET for another provider. |
| `emailReserve` | Part of the budget kept for sign-in codes and security mail | **60** | 60 | 0-1000 | no | 60 kept for sign-in codes and security mail so bots can't stop people signing in. |
| `orphanImageHours` | Hours before a photo not attached to any recipe is deleted | **2** | 24 | 1-72 | no | A photo not attached within 2 hours belongs to a failed or abandoned save; photos are the largest rows (UK GDPR data minimisation). |
| `unconfirmedDays` | Days before a sign-up whose email was never confirmed is deleted (links last 24 hours) | **2** | 7 | 2-30 | no | Confirmation links last 24 hours; an unconfirmed sign-up is removed a day after its last link died, so bots can't fill the users table and nobody holds an email they don't own. |
| `closedReportDays` | Days a dismissed or actioned report is kept | **90** | 365 | 30-730 | no | Closed reports are kept 90 days for appeals and repeat-offender checks, then removed (UK GDPR storage limitation); the audit log keeps the decision. |
| `closedRequestDays` | Days a decided or expired two-admin request is kept | **90** | 365 | 30-730 | no | Decided two-admin requests are kept 90 days; the audit log keeps the record after that. |
| `deletionGraceDays` | Days after a member asks for deletion before the account is erased automatically (UK GDPR: within a month) | **30** | 30 | 7-30 | no | UK GDPR Article 12(3)/17: erasure without undue delay and within one month; 30 days lets a member change their mind and admins act first. Admins are never removed automatically. |
| `counterKeepDays` | Days daily counters are kept | **3** | 7 | 2-30 | no | Only today's counters are used; 3 days kept for checking a spike, then removed. The monthly budgets' rows (data, database time, photo reads) are kept 40 days for carry-over. |
| `auditKeepDays` | Days ordinary audit-log rows are kept (database floor: 30) | **30** | 90 | 30-365 | no | UK GDPR storage limitation: keep ordinary logs no longer than needed (database floor 30 days). |
| `auditKeepFlaggedDays` | Days flagged audit-log rows are kept (database floor: 90) | **120** | 365 | 90-730 | no | Flagged security events kept longer for investigations (database floor 90 days). |
| `auditAnonPerMin` | Audit rows per minute from one signed-out address | **30** | 60 | 5-600 | no | Failed or blocked requests from one address can't fill the 1 GB database with log rows. |
| `auditAnonPerHour` | Audit rows per hour from signed-out visitors (whole site) | **500** | 2000 | 100-20000 | no | Same for many addresses; the excess is counted in one summary row an hour. |
| `flagAlertCount` | Flagged events in 10 minutes that trigger an admin email | **25** | 25 | 5-500 | no | Many flagged events in 10 minutes usually means an attack; admins are emailed at most hourly. |
| `healthCheckCacheSec` | Seconds the /healthz database check is reused | **300** | 5 | 5-900 | no | The host's health checks reuse one database check, so they can't keep the database awake. |
| `settingsRefreshSec` | Seconds before admin-changed settings are re-read (on the next request) | **60** | 60 | 10-600 | no | Admin changes apply within a minute, read on real requests only. |
| `maintenanceMin` | Minutes between housekeeping runs (on the next request) | **60** | 60 | 10-1440 | no | Hourly clean-up of expired data (data minimisation), run on a real visit. |
| `formKb` | Largest ordinary form, in KB | **100** | 100 | 20-500 | no | Ordinary forms are short text; larger bodies are refused before parsing. |
| `headersTimeoutSec` | Seconds a client has to send its request headers (Slowloris) | **20** | 20 | 5-60 | no | Slowloris protection: a client must send its headers promptly. |
| `requestTimeoutSec` | Seconds a client has to send a whole request | **60** | 60 | 10-300 | no | A whole request must arrive within a minute. |

## Per-account storage (200 full accounts)

Each account has lifetime maximums, so one person can't fill the free 1 GB
database: to add more, they delete something old. People see their use on the
recipe and comment forms and in the message after every save or delete.

| What | Most per account | Most per account in bytes |
|---|---|---|
| Recipes | 20 | text at most 24 KB each (title 120, description 1000, 40 ingredients of 150, 25 steps of 600 characters) |
| Photos and thumbnails | 2 MB | each photo up to 90 KB, each thumbnail up to 12 KB, 1 main + 3 extra per recipe |
| Comments | 300 | 500 characters and 1000 bytes each |
| Following / blocked | 200 / 100 | a few bytes each |

A completely full account is about 3.22 MB with indexes, so 200 of them
take about 644 MB of the 922 MB the database
may grow to before posting pauses (test LC-22). Photos for 200 full accounts
use 400 MB of the 450 MB photo cap.

## Daily budgets from the free plans

Each provider's monthly allowance is split into a safe daily share (about 7-10%
spare, so a busy day can't tip the month over). Admins see today's use of each
one on the admin dashboard.

| Free plan | Monthly | Daily share used by the app | Carries over? |
|---|---|---|---|
| Render data out | 5 GB | 150 MB (`outMbPerDay`) | Yes |
| Neon compute | 100 CU-hours (400 h at 0.25 CU) | 12 hours (`dbAwakeMinutesPerDay`) | Yes |
| Neon data transfer | 5 GB | 120 MB of photo reads (`photoDbMbPerDay`) | Yes |
| Neon storage | 1 GB in total | warn at 80%, pause growth at 90% | Not daily |
| Email provider (Mailjet) | 200 a day | 150 (`emailDailyBudget`) | No: the cap is daily |
| Render running time | 750 hours | always on fits (744 h) | Nothing to limit |

**Carry-over (monthly plans only).** Chosen on the admin Settings page
(`carryMode`):

- **Weekly spread (1, default):** within a week, what a day doesn't use moves to
  the next day. At the end of a week, the leftover is shared equally over the
  first 7 days of the next week (`carrySpreadDays`). Once it is
  used, days go back to the plain daily share. A day that overshoots is paid
  back by the next days.
- **Pot (2):** everything unused so far this period can be drawn on by any
  later day.
- **Rest of the month (3):** as weekly spread, but each week's leftover is
  shared equally over every day left until the provider's reset, adding to what
  earlier weeks are already spreading. Smoother, with smaller boosts.
- **Off (0):** every day gets the plain daily share.

In every mode one day may use at most 3 daily shares
(`carryMaxDays`), and a period can never pass daily share x its days. Weeks
count from each provider's reset day (`renderResetDay`, `neonResetDay`, set
on the admin Settings page); anything left at the reset is dropped. Daily limits
such as emails, sign-ups and sign-in codes are never carried over.

Example (Render, 150 MB a day, weekly spread): Monday uses 50 MB, so Tuesday may
use 250 MB. Week 1 uses 600 of its 1,050 MB, so each day of week 2 gets
150 + 450/7 = about 214 MB; once week 2 has used that, week 3 is back to 150 MB.

**Stages of each day's data and database time:**

| Used today | What happens |
|---|---|
| 70% | Admins are emailed (once a day) |
| 40% of data | Signed-out visitors are refused (sign-in stays open) |
| 90% | Only admins can use the site; members see "Resting until midnight" |
| 100% | Everything that needs the budget pauses until midnight UTC |
