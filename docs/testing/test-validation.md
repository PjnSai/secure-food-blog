# Test validation (mutation testing)

Passing tests only mean something if they would **fail when the code is
wrong**. To check this, each defence and key feature was deliberately broken,
one at a time, and the tests meant to protect it were run against the broken
code. A good test fails; a test that still passes is either weak or another
independent layer is still doing the job.

Run on 17 Nov 2026 against the real app and a real PostgreSQL test database.
After each break the original code was restored and the full suite was run
again (131 of 131 passed). The abuse limits added on 18 Nov 2026 were
validated the same way (N1 to N12 below; 145 of 145 passed afterwards).

## Summary

| Result | Count |
|---|---|
| Caught: the tests failed as they should | 52 |
| Blocked by a second layer (by design) | 3 |
| Missed | 0 |

The 3 "second layer" cases are defence in depth working: the broken
check in the application code was backed up by an independent check (a
database constraint or a condition in the SQL statement), so the attack still
failed and the end-to-end test correctly kept passing. In each case the other
layer is tested on its own too:

- **M15** (app lets a requester approve their own admin request): the database
  CHECK constraint still refuses it. Test ST-31 checks the constraint directly.
- **M18** (authenticator replay check removed from the code): the database's
  conditional update still refuses the reused code. M19 removes both layers and
  is caught; the unit test "a code cannot be used twice" catches the code layer alone.
- **M39** (app lets an admin ban another admin): the SQL only updates members.
  M39b removes both layers and is caught.

## Results

| ID | What was broken | Tests run against it | Outcome | Verdict |
|---|---|---|---|---|
| M01 | CSRF token check removed | ST-18, ST-27, unit: "missing or wrong token" | 3 of 3 failed | Caught |
| M02 | Origin check removed | ST-19, unit: "Origin check" | 2 of 2 failed | Caught |
| M03 | SQL built by string concatenation in search | ST-15 | 1 of 1 failed | Caught |
| M04 | Comment output not escaped (stored XSS) | ST-16 | 1 of 1 failed | Caught |
| M05 | Search box not escaped (reflected XSS) | ST-17 | 1 of 1 failed | Caught |
| M06 | Different message for unknown email (enumeration) | ST-03 | 1 of 1 failed | Caught |
| M07 | No dummy hash for unknown emails (timing enumeration) | ST-04 | 1 of 1 failed | Caught |
| M08 | Sign-up says the email is taken (enumeration) | ST-05 | 1 of 1 failed | Caught |
| M09 | Session id not regenerated at sign-in (fixation) | ST-11 | 1 of 1 failed | Caught |
| M10 | Session cookie readable by JavaScript | ST-11 | 1 of 1 failed | Caught |
| M11 | Session not bound to the browser | ST-12 | 1 of 1 failed | Caught |
| M12 | Logout only clears the cookie, session kept | ST-13 | 1 of 1 failed | Caught |
| M13 | Recipe delete without ownership check (IDOR) | ST-21 | 1 of 1 failed | Caught |
| M14 | Admin area open to any signed-in user | ST-22 | 1 of 1 failed | Caught |
| M15 | App lets a requester approve their own admin request | ST-23 | 0 of 1 failed | Blocked by second layer (expected) |
| M16 | Upload content check removed | ST-26 | 1 of 1 failed | Caught |
| M17 | Password stored in plain text | ST-10, unit: "salted scrypt" | 2 of 2 failed | Caught |
| M18 | Authenticator replay check removed in code (database check still there) | ST-09 | 0 of 1 failed | Blocked by second layer (expected) |
| M19 | Authenticator replay check removed in code AND database | ST-09, unit: "used twice" | 2 of 2 failed | Caught |
| M20 | Account lockout removed | ST-07 | 1 of 1 failed | Caught |
| M21 | Framing allowed (clickjacking) | ST-01, unit: "framing is forbidden" | 2 of 2 failed | Caught |
| M22 | Inline scripts allowed by CSP | unit: "CSP blocks inline" | 1 of 1 failed | Caught |
| M23 | Trust cookie not tied to its account | ST-29 | 1 of 1 failed | Caught |
| M24 | Trust token not rotated on use | ST-29 | 1 of 1 failed | Caught |
| M25 | Trusted browser allowed for admins | FT-38 | 1 of 1 failed | Caught |
| M26 | Recovery code not removed after use | FT-30 | 1 of 1 failed | Caught |
| M27 | Reset link reusable | FT-06 | 1 of 1 failed | Caught |
| M28 | Password reset doesn't end other sessions | FT-06 | 1 of 1 failed | Caught |
| M29 | Open redirect after reporting | FT-16 | 1 of 1 failed | Caught |
| M30 | Recipe edit doesn't save the title | FT-07 | 1 of 1 failed | Caught |
| M31 | Ingredient search removed | FT-09 | 1 of 1 failed | Caught |
| M32 | Blocking ignored | ST-28, FT-14 | 2 of 2 failed | Caught |
| M33 | Rate limiter never blocks | unit: "allows up to the limit" | 1 of 1 failed | Caught |
| M34 | Admin idle timeout same as members | FT-33 | 1 of 1 failed | Caught |
| M35 | No HTTPS redirect in production | PT-01 | 1 of 1 failed | Caught |
| M36 | Session cookie not Secure in production | PT-03 | 1 of 1 failed | Caught |
| M37 | Any sign-in code accepted | ST-08, unit: "one-time codes are stored" | 2 of 2 failed | Caught |
| M38 | Breached-password check fails open | unit: "fails closed" | 1 of 2 failed | Caught |
| M39 | App lets an admin ban another admin (SQL condition still there) | FT-22 | 0 of 1 failed | Blocked by second layer (expected) |
| M39b | Admin can ban another admin: app check AND SQL condition removed | FT-22 | 1 of 1 failed | Caught |
| M40 | Password rules ignore the site name | FT-02, unit: "NIST SP 800-63B-4" | 2 of 2 failed | Caught |
| M41 | Uploads served without sandbox | FT-27 | 1 of 1 failed | Caught |
| M42 | Production starts without HTTPS address | PT-06 | 1 of 1 failed | Caught |

## Abuse limits (18 Nov 2026)

| # | Broken on purpose | Test | Failed | Verdict |
|---|---|---|---|---|
| N1 | Every refused request logged (not once per window) | PT-07 | 1 of 1 failed | Caught |
| N2 | Search limit removed | PT-07 | 1 of 1 failed | Caught |
| N3 | Password re-entry block ignored | ST-33 | 1 of 1 failed | Caught |
| N4 | Image size check removed (pixel flood accepted) | ST-32 | 1 of 1 failed | Caught |
| N5 | Upload memory cap removed | ST-35 | 1 of 1 failed | Caught |
| N6 | Signed-out sessions last 8 hours | ST-34 | 1 of 1 failed | Caught |
| N7 | All comments on one page | FT-41 | 1 of 1 failed | Caught |
| N8 | Daily recipe limit removed | FT-42 | 1 of 1 failed | Caught |
| N9 | Daily comment limit removed | FT-42 | 1 of 1 failed | Caught |
| N10 | Open-report limit removed | FT-42 | 1 of 1 failed | Caught |
| N11 | Admin reports on one long page | FT-43 | 1 of 1 failed | Caught |
| N12 | Rate limiter keyed by single IPv6 address | unit: "whole IPv6 /64" | 1 of 1 failed | Caught |

## Bot controls (28 November)

Each protection was removed in turn, and the tests that should notice were run.
Every change was caught by at least one test.

| # | Change made to the code | Tests that failed |
|---|---|---|
| B01 | Crawler middleware not mounted | BT-03, BT-04, BT-05 |
| B02 | `X-Robots-Tag` header removed | BT-01 |
| B03 | Page cache ignores the site cookie | BC-15, BT-08, BT-09, BT-11 |
| B04 | Any POST (not only a signed-in success) empties the cache | BC-18, BT-12, BT-15 |
| B05 | A rejected signed-in POST empties the cache | BC-18 |
| B06 | Signed-in pages stored in the shared cache | BC-14 |
| B07 | Searches cached | BC-12, BC-16, BT-10 |
| B08 | Daily ceiling counts signed-in members | BT-15 |
| B09 | Daily ceiling also covers sign-in and sign-up pages | BT-15 |
| B10 | Awake-time budget counts repeat visits in a slot, not distinct slots | BC-08 |
| B11 | Budget refusal reported to the audit log every time, not once a day | BC-07, BT-14 |
| B12 | Cache hits skip the per-address rate limit | BT-13 |
| B13 | Cache mounted after the settings and visit middleware (a hit would query the database) | BT-17 |

## Checks added in the assessment upgrade (second audit)

| ID | Protection broken | Caught by |
|---|---|---|
| N13 | Sign-up loses its site-wide daily limiter | RT-12 |
| N14 | An admin POST route loses its write limiter | RT-11 |
| N15 | Minimum password length lowered below the policy of the time (12 then; since 4 Dec the policy is 8 with a second factor on every sign-in, see N38) | FT-02, FT-29, password policy unit test |
| N16 | Deleting a member needs no admin password | FT-20 |
| N17 | Resetting a member's 2FA needs no admin password | FT-31 |
| N18 | Wrong 2FA codes not counted when turning 2FA off | ST-36 |
| N19 | No per-address cap on signed-out views | BT-21 |
| N20 | A free-tier limit loosened (global 60 to 120) | LC-20 |
| N21 | Sign-in code email states a fixed 5 minutes | ST-37 |
| N22 | Per-address table has no size cap | BC-21 |
| N23 | Sign-up drops its per-address limiter | RT-03, RT-12 |
| N24 | Trusted-browser sign-in does not check for 0 days in code | Equivalent break, not caught: the age check in the same SQL statement already refuses everything at 0 days, so the explicit check is a second layer |
| N25 | Lowering the days no longer applies to browsers already trusted | FT-47 |
| N26 | New trust still issued when the setting is 0 | FT-46 |
| N27 | Checkbox still shown when the setting is 0 | FT-46 |
| N28 | Browse page size hard-coded back to 12 instead of read from the limits | FT-48 |

## Checks added in the free-tier quota audit (4 December)

| ID | Protection broken | Caught by |
|---|---|---|
| N29 | No per-address daily data cap | QT-02 |
| N30 | No members' share of the daily data budget (signed-out visitors can use all of it) | QT-03 |
| N31 | Database-time gate removed (pages keep waking the database after the day's time is used) | QT-06 |
| N32 | Database time counts only the query's own 5 minutes, not the 5 minutes Neon stays awake afterwards | QT-07 |
| N33 | Saved rate limits not loaded after a restart | QT-08 |
| N34 | Saved rate-limit rows accepted with an expiry far beyond the window (a tampered row could lock keys out for days) | QT-08 |
| N35 | Automatic erasure query no longer limited to members | Not caught alone, by design: the DELETE has its own `role = 'member'` condition. With both removed (N35b) QT-09 fails |
| N36 | Unconfirmed sign-ups removed even while their link still works | QT-09 |
| N37 | A nearly full database no longer pauses growth | QT-10 |
| N38 | Minimum password length 7 | FT-29, password policy unit test |
| N39 | Today's data total not read back after a restart | QT-05 |
| N40 | The search separator (chr 31) allowed in input, so an ingredient search could match across two ingredients | QT-11 |
| N41 | Closed reports removed whatever their age | QT-09 |
| N42 | Streamed replies (static files) not counted against the data budget | QT-01 |
| N43 | Correct passwords counted against the per-address sign-in limit (a shared network locks itself out) | RT-16 |
| N44 | Every edit gives back its photo-upload attempt, even with photos | RT-08 |
| N45 | An address past its data share gets full photos until it is paused | QT-12 |
| N46 | A form's "back soon" page reloads itself (would resend the form or show a 404) | EH-03 |
| N47 | Rate-limited photos answer with text (a broken image) instead of the placeholder | RT-09 |
| N48 | The Cloudflare origin check lets any request through | OC-01 |


## Checks added in the browsing-allowance audit (5 December)

Each change below was made to a copy of the code, the listed tests were run and failed, and the change was undone. All 25 were caught.

| # | Protection removed or broken | Caught by |
|---|---|---|
| N49 | Signed-out pages are no longer counted against the preview (previewGate removed) | VL-01, VL-02, VL-03, VL-04, VL-11 |
| N50 | Any session cookie, even a made-up one, unlocks the members' data share | VL-10 |
| N51 | A signed-out session is not checked again once loaded, near the end of the day's data | VL-10 |
| N52 | Admins are held by the hourly and daily member page limits | VL-05, VU-05 |
| N53 | Photos per hour no longer counted | VL-07 |
| N54 | Searches per hour no longer counted | VL-08 |
| N55 | Data per member / signed-out address no longer checked before sending a photo | VL-09 |
| N56 | Signing out leaves the session on the members' list | VL-12 |
| N57 | The session cookie's signature is not checked | VU-01 |
| N58 | Preview pages counted against the hour only, not the day | VL-02, VL-11, VU-03 |
| N59 | Signed-out visitors with a form session are never counted | VL-04 |
| N60 | The 'pages left' marker is never filled in | VL-03 |
| N61 | The daily preview counter is not saved across restarts | VL-11 |
| N62 | Email budget back to 250 (over Mailjet's 200) | LC-20, LC-21 |
| N63 | Signed-out share of the day's data back to 80% | LC-20 |
| N64 | Signed-out preview raised to 100 pages an hour | LC-01, LC-20, LC-24 |
| N65 | Members' per-minute page limit made admin-editable | LC-23, LC-24 |
| N66 | A visitor coming back after using a day's preview writes an audit row every time | VL-02 |
| N67 | No warning when visitor addresses look internal (TRUST_PROXY too low) | VU-09 |
| N68 | A member refused by a page limit writes an audit row for every refused page | VL-05 |
| N69 | The breached-password check scans an answer of any size | passwords.test.js "breach check fails closed on an oversized answer" |
| N70 | Sign-up takes the role from the form (mass assignment) | AP-01 |
| N71 | Saving a recipe edit un-hides a recipe an admin hid | AP-02 |
| N72 | No cap on signed-in sessions per account | VL-13 |
| N73 | The session cap signs out the new sign-in instead of the oldest | VL-13 |
| N74 | The per-minute search limit is removed (checked after the signed-out preview limits were tightened, with those limits raised inside PT-07, RT-05 and RT-10 so this limit is what they prove) | PT-07, RT-05, RT-10, RT-13 |
| N75 | The hidden trap-field check on sign-up is removed | SG-01, SU-05 |
| N76 | The minimum-time check on sign-up is removed | SG-02, SU-01, SU-03 |
| N77 | The sign-up time stamp is no longer tied to the visitor's session (a stamp can be reused from another session) | SG-04, SU-01, SU-04 |
| N78 | The throwaway-email-domain refusal is removed | SG-06 |
| N79 | New accounts get the full member page allowance instead of the scaled one | NA-01, NA-02, VU-11 |
| N80 | The shared limit on all new accounts' data is removed | NA-08 |
| N81 | The lockdown switch no longer closes photos | LD-04 |
| N82 | The lockdown switch no longer closes the signed-out public pages | LD-01, LD-03, LD-05, LD-06 |
| N83 | The lockdown switch no longer closes pages for a signed-out visitor who has a session cookie | LD-03 |

## Checks added in the browser-check and form-cookie audit (9 December)

Each change was made to a copy of the code, the listed tests were run and
failed, and the change was undone. All 18 were caught.

| # | Protection removed or broken | Caught by |
|---|---|---|
| N84 | The puzzle's signature is not checked (any made-up or other visitor's puzzle accepted) | CP-01, CP-02, CP-06 |
| N85 | A solved puzzle can be used again | CP-01, CP-06 |
| N86 | Expired puzzles are accepted | CP-02 |
| N87 | The answer itself is not checked (any number accepted) | CP-02 |
| N88 | Sign-in no longer asks for the browser check | CP-04 |
| N89 | Sign-up no longer asks for the browser check | CP-05, CP-06, CP-07 |
| N90 | Forgot password no longer asks for the browser check | CP-05 |
| N91 | A refused Turnstile token is accepted | CP-07 |
| N92 | Turnstile fails open when Cloudflare can't be reached | CP-07 |
| N100 | A Turnstile token made for another form is accepted | CP-07 |
| N101 | Sign-in doesn't ask for Turnstile during a password-guessing attack | CP-09 |
| N93 | The signed-out form token is not tied to the form cookie | CS-01 |
| N94 | The whole-site sign-up limits are removed | RT-12, RT-14 |
| N95 | The whole-site sign-up limits count refused (bot or invalid) sign-ups again | RT-14 |
| N96 | New accounts skip the whole-site search cap too | RT-17 |
| N97 | Established members are stopped by the whole-site search cap | RT-17 |
| N98 | Opening a signed-out form creates a session row again | CS-02, RT-06 |
| N99 | The sign-up stamp's signature is not checked (now tied to the form cookie) | SG-04 |

## Checks added for signed-out pages outside the preview (10 December)

| # | Protection removed or broken | Caught by |
|---|---|---|
| N102 | Sign-up, reset, about, privacy, terms and unknown pages not counted for signed-out visitors | VL-14, VL-15 |
| N103 | Sign-in counted with them (could lock a visitor out of signing in) | VL-14 |
| N104 | No hard daily data stop for a signed-out address | VL-16 |
| N105 | The stop also applied to signed-in members at that address | VL-16 |
| N106 | Only the hourly count applies (no daily count) | VL-14, VL-15 |
| N107 | Sign-up looks up only the exact address, so you+food@ opens a second account | SG-09 |
| N108 | Account-email limits keyed by the exact address, so aliases each get their own allowance | SG-12 |
| N109 | No special case for a link with broken %-encoding (500 page, stack trace in the log) | HD-24 |
| N110 | Key rotation recomputes the email index but not the inbox index | KR-03 |
| N111 | Housekeeping never fills in the inbox value for older accounts | SG-13 |
| N112 | The "+tag" is not removed when working out the inbox | EM-01 |
| N113 | Sign-in looks up only the exact address | SG-11 |
| N114 | Rate-limit counts saved with the raw key (IP address) | QT-20 |
| N115 | A saved count is not matched again when the key is checked after a restart | QT-20 |
| N116 | The privacy notice states a typed-in number instead of the live setting | HD-25 |

## Problems found by this validation, and fixed

Validating the tests also found real issues, which were fixed before the
results above were recorded:

| Found | Fix |
|---|---|
| In production mode, a database on the same machine was required to use TLS, so every page using the database failed | TLS is required only for databases on another host (`config.js`); covered by PT-02 and PT-05 |
| When an admin's stepping-down request was approved, the person stepping down wasn't told | The person affected by any admin change is now always emailed; FT-23 checks it |
| One functional test (FT-23) accepted a missing notification email without failing | The test now requires the emails to arrive |
| Running only some tests could leave the test process waiting forever | Test servers and database connections no longer keep the process alive; clean-up is safe when no test in a file runs |
| Production-only settings (secure cookies, HTTPS redirect, HSTS, start-up checks) had no automated tests | Added `tests/integration/production.test.js` (PT-01 to PT-06), which starts the app in production mode |
| The IPv6 grouping was only tested as a function, not through the rate limiter, so N12 first went unnoticed | Added a unit test that sends requests from two addresses in one /64 through the real middleware |
| The route-level limiter wiring was only tested for 9 of 17 limiters, so removing the site-wide sign-up limit failed no test | RT-11 to RT-14 read the route table: every POST route needs a limiter, every limiter must be attached, sign-up needs all four |
| A single address could use the whole site's daily signed-out budget (about 25 minutes at the old per-address rate) and show "busy" to everyone | Per-address daily cap `anonPagesPerAddressDay`; BT-21, BC-20, BC-21 |
| ST-35 left its stalled connections open when it failed, so a failing run hung instead of reporting | The connections are now always closed, even when the test fails |
| Scripts could use up the WHOLE SITE's sign-up allowance with junk posts (it was counted before the bot checks), so real people couldn't sign up that day | The site-wide limits now count only sign-ups that pass every check; RT-14 |
| Scripts loading the sign-in page from many addresses could use up the site-wide "new session" cap (300 an hour), after which nobody could open the sign-in page | Signed-out forms no longer need a session (signed form cookie), so the cap was removed; RT-06, CS-01, CS-02 |
| After the preview, a signed-out script could keep loading sign-up, about, privacy, terms, sign-in, unknown pages or the stylesheet (only the general 60-a-minute limit applied), so two addresses could use the whole signed-out data share | Those pages now have their own count (20 an hour, 40 a day; sign-in not counted), and every signed-out address has a hard daily stop of 5 MB covering everything it is sent; VL-14 to VL-16 |
| Scripts searching from many addresses could use up the site-wide search cap and switch search off for members | Established members no longer count towards it; RT-17 |
| HD-16 passed on a fresh database but failed on the second run, because the append-only audit log keeps the rows an earlier run inserted | The test now marks its own rows with a per-run suffix and checks only those |
| One inbox could open many accounts (you+1@, you+2@, Gmail dots), each with its own allowances, and get round the per-address email limits | One account per inbox (migration 011, keyed inbox fingerprint); SG-09 to SG-13, EM-01, KR-03 |
| A link with broken %-encoding gave a 500 page and wrote a stack trace to the log on every request (log flooding) | Plain 400 page, nothing logged; HD-24 |
| The privacy notice said unconfirmed sign-ups are removed after 7 days; the setting is 2 | The figure now comes from the live setting; HD-25 |
| The privacy notice said IP addresses are never written to disk outside the security log, but saved rate-limit counts used them as keys | Saved keys are keyed hashes; QT-20. Notice updated |
| The four site images had picked up extra hidden metadata when they were copied between computers | Restored the committed versions, which have none |

## How to repeat it

For any defence: change the code so the protection is removed (for example
replace `<%= c.body %>` with `<%- c.body %>` in `views/recipe.ejs`), run the
matching test from the table (`node --test --test-name-pattern="ST-16" ...` with
the usual test settings), confirm it fails, then undo the change.
