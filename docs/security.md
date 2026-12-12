# Security design

This document explains how each protection works, so it can be checked and
demonstrated. It is public on purpose: the site's safety does not depend on its
design being secret (Kerckhoffs's principle). The only secrets are the values in
`.env`.

See also: [OWASP Top 10 mapping](owasp-top-10.md) and the [test plans](testing/).

## Principles

- **Defence in depth.** Each major threat has at least two independent defences.
  CSRF: token + Origin check + SameSite cookie. Access control: route check +
  ownership condition inside the SQL + database role limits.
- **Fail closed.** Missing or weak secrets stop the app starting. If the
  breached-password service is down, the password isn't accepted. If the rate
  limiter's table fills up, requests are refused. Unexpected crashes exit so the
  host restarts a clean process.
- **Least privilege.** Members, admins and the database account each get only what
  they need. The app's database login can't change tables or edit the audit log.
- **Separation of duties.** Once there are two admins, admin changes need two
  people. Creating the first admin needs server access, not website access.
- **Usable security.** Strong rules where the risk is high, low friction elsewhere:
  length-based passwords instead of symbol rules, sign-in codes by email or app,
  clear messages, and a "what this role can do" panel for admins.
- **Data minimisation.** No phone numbers; random public handles and record ids;
  personal data encrypted; admins only see masked emails; photo GPS data removed;
  unconfirmed sign-ups deleted after 7 days.

## The five core vulnerabilities

### 1. Account enumeration

An attacker tries to find out which emails have accounts.

| Place | What the site does |
|---|---|
| Sign in | One message for unknown email, wrong password and paused account. For an unknown email the server still runs a full password-hash check against a dummy hash, so the response takes the same time. |
| Sign up | Always "If this email can be used, we've sent a link". A new address gets a confirmation link; an existing one gets an "already registered" email. The password is hashed in both cases so timing matches. |
| Forgot password | Always the same reply. The lookup and email happen after the reply is sent. |
| Lockout | After 5 wrong passwords, sign-in pauses for 15 minutes (not permanently, so attackers can't lock people out for good). The page shows the normal failure message and the owner is emailed. |
| Email flooding | Each address gets at most 3 account emails an hour, so the forms can't be used to spam someone or to probe by inbox. |

Details about an account (unconfirmed, suspended, banned) are only shown **after**
the correct password, when the person has already proved who they are.

### 2. Session hijacking

| Defence | How |
|---|---|
| Server-side sessions | The cookie only holds a random, signed id. Data stays in PostgreSQL; personal data isn't copied into it. |
| New id at sign-in | `req.session.regenerate()` stops session fixation. |
| Cookie flags | `HttpOnly` (JavaScript can't read it, so XSS can't steal it), `SameSite=Lax` (not sent with forms posted from other sites, but still sent when someone follows a normal link, so people arriving from an email aren't shown as signed out), and in production `Secure` plus the `__Host-` prefix. |
| Timeouts | 30 minutes idle for members, 15 for admins; 8 hours absolute. After signing in again you return to the page you were on, and unsaved recipe text is kept as a draft in your browser. |
| Browser binding | The session remembers the browser's User-Agent; a cookie replayed from another browser ends the session and is logged. IP binding isn't used because mobile IPs change normally. |
| Revocation | Password change or reset signs out every other session and forgets trusted browsers; "sign out everywhere else" button; bans, suspensions and deletions take effect on the next request because the user is reloaded from the database each time. |
| Logout | Destroys the server-side session, not just the cookie. |
| No caching | Signed-in pages are sent with `Cache-Control: no-store`. |

### 3. SQL injection

- Every query uses placeholders (`$1, $2`). Input is sent to PostgreSQL separately
  from the SQL text, so it can never become SQL.
- Search terms also have `%` and `_` escaped so they match literally.
- Ids in URLs must be UUIDs, checked before any query runs.
- The two places where the code picks a table name (admin hide/delete) choose
  from a fixed list in the code, never from input.
- Defence in depth: the app's database login (`blog_app`) cannot create, alter or
  drop tables, and queries are cut off after 5 seconds.

### 4. Cross-site scripting (XSS)

- **Output escaping:** every value in a template uses `<%= %>`, which turns
  `< > & " '` into harmless text. `<%-` is only used to include other templates.
- **Store as typed:** text is saved exactly as entered and escaped once, on output.
  (The original version escaped on input too, which corrupted text like "Mac & Cheese".)
- **Content Security Policy:** `script-src 'self'` with no `unsafe-inline`, so even
  if markup got through, injected scripts and inline event handlers wouldn't run.
  All JavaScript is in `/public/js/`. No third-party scripts, fonts or CDNs.
- **Videos:** only the 11-character YouTube id is stored; the template builds the
  embed address. The iframe is sandboxed and only `youtube-nocookie.com` may be framed.
- **Uploads** are served with a sandboxing CSP and `nosniff`, so a disguised file
  can't run as a page.
- **Emails** are plain text, so names can't inject HTML into inboxes.

### 5. Cross-site request forgery (CSRF)

Written by hand in `middleware/csrf.js` (the old `csurf` package is deprecated):

1. **Synchroniser token:** a random 256-bit token stored in the session and put in
   every form. Each POST must send it back; it's compared in constant time.
   Another site can't read our pages, so it can't get the token.
   Signed-out forms (sign-in, sign-up, forgot password) don't get a session:
   they use a **signed double-submit cookie** instead (OWASP CSRF cheat sheet).
   The visitor gets a random HttpOnly, SameSite=Lax "form cookie"
   (`__Host-sfb-form` in production) and the form's token is an HMAC of it with
   `SESSION_SECRET`. Another site can neither read the cookie nor work out the
   token. This means opening a form costs the database nothing, so bots can't
   fill the session table or use up a site-wide cap that real people need. A
   session is only created once a password is right (the code step).
2. **Origin check:** the browser-controlled `Origin` and `Sec-Fetch-Site` headers
   must show the request came from this site.
3. **SameSite=Lax cookie:** browsers don't send the session cookie with forms
   or background requests started by another site. (Lax rather than Strict so
   normal links into the site keep you signed in; every state change is a POST,
   so Lax gives the same CSRF protection here.)

For file uploads the form is parsed into memory, the token checked, and only then
are files written. Multipart requests are refused on every other route, so no
route can skip the check by mistake.

### Browser check on sign-up, sign-in and forgot password

`utils/captcha.js` and `public/js/check.js`. Free, no outside service, no
tracking, works the same on localhost and on Render.

- **Proof of work (always on).** Each form carries a puzzle: a salt and the
  SHA-256 of `salt:N` for a secret N up to `captchaMaxNumber` (500,000). The
  browser finds N while the person types (about 1-3 seconds on a phone; a
  password manager's instant submit simply waits for it). The server checks it
  with one hash. Puzzles are signed, tied to the visitor's form cookie, expire
  after `captchaMinutes` and work once. The check runs **before** the password
  hash, the database lookup and any email, so every guess or sign-up costs the
  sender their own processor time first. It doesn't prove a human is there: it
  makes bulk attempts expensive.
- **Cloudflare Turnstile (optional).** With `TURNSTILE_SITE_KEY` and
  `TURNSTILE_SECRET_KEY` set (free Cloudflare account, no card), sign-up and
  forgot password also need Turnstile's token, checked with Cloudflare from the
  server; if Cloudflare can't be reached the form is refused (fails closed).
  Sign-in only asks for it while the site is under a password-guessing attack
  (more than `failedLoginsSiteHour` failed sign-ins in the last hour), because
  proof of work alone can't stop many addresses using up the one slow password
  hash at a time that 0.1 CPU allows. On an ordinary day sign-in never uses it,
  so a Cloudflare outage can't lock members out. The
  Content Security Policy only allows `challenges.cloudflare.com` when it is set.
- Without JavaScript these three forms can't be sent; the page says so.

## Additional protections

| Threat | Protection |
|---|---|
| Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY` |
| Denial of service | Rate limits per address, account and email address; daily limits per account; every list paged; size limits on every input; at most 4 uploads in memory at once; 5-second database timeout; capped limiter memory; slow-request timeouts. Full list in [Limits and abuse controls](#limits-and-abuse-controls) |
| Brute force | Temporary lockout, per-IP limits on sign-in and code entry, 5 attempts per code, codes expire after 5 minutes |
| Malicious upload | Type read from the file's first bytes, not the name; random server-chosen names; JPEG metadata removed; stored as database rows (no file paths, so no path traversal); served only for server-made names, with the stored type checked against the four allowed image types, sandboxing CSP and `nosniff` |
| Broken access control / IDOR | Ownership condition inside every UPDATE/DELETE; role checks on admin routes; random UUIDs; blocked users get the same 404 as a missing page |
| Privilege misuse | Two-admin rule, password re-entry for admin changes, append-only audit log, the last admin can't be removed |
| Open redirect | Redirect targets after actions must be same-site paths |
| Parameter tampering | Every field is type-checked (arrays or objects where text is expected are rejected) |
| Weak passwords | NIST SP 800-63B-4 / NCSC rules (see below) |
| Information leakage | Generic error pages; details only in the server log; `X-Powered-By` removed; reset/confirm pages use `Referrer-Policy: same-origin` so the secret link is never sent to another site (`no-referrer` was tried first, but it makes browsers send `Origin: null` on the page's own form, which the CSRF check blocks) |
| Vulnerable or tampered dependencies | 8 dependencies, no compiled add-ons; deprecated `csurf`, `bcrypt`, `body-parser`, `axios`, `slugify`, `helmet` and all CDN assets removed; `multer` 2.x; lockfile + `npm ci`; `npm audit` and Dependabot in CI |
| Exceptional conditions | Central error handler; every async failure is caught; crash = log and restart; graceful shutdown closes the database |
| Data in transit (production) | HSTS; secure cookies; TLS required to the database and to the mail server |

## Limits and abuse controls

Every feature was checked for how it could be overused: by a script, a spammer,
someone holding a stolen session, or a flood of traffic. Each limit has a reason,
and is set well above what a real person needs.

Sources: OWASP Top 10:2025 A06 Insecure Design and A10 Mishandling of Exceptional
Conditions; OWASP API Security Top 10:2023 API4 (Unrestricted Resource
Consumption) and API6 (Unrestricted Access to Sensitive Business Flows); the
OWASP Denial of Service, Authentication and Forgot Password cheat sheets;
NIST SP 800-63B-4 section 3.2.2 (rate limiting: at most 100 consecutive failures
per authenticator, lower limits allowed); NCSC denial-of-service guidance.

### Rate limits

Counted in memory per client address. IPv6 addresses are grouped by their first
64 bits, because one home or phone is usually given a whole /64 block and could
otherwise change address to dodge every limit. When a limit is hit, the event is
logged **once per window**, so a flood can't turn into a flood of database writes.

| What | Limit | Why |
|---|---|---|
| Whole site | 300 requests a minute per address | Stops simple floods from one machine |
| Sign in (password step) | 20 per 15 minutes per address | Password guessing and spraying across accounts |
| Wrong passwords on one account | 5, then sign-in paused 15 minutes (with email) | Guessing one account; temporary so it can't lock someone out for good. NIST allows up to 100. |
| Sign-in code, resend, authenticator setup | 20 per 15 minutes per address; 5 wrong tries per code; codes last 5 minutes; whole code step 10 minutes; one resend a minute | A 6-digit code has a million values: 5 tries gives a 1 in 200,000 chance |
| Sign up | 10 an hour per address | Fake accounts; unconfirmed accounts are deleted after 7 days |
| Forgot password, reset form, change password | 10 an hour per address | Email flooding and guessing |
| Emails to one address (reset, "already registered") | 3 an hour | Using the site to flood someone's inbox |
| Password re-entry (Account and admin pages) | 5 wrong passwords per 15 minutes (10 on the standard profile) **per account** | Someone with a stolen session can't guess the password; counts only wrong guesses (a right password with a wrong authenticator code, when turning two-factor off, counts too), so normal use never hits it |
| Search | 60 a minute per address | Each search scans titles, descriptions and ingredients |
| Posting, following, blocking, reporting, deleting, admin actions | 60 per 10 minutes per account | Spam and scripted actions |
| Uploading recipes | 30 an hour per account | Database space and processing |

The values in the table above are the **standard** profile. The strict values
deployed on the free tier (the default) are in [limits.md](limits.md), which is
generated from the code.

### Bots and signed-out traffic

Free hosting has quotas, not a bill: nothing here can cost money, but a crawler
that never signs in could still use up a month of database compute hours
(Neon keeps the database awake for about 5 minutes after every query). Five
layers, each cheaper than the one after it:

| Layer | What it does | Where |
|---|---|---|
| Ask nicely | `robots.txt` is `Disallow: /` and every response (pages, files, errors) carries `X-Robots-Tag: noindex, nofollow, noarchive, noimageindex`. `ALLOW_INDEXING=1` reverses both. | `middleware/botControl.js`, `middleware/securityHeaders.js` |
| Refuse the honest bots | A plain 403, before sessions, limits or the database, for crawlers that name themselves: AI-training and AI-search crawlers, SEO crawlers, scraping libraries, and search engines while indexing is off. Link-preview fetchers (LinkedIn, Slack, WhatsApp) are not listed. `/robots.txt`, `/healthz` and `security.txt` stay readable. The lists are in `utils/crawlers.js`. | `middleware/botControl.js` |
| Serve from memory | Home, browse (without a search) and recipe pages for visitors with no cookie from this site are kept for 15 minutes (`pageCacheSec`) and served without a database query, session lookup or settings read, so repeat visits and bots re-reading pages let the database sleep. The cache key is built from validated values only (a bot can't create endless variants), holds at most `pageCacheEntries` pages, and is emptied whenever a signed-in person successfully changes something. Only signed-in requests can empty it. | `middleware/pageCache.js` |
| Free preview | Every signed-out page view (home, browse and search, a recipe, a profile; cached or not) counts against the address's preview: `previewPagesPerHour` (10) and `previewPagesPerDay` (20). Then a small "Free preview used" page (429, `Retry-After`, no database) offers to create a free account or sign in, and says when the preview returns. Photos (`previewPhotosPerHour`), searches (`previewSearchesPerHour`) and data (`previewMbPerDay`) have their own preview limits; members have far higher allowances counted by account (`memberPages*`, `memberPhotosPerHour`, `memberSearchesPerHour`, `memberMbPerDay`; admins skip the hourly and daily page counts). Only a session cookie with a valid signature counts as one, and a session counts as a member's only once it has been loaded and checked, so a made-up cookie can't unlock members' allowances. A small notice says how many pages are left from 80% (`usageNoticePct`). Hour and day counters survive restarts. | `utils/visitors.js`, `middleware/visitorLimits.js` |
| Daily budget | Signed-out visits to the public pages that must be built from the database count against `anonPagesPerDay` and `anonAwakeMinutesPerDay` (5-minute slots in which the database was needed). When either is used up, those visitors get a calm 503 "Busy today" page with `Retry-After` until midnight UTC. Members, sign-in and sign-up pages, and cached pages are never refused, so an admin can always get in. The first refusal each day is written once to the audit log (flagged). One address can use only `anonPagesPerAddressDay` of those views (150 on the free tier); after that it alone gets a friendly 429 "Taking a break" page until midnight UTC, so a single bot cannot use up the whole site's budget. | `utils/anonymousBudget.js`, `middleware/botControl.js` |

Three more checks target scripts that create accounts in bulk:

| Check | What it does | Where |
|---|---|---|
| Sign-up form checks | A hidden field a person never sees (`website_url`): if it is filled in, the sign-up looks like it worked ("Check your email") but nothing is created, and the attempt is logged. A signed, time-stamped token tied to the visitor's session is put in the form; it must be genuine, under 12 hours old and at least `signupMinSeconds` (2) old, so an instant post is refused. Addresses at known throwaway domains (a bundled list of about 10,800, `data/disposable-email-domains.txt`) are refused with a plain message. | `utils/signupGuard.js`, `routes/auth.js` |
| New accounts | For `newAccountDays` (7) an account gets `newAccountPct` (50%) of a member's page, photo, search and daily data allowances, and all new accounts together may use only `outNewMembersPct` (20%) of the day's data; beyond that new accounts rest until midnight UTC (sign-in stays open, admins are emailed). Admins are never new. | `utils/visitors.js`, `utils/outboundBudget.js`, `middleware/visitorLimits.js` |
| Lockdown switch | Admin > Settings > "Signed-out visitors may browse". Off: signed-out visitors see only a "Sign in to browse" page and stand-in photos; sign-in, sign-up, legal pages and members carry on. | `middleware/visitorLimits.js`, `index.js` |

What this does not do. A User-Agent is typed by the client, so a hostile bot can
claim to be a browser; the cache and the daily budget are what protect the quota
from it. A bot can use the day's budget and so show "busy today" to other
signed-out visitors (members and the owner are unaffected; the owner can raise the
budget in Admin > Settings). The counters are in memory, so a restart gives a
little extra room. Photos read from the database are limited separately by the
daily byte budget (`photoDbMbPerDay`).

### Daily limits (stored in the database)

These are counted in the database, so they survive a restart and would work
across several servers.

| What | Limit | Why |
|---|---|---|
| New recipes | 20 per account per 24 hours | Database space (up to 6 photos each) |
| Comments | 100 per account per 24 hours | Spam |
| Open reports | 20 per account waiting for review | Flooding the admin queue (duplicates of the same thing are merged) |

### Size limits

| What | Limit |
|---|---|
| Form body | 100 KB, 300 fields |
| Photos | 5 MB each (90 KB on the free-tier profile, plus a thumbnail of at most 12 KB), 1 main + 5 extra (3 on free tier); stored in the database, at most 2 MB per account and 450 MB for the whole site on the free-tier profile (100 MB and 2 GB on standard), so uploads can't fill a small database; type read from the file's bytes; at most 12,000 pixels a side and 50 megapixels (stops "pixel flood" images that freeze viewers' browsers) |
| Uploads in memory | At most 4 upload forms read at once; others get "busy, try again" (503) so memory use stays bounded |
| Text fields | Title 200, description 2,000, up to 60 ingredients of 300 and 40 steps of 1,500, comment 1,000, report reason 500, search 100 characters |
| Passwords | 12 to 128 characters (longer input is refused before hashing, so it can't be used to make the server work hard) |
| Trusted browsers | 10 per account (oldest removed) |
| Page numbers | 1 to 1,000 |

### Pagination

| List | Page size |
|---|---|
| Home page | Newest 8 |
| Browse and search, profiles, Following feed, admin users | 12 |
| Comments on a recipe | 50, oldest first; posting takes you to the last page |
| Admin audit log | 24 |
| Admin reports | 25 |
| Admin change requests | Newest 50 (pending first) |
| Admin user page history | Last 15 events |

### Timeouts and lifetimes

| What | Time |
|---|---|
| Request headers / whole request | 20 seconds / 60 seconds (slow-request attacks) |
| Database query | 5 seconds |
| Signed-in session | 30 minutes idle (15 for admins), 8 hours at most |
| Signed-out session (only holds a form token) | 1 hour, so loading the sign-in page repeatedly can't fill the session table for long |
| Email confirmation / reset link | 24 hours / 1 hour, single use |
| Admin change request | 72 hours |
| Health check | Database check reused for 5 seconds (it runs before the rate limiter) |

### Business rules that stop misuse

- You can't report your own content, and the same open report isn't stored twice.
- Comments can be turned off per recipe; blocking stops comments, follows and viewing both ways.
- Deleting an account, removing someone's authenticator app and admin changes need a typed confirmation, a reason and the admin's password (including when an admin deletes an ordinary member or resets their authenticator app, so an unattended admin browser cannot do either).
- Admin email lookups only match an exact address (no browsing of emails) and every lookup is recorded.
- Recipe photos are checked before the upload is read for ownership and daily limits, so files are never buffered for a request that will be refused.

## Other attacks considered

Beyond the OWASP Top 10, these were checked one by one.

| Attack | Status | How |
|---|---|---|
| Host header injection / reset-link poisoning | Covered | Links in emails and the HTTPS redirect use the configured `APP_BASE_URL`, never the request's Host header |
| HTTP downgrade / SSL stripping | Covered (production) | Plain HTTP redirected to HTTPS; HSTS for a year; `Secure` + `__Host-` cookies |
| Open redirect | Covered | Only same-site paths accepted for "back" and "return to page" addresses |
| Path traversal | Covered | Files are only read or deleted when the name matches the server's own random-name pattern |
| Prototype pollution / mass assignment | Covered | Form parser blocks `__proto__`; every field is picked and type-checked explicitly |
| HTTP parameter pollution | Covered | Repeated fields (arrays) where text is expected are rejected |
| Server-side request forgery | Covered | The server never fetches a user-supplied URL |
| Regular-expression DoS | Covered | All patterns are simple and inputs are length-limited before matching |
| Slow-request DoS (Slowloris) | Covered | Header and request timeouts on the server |
| Email header injection / HTML injection in email | Covered | Strict email validation; plain-text emails only |
| Email flooding through the site | Covered | Per-address limit on account emails; one sign-in code per minute |
| Race conditions | Covered | Reset links, recovery codes, authenticator codes, trust tokens and admin approvals are each consumed in a single conditional UPDATE or a locked transaction |
| Timing attacks on secrets | Covered | Constant-time comparisons; tokens looked up by hash |
| MIME sniffing / polyglot uploads | Covered | `nosniff`; content-type from the file's bytes; uploads served with a sandboxing CSP |
| Cache poisoning / shared-cache leaks | Covered | Signed-in and account pages sent with `Cache-Control: no-store` |
| Cross-origin data leaks | Covered | No CORS headers; Cross-Origin-Opener/Resource-Policy set |
| Reverse tabnabbing | Not applicable | No links open in new tabs |
| Insecure deserialisation, XXE, command injection | Not applicable | No deserialisation of user data, no XML, no shell commands |
| Vulnerability reporting | Covered | `/.well-known/security.txt` (RFC 9116) |
| Impersonation through display names | Accepted risk | Names are free text (people can share a name); every name is shown with the account's unique random @handle, and accounts can be reported |

## Authentication

### Hashing, salting and pepper

`hash = scrypt( HMAC-SHA256(PEPPER, password), salt, N=2^15, r=8, p=3 )`

Stored as `scrypt$N$r$p$salt$hash`, using Node's built-in `crypto.scrypt`.

- **Salt:** a random 128-bit salt per password, so the same password gives a
  different hash for every user and precomputed (rainbow) tables are useless.
- **scrypt** is deliberately slow (about 0.25 s) and memory-hard (32 MiB per
  guess), which makes guessing on GPUs or custom hardware expensive. The settings
  follow the OWASP Password Storage Cheat Sheet.
- **Pepper:** a secret in `.env`, not in the database. A stolen database alone
  can't be attacked offline.
- **Upgradable:** settings are stored with each hash. If they're raised later, old
  hashes are upgraded automatically at the user's next sign-in.
- Stored settings are range-checked before use, so a tampered hash can't make the
  server do unlimited work.

### Password rules (NIST SP 800-63B-4 and NCSC)

| Rule | Why |
|---|---|
| At least 8 characters, up to 128 | NIST SP 800-63B-4 allows 8 when the password is only ever one of two factors. Every sign-in here needs a second factor: an emailed code, an authenticator app, or a trusted browser (a random 256-bit secret bound to that browser, stored only as a hash, replaced on every use, ended by any password change or reset, members only, and off entirely when an admin sets 0 days). Breached passwords are refused. NCSC: length over complexity; long passphrases allowed |
| Any characters, including spaces, accents and emoji; Unicode normalised (NFC) before hashing | NIST: accept all characters and normalise so the same password always matches |
| No composition rules ("must include a symbol") | NIST forbids them; NCSC says they push people to predictable patterns |
| Rejected if found in data breaches (Have I Been Pwned, k-anonymity, fails closed) | NIST blocklist and NCSC deny list |
| Rejected if the whole password is the site's name, your name, email or handle | NIST context-specific words |
| Never expires; changing it is only required after a compromise | NIST, NCSC |
| Pasting and password managers allowed; "Show" button on every password field | NIST, NCSC: fewer typing mistakes and lock-outs |
| Guidance: "three random words" and a strength meter | NCSC |
| Failed attempts limited (temporary lockout + rate limits) | NIST |

### Encryption at rest

Names, emails and authenticator secrets are encrypted with **AES-256-GCM**
(`utils/crypto.js`, Node's built-in crypto):

- a new random 96-bit IV each time, so the same value encrypts differently;
- a 128-bit authentication tag, so any change to the stored value is detected;
- the column name is bound as "additional data", so a value copied into another
  column won't decrypt.

To find an account by email without decrypting every row, an **HMAC-SHA256
"blind index"** of the lower-cased email is stored, using a separate key
(`EMAIL_INDEX_KEY`). It allows a unique index and one fast lookup, and is useless
without the key.

### Key rotation

Rotate a key when it may have leaked (a laptop, a backup, a `.env` pasted
somewhere) or on a schedule you choose. What can and can't be rotated:

| Secret | Protects | Can it be rotated? |
|---|---|---|
| `ENCRYPTION_KEY` | emails, names, authenticator secrets | **Yes**: `npm run rotate-keys` decrypts with the old key and re-encrypts with the new one |
| `EMAIL_INDEX_KEY` | the email blind index (`email_hash`) | **Yes**: the same script recomputes it (it decrypts each email first) |
| `PEPPER` | password hashes, sign-in code and recovery-code hashes | **Not transparently.** A password hash can't be recomputed without the password. |
| `SESSION_SECRET` | signs session cookies | Yes, any time: everyone is simply signed out |

**Rotating `ENCRYPTION_KEY` and/or `EMAIL_INDEX_KEY`** (`scripts/rotate-keys.js`,
logic in `utils/keyRotation.js`):

1. Stop the app, so nobody signs up or signs in while the data changes.
2. `npm run backup`. Keep the backup **and the old keys** until step 6.
3. `npm run secrets` prints fresh keys. In the same terminal, set
   `NEW_ENCRYPTION_KEY` and/or `NEW_EMAIL_INDEX_KEY` (64 hex characters each);
   the current keys come from the normal environment (`.env`).
4. `npm run rotate-keys` is a **dry run**: it decrypts every user with the
   current keys and re-encrypts in memory, proving the old keys are right and
   the new ones work, and writes nothing. Then `npm run rotate-keys -- --apply`
   rewrites all users in **one transaction** (all or nothing; one undecryptable
   row cancels everything) and records a flagged `keys.rotated` audit entry.
   Keys are never printed.
5. Put the new key(s) in the app's environment (`.env`, or the host's settings)
   and start the app. Check you can sign in and that an email lookup (password
   reset) works.
6. Destroy the old keys, and old backups that the old keys could open.

A backup taken before rotation can only be read with the keys of that time.

**`PEPPER` cannot be rotated without every person's password.** Changing it
makes every stored password hash (and recovery code) stop matching. If it must
be done (the pepper itself leaked), the procedure is: change `PEPPER`, restart,
and tell everyone to use "Forgot password" (the emailed reset link still works,
and signing in still needs the email code or authenticator). Recovery codes must be
generated again from the Account page. A leaked pepper alone is not enough to
crack passwords (the attacker also needs the database), which is why this is a
last-resort step and not a routine one.

### Second factor (additional authentication method)

Every sign-in needs a 6-digit code after the password:

- **Email code** (default): random, stored as a keyed hash, expires in 5 minutes,
  5 attempts, resend at most once a minute.
- **Recovery codes** for app users who lose their phone (see *Account recovery*).

### Trusted browsers (members only, up to 14 days, set by an admin)

After the password **and** a code, a member can tick "Trust this browser for N
days". Later sign-ins on that browser still need the password but skip the code.
An admin sets N in Admin > Settings (`trustedBrowserDays`, 0 to 14, with the
admin's password). **0 turns the feature off:** no checkbox, no new trust, and
browsers trusted earlier need a code again at once. Lowering N also applies at
once to browsers already trusted (their age is checked against the current N).

| Property | How |
|---|---|
| Separate from the session | Its own cookie: random 256-bit token, `HttpOnly`, `SameSite=Strict`, `Secure` + `__Host-` in production. Only a SHA-256 hash is stored, tied to one account. |
| Only after the password | Checked after a correct password, so enumeration responses and lockouts are unchanged. |
| Copies stop working | The token is replaced every time it's used; a copied cookie dies at the owner's next sign-in. |
| Never for admins | Not offered to admins and ignored if a member is made admin (trust is also deleted on promotion). |
| Cancelled | After the set number of days (at most 14); on password change or reset; on any 2FA change (including admin removal); on "sign out everywhere else"; individually or all at once from the Account page; when the account is deleted. |
| Survives restarts | Stored in PostgreSQL, so restarting the app doesn't sign anyone out of trust; resetting the database simply asks for codes again. |
| Trade-off | On a trusted browser, someone who has that browser *and* the password can sign in. That's why it's opt-in, members only, short and revocable, with a warning not to use it on shared computers. |
- **Authenticator app** (optional): TOTP written from scratch to RFC 6238
  (`utils/totp.js`) and tested against the RFC's official test vectors. 160-bit
  secrets, encrypted at rest. ±30 seconds clock drift allowed. A code can't be used
  twice. Setup only finishes once the user enters a working code, so a half-done
  setup can't lock them out. Turning it off needs the password and a current code.

### Account recovery

| Situation | What happens |
|---|---|
| Forgot password | Reset link by email (1 hour, one use, signs out every session). The second factor is still needed afterwards, so access to email alone isn't enough to take over an app-protected account. |
| Lost phone (authenticator app) | Sign in with one of 10 one-time recovery codes shown at setup (stored only as keyed hashes). Then move the app to the new phone or make new codes from the Account page. The owner is emailed whenever a code is used. |
| Lost phone **and** recovery codes (member) | An admin can remove the app after confirming identity; the member gets email codes again, is signed out everywhere and is emailed. Flagged in the audit log. |
| Lost phone **and** recovery codes (admin) | `npm run reset-2fa -- email` on the server. Admins can't reset each other's 2FA through the website. |
| Admin forgot their password | Same email reset link as everyone else; the second factor is still needed afterwards. Every other admin is emailed and the event is flagged, so a takeover through a hacked inbox can't happen quietly. Admins without an authenticator app see a dashboard reminder recommending one (optional, not forced). |
| Lost access to the email account | `npm run reset-link -- email` on the server prints a one-time reset link (1 hour, flagged). Confirm the person's identity before giving it to them. |
| Every admin locked out | `npm run create-admin -- email` on the server. |
| No email arriving | Email failures are flagged on the admin dashboard; app users can still sign in with the app or recovery codes. |

## Roles

See `utils/permissions.js`, which is also shown on every user's admin page.

| | Member | Admin |
|---|:---:|:---:|
| Own recipes, comments, follows, blocks, reports, account settings | ✓ | ✓ |
| Remove comments on own recipes | ✓ | ✓ |
| Review reports; hide, restore or delete any recipe or comment | | ✓ |
| Suspend (1-30 days), ban, reinstate, delete **members** | | ✓ |
| User list (emails masked), audit log | | ✓ |
| Major actions (below) | | ✓ with rules |

Nobody can see full email addresses or passwords. Admins can't edit other people's
content (only hide or delete it) and can't edit the audit log.

### Major actions and the two-admin rule

Major actions: **make someone an admin**, **remove an admin** (including stepping
down) and **delete an admin's account**.

- **One admin:** can make another admin alone (there's nobody else to approve).
  Can't remove themselves or delete their own account, because the site would
  have no admin.
- **Two or more admins:** one admin asks and a **different** admin approves within
  72 hours. The requester can cancel; others can reject. Removing an admin can
  never leave zero admins.
- Every request and approval needs the admin's password again, emails the other
  admins, and is logged and flagged.
- The database itself enforces "approver ≠ requester" (CHECK constraint), so a bug
  in the app couldn't bypass it.

### Break-glass recovery

`npm run create-admin -- email` (server command line only) makes an existing,
confirmed account an admin. It's how the first admin is created and how to recover
if every admin is locked out. It needs the server and its `.env`, which is separate
from being a website admin. Each use is flagged in the audit log.

## Logging and alerting

Security events go to `audit_log`: sign-in success and failure, lockouts, code
failures, CSRF rejections, rate-limit hits, upload rejections, access denied,
admin actions and reports. Serious ones are **flagged** and counted on the admin
dashboard. If 25 or more flagged events happen within 10 minutes, admins are
emailed (at most once an hour). The app's database role only has `INSERT` and
`SELECT` on this table, so entries can't be changed or deleted through the app,
even by an admin.

### CSP violation reports

The site's Content-Security-Policy ends with `report-uri /csp-report`. If a browser
blocks something (injected script, a resource from another site, a page that now
needs a policy change), it posts a short report to `POST /csp-report`
(`routes/csp.js`), recorded as a `csp.violation` audit entry (not flagged, so reports
can't trigger the admin alert email). Anyone can post to that address, so it is
defensive:

- it runs before sessions and the CSRF checks (browsers send reports with no
  cookie and no token); it reads nothing sensitive and writes only a short
  sanitised row;
- only the two report content types are read (`application/csp-report` and
  `application/reports+json`), body limit 8 KB, 20 requests a minute per address;
- only the directive name, the blocked **site** (or keyword like `inline`) and the
  **first path segment** of the page are kept: never a full address or query
  string, because page addresses can contain sign-in or reset tokens;
- the same report is recorded once an hour, and the whole site records at most 50
  rows an hour, so a flood can't fill the audit log (30-day retention).

They appear in Admin > Audit log as `csp.violation` rows. The counters are in memory
and reset on restart.

## Libraries and how they provide security

| Library | What it does here |
|---|---|
| express | Web framework. `x-powered-by` is turned off; body size limits set. |
| express-session | Gives each browser a random 24-byte session id in a cookie signed with HMAC-SHA256 (`SESSION_SECRET`), so it can't be guessed, forged or altered. Session data stays on the server. |
| connect-pg-simple | Stores those sessions in PostgreSQL, so they survive restarts and can be revoked (deleted) individually. |
| pg | PostgreSQL driver. Sends parameterised queries, keeping input separate from SQL. |
| ejs | Templates. `<%= %>` HTML-escapes `& < > " '` in every value. |
| multer | Reads multipart (file upload) forms. Used with in-memory storage and strict size/count limits; the app checks file contents itself. |
| nodemailer | Sends plain-text email over TLS to the SMTP server. |
| dotenv | Loads `.env` into environment variables. |

Everything else (CSRF, rate limiting, security headers, password hashing, TOTP,
encryption helpers, upload checks, validation) is written in this repository using
Node's built-in `crypto` module.

## Known limits

- Rate-limit counters live in memory for speed. Since 4 December every limiter
  with a window of 15 minutes or more is saved to the database (`limiter_state`)
  hourly and on shutdown and loaded after a restart, so a restart or the free
  host sleeping no longer resets sign-up, email, code or password-guess limits.
  Per-minute limits still reset (at most one minute of extra allowance). They
  aren't shared between several servers; one free instance is all there is.
- Search has trigram indexes (`pg_trgm`, migration 007), so it reads only the
  matching recipes.
- Scripts from many addresses can no longer starve real people of shared
  allowances: signed-out forms need no session row (no site-wide session cap),
  site-wide sign-up limits only count sign-ups that pass every check, and
  established members don't count towards the site-wide search cap.
- Signed-out visitors who have used the preview can still open sign-up, password
  reset, about, privacy and terms (they need them to join), but those pages have
  their own count (`previewOtherPagesPerHour`/`Day`), and every signed-out
  address stops getting anything at all after `previewStopMbPerDay` (5 MB) in a
  day, sign-in, styles and refusals included.
- A very large distributed denial-of-service attack has to be absorbed in front of
  the app (for example by Cloudflare's free plan with a domain name), not inside it.
  Inside the app, the daily data and database-time budgets mean such an attack
  can at worst pause the site until midnight UTC; it cannot get the free host or
  database suspended for the month.
- Images are checked and their metadata removed (JPEG EXIF/XMP/IPTC/comments,
  PNG text/EXIF/time chunks, WebP EXIF/XMP), but not fully re-encoded.
- Free tiers: photos are served from a 64 MB memory cache and a daily byte
  budget protects the database's monthly transfer; when it is used up a
  placeholder is shown until midnight UTC. Signed-out pages are cached in memory
  and have a daily budget (see "Bots and signed-out traffic"), so bots alone
  cannot keep the database awake; a site with real visitors around the clock
  could still use up a free database's monthly compute hours. A CDN in front
  (which needs a domain name) would cache pages and photos.

## Abuse controls and resource limits

- **Layers.** Per-address rate limits (global, assets, login, code, sign-up, reset, writes, search, uploads), a browser check (proof of work) on sign-up, sign-in and forgot password; per-account lock-outs; per-account caps (recipes a day and in total, comments a day with a cooldown and no repeats, open reports, people followed, photo size and count); site-wide budgets (sign-ups an hour, emails a day).
- **Two-factor lock-out (NIST SP 800-63B, OWASP ASVS 2.2.1).** Wrong codes are counted per account, across sessions and addresses. After `maxFailedCodes` the account pauses code entry for `codeLockMinutes`; after `maxCodeStreak` consecutive failures (never more than 100) it pauses for 24 hours. A correct code, a password reset, or an admin 2FA reset clears the counters. The owner gets one "sign-in paused" email a day. Trusted browsers skip the code step and are not affected.
- **Denial of service.** Password hashing (scrypt, 32 MiB each) runs through a small semaphore with a bounded queue; when it is full the request gets 503 with Retry-After, and this is not counted as a wrong password. Uploads are limited by size, count and concurrency. Pagination is capped (`maxBrowsePage`). Database connections, statement time and request timeouts are bounded.
- **Email budget.** A daily counter in the database stops the app exceeding the email provider's cap. Security-critical mail (sign-in codes, resets, notices) may use the whole budget; ordinary mail stops `emailReserve` short of it.
- **Adjustability.** `DEPLOY_PROFILE` and `LIMIT_<NAME>` in the environment; admin page for the low-risk ones, each change needs the admin's password, is clamped to a range and is audit-logged. Login, lock-out and hashing limits are environment-only on purpose.
- **Audit log retention.** The app role cannot delete audit rows. A `SECURITY DEFINER` function removes rows older than the configured age (minimum 30 days, 90 days for flagged rows), run by the hourly maintenance task.
- **Free-tier quotas (4 Dec).** Render's free workspace includes 5 GB of outbound data a month and suspends the site for the rest of the month when it is used (no payment method). Every byte sent is counted (`utils/outboundBudget.js`): 150 MB a day for the site, 25 MB a day per address, and 20% of the day kept for people with a session. Neon's free plan allows 100 CU-hours a month; database time is counted in 5-minute slots, pessimistically (`utils/dbAwake.js`), and capped at 12 hours a day. When a budget is used the site answers with a short notice until midnight UTC, and further requests from that address in the same minute get no reply at all, so a flood of refused requests costs almost nothing. Both totals are saved to the database and read back after a restart. The database size is measured hourly (`utils/storageGuard.js`): admins are emailed at 80% and sign-ups, new recipes, photos and comments pause at 90%. `LC-21` fails if any free-tier limit would let a 31-day month exceed a provider's allowance.
- **Garbage collection.** Housekeeping (hourly, on a real visit) removes expired sessions, codes, reset links, trusted browsers and two-admin requests; unconfirmed sign-ups a day after their link died; members' accounts 30 days after they asked for deletion (admins never automatically); closed reports after 90 days and open reports whose target is gone; decided admin requests after 90 days; photos not attached to a recipe after 2 hours; counters after 3 days; saved limiter rows after a day; audit rows after 30 days (flagged: 120). Every age is a limit in `utils/limitConfig.js`.
- **Known limits.** Per-minute rate limits reset on restart (long windows are saved). Photos live in the database, so they count against its size and are the largest part of the data sent; the per-account and site-wide caps, the browser shrinking photos to under 90 KB with small card thumbnails, and the daily budgets protect that. Figures from `npm run capacity` are estimates, not load tests.
