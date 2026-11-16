# Security design

This document explains how each protection works, so that it can be checked and
demonstrated. It is public on purpose: the site's safety does not depend on its
design being secret (Kerckhoffs's principle). The only secrets are the values in
`.env`.

## Principles followed

- **Defence in depth.** Every major threat has at least two independent defences,
  so one failing doesn't expose the system. Examples: CSRF (token + Origin check +
  SameSite cookie); access control (route check + ownership condition inside the
  SQL + database role limits).
- **Fail closed.** Missing or weak secrets stop the app from starting. If the
  breached-password service is down, the password is not accepted. If the rate
  limiter's table fills up, requests are refused rather than unlimited.
- **Least privilege.** Members, admins and the database account each get only what
  they need (see *Roles*). The app's database login cannot change tables or edit
  the audit log.
- **Separation of duties.** Once there are two admins, admin changes need two
  people. Creating the first admin needs server access, not website access.
- **Usable security (KISS).** Strong rules where risk is high, low friction
  elsewhere: length-based passwords instead of symbol rules, codes by email or app,
  a clear "what this role can do" panel for admins.
- **Data minimisation.** No phone numbers. Public profile handles are random.
  Record ids are random UUIDs. Personal data is encrypted. Admins only see masked
  emails.

## The five core vulnerabilities

### 1. Account enumeration

An attacker tries to learn which emails have accounts.

| Place | What the site does |
|---|---|
| Sign in | One message for unknown email, wrong password and paused account. If the email doesn't exist, the server still runs a bcrypt check against a dummy hash so the response takes the same time. |
| Sign up | Always: "If this email can be used, we've sent a link". A new address gets a confirmation link; an existing one gets an "already registered" email. The password is hashed in both cases so timing matches. |
| Forgot password | Always the same reply. The lookup and email happen after the reply is sent. |
| Lockout | After 5 wrong passwords sign-in pauses for 15 minutes (not permanently, so attackers can't lock people out for good). The page shows the normal failure message, and the owner is emailed. |
| Rate limits | Per IP and per account, so mass guessing is slowed. |

Account details (unconfirmed email, suspension, ban) are only revealed **after**
the correct password is given, when the person has already proved who they are.

### 2. Session hijacking

| Defence | How |
|---|---|
| Server-side sessions | Only a random id is in the cookie; data stays in PostgreSQL. Personal data is not copied into the session. |
| New id at login | `req.session.regenerate()` stops session fixation. |
| Cookie flags | `HttpOnly` (JavaScript can't read it, so XSS can't steal it), `SameSite=Strict`, `Secure` and the `__Host-` prefix in production. |
| Timeouts | 15 minutes idle, 8 hours absolute. |
| Browser binding | The session remembers the User-Agent; a cookie replayed from a different browser ends the session and is logged. (IP binding isn't used because mobile IPs change normally.) |
| Revocation | Password change/reset signs out every other session. Users can "sign out everywhere else". Bans and suspensions take effect on the next request because the user is reloaded from the database every time. |
| Logout | Destroys the server-side session, not just the cookie. |

### 3. SQL injection

- Every query uses placeholders (`$1, $2`). User input is sent separately from the
  SQL text, so it can never become SQL.
- Search terms also have `%` and `_` escaped so they match literally.
- Ids in URLs must be UUIDs, checked before any query.
- The two places where the code chooses a table name (admin hide/delete) pick it
  from a fixed list in the code, never from input.
- Defence in depth: the app's database login (`blog_app`) cannot create, alter or
  drop tables, and has a 5-second statement timeout.

### 4. Cross-site scripting (XSS)

- **Output escaping:** every value in a template uses `<%= %>`, which turns
  `<`, `>`, `&`, `"` and `'` into harmless text. `<%-` (unescaped) is only used to
  include other templates.
- **Store as typed:** text is saved exactly as entered and escaped once, on output.
  (The original version escaped on input too, which corrupted text like "Mac & Cheese".)
- **Content Security Policy:** `script-src 'self'` with no `unsafe-inline`, so even
  if markup got through, injected scripts and inline event handlers would not run.
  All JavaScript is in `/public/js/`.
- **Videos:** only the 11-character YouTube id is stored and the embed URL is built
  by the template, so no user-supplied URL is put into the page. The iframe is
  sandboxed and only `youtube-nocookie.com` may be framed.
- **Emails** are plain text, so names can't inject HTML into inboxes.

### 5. Cross-site request forgery (CSRF)

Written by hand in `middleware/csrf.js` (the old `csurf` package is deprecated):

1. **Synchroniser token:** a random 256-bit token is stored in the session and
   put in every form. Each POST must send it back; it is compared in constant time.
   Another site can't read the page, so it can't get the token.
2. **Origin check:** the browser-controlled `Origin` and `Sec-Fetch-Site` headers
   must show the request came from this site.
3. **SameSite=Strict cookie:** browsers don't send the session cookie on requests
   started by another site.

File uploads: the form is parsed into memory, the token is checked, and only then
are files written to disk. Multipart requests are refused on every other route, so
no route can skip the check by mistake.

## Extra protections

| Threat | Protection |
|---|---|
| Clickjacking | `frame-ancestors 'none'` + `X-Frame-Options: DENY` |
| Brute force, spam, DoS | Hand-written rate limiter (`utils/rateLimiter.js`) per IP, per account and per user; 100 KB form limit; 5 MB per image, max 6 images; pagination everywhere; database statement timeout; limiter table size capped |
| Malicious file upload | Image type read from the file's first bytes, not the name; random server-chosen filenames; `nosniff` header; old images deleted only if their name matches the server's own pattern (no path traversal) |
| Broken access control / IDOR | Ownership condition inside each UPDATE/DELETE; admin routes check the role; random UUIDs; blocked users get the same 404 as a missing page |
| Privilege misuse | Two-admin rule, password re-entry for admin changes, append-only audit log, the last admin can't be removed |
| Open redirect | Redirect targets after actions must be same-site paths |
| Weak passwords | 12–128 characters, can't contain your name/email, breached-password check |
| Information leakage | Generic error pages; stack traces only in the server log; `X-Powered-By` removed; `Cache-Control: no-store` on account and admin pages |
| Vulnerable dependencies | Few dependencies; deprecated `csurf`, `body-parser`, `axios`, `slugify`, `helmet` and all CDN scripts/fonts removed; `multer` upgraded to 2.x; `npm audit` script |

## Authentication

### Hashing, salting and pepper

`hash = bcrypt( HMAC-SHA256(PEPPER, password), cost 12 )`

- **bcrypt** generates a random 128-bit **salt** per password (stored in the hash),
  so identical passwords have different hashes and precomputed tables are useless.
  Cost 12 makes each guess slow (about a quarter of a second).
- The **pepper** is a secret kept in `.env`, not the database. A stolen database
  alone can't be attacked offline.
- **Why HMAC first:** bcrypt ignores everything after 72 bytes. Simply appending
  the pepper would drop it for long passwords. HMAC always produces 44 characters.

### Encryption at rest

Names, email addresses and authenticator secrets are encrypted with
**AES-256-GCM** (`utils/crypto.js`, Node's built-in crypto):

- a new random 96-bit IV each time, so the same value encrypts differently;
- a 128-bit authentication tag, so any change to the stored value is detected;
- the column name is bound as "additional data", so a value copied into another
  column won't decrypt.

To find an account by email without decrypting every row, the site stores an
**HMAC-SHA256 "blind index"** of the lower-cased email, using a separate key
(`EMAIL_INDEX_KEY`). It supports a unique index and one fast lookup, and is
useless without the key.

### Second factor

After the password, every sign-in needs a 6-digit code:

- **Email code** (default): random, stored only as a bcrypt hash, expires in
  5 minutes, 5 attempts, resend limited to once a minute.
- **Authenticator app** (optional): TOTP written from scratch to RFC 6238
  (`utils/totp.js`) and tested against the RFC's official test vectors. Secrets
  are 160-bit and encrypted at rest. ±30 seconds clock drift allowed. A code
  can't be used twice. Setup only completes once the user enters a working code,
  so a half-finished setup can't lock them out.

## Roles

See `utils/permissions.js` (also shown on every user's admin page).

| | Member | Admin |
|---|:---:|:---:|
| Own recipes, comments, follows, blocks, reports, account settings | ✓ | ✓ |
| Remove comments on own recipes | ✓ | ✓ |
| Review reports; hide/restore/delete any recipe or comment | | ✓ |
| Suspend (1–30 days), ban, reinstate, delete **members** | | ✓ |
| User list (emails masked), audit log | | ✓ |
| Major actions (below) | | ✓ with rules |

Nobody can see full email addresses or passwords. Admins cannot edit other
people's content (only hide or delete it), and cannot edit the audit log.

### Major actions and the two-admin rule

Major actions: **make someone an admin**, **remove an admin** (including stepping
down) and **delete an admin's account**.

- **One admin:** they can make another admin on their own (there's nobody else to
  approve). They can't remove themselves or delete their own account, because the
  site would have no admin.
- **Two or more admins:** one admin asks and a **different** admin approves within
  72 hours. The requester can cancel; others can reject. With three admins, still
  two people are needed. Removing an admin can never leave zero admins.
- Every request and approval needs the admin's password again, emails the other
  admins, and is logged and flagged.
- The database also enforces "approver ≠ requester" with a CHECK constraint, so a
  bug in the app couldn't bypass it.

### Break-glass recovery

`npm run create-admin -- email` (server command line only) makes an existing,
confirmed account an admin. It's how the first admin is created and how to recover
if every admin is locked out. It needs the server and its `.env`, which is a
separate kind of access from being a website admin. Each use is flagged in the
audit log.

## Audit log

Security events are written to `audit_log`: sign-in success and failure, lockouts,
code failures, CSRF rejections, rate-limit hits, upload rejections, access denied,
admin actions, reports. Serious ones are **flagged** for review on the admin
dashboard. The app's database role only has `INSERT` and `SELECT` on this table, so
entries cannot be changed or deleted through the app, even by an admin.

## Libraries and what they do

| Library | Security role and how it works |
|---|---|
| express-session + connect-pg-simple | Gives each browser a random session id in a signed cookie (HMAC with `SESSION_SECRET`, so it can't be forged or altered) and keeps session data in the `session` table. |
| bcrypt | Adaptive password hashing with built-in salt; the cost factor sets how slow each guess is. |
| ejs | `<%= %>` HTML-escapes values (`&`, `<`, `>`, `"`, `'`). |
| multer | Parses multipart forms. Used with in-memory storage and strict size/count limits; the app does the content check itself. |
| pg | Sends parameterised queries, so input is never part of the SQL text. |
| nodemailer | Sends plain-text emails over TLS. |
| dotenv | Reads `.env` into environment variables. |

## Known limits

- Rate limit counters are in memory, so they reset when the server restarts and
  aren't shared between several servers.
- A very large distributed denial-of-service attack has to be stopped in front of
  the app (for example by a CDN), not inside it.
- Uploaded images are checked by their first bytes but not re-encoded, so image
  metadata (e.g. GPS location) is kept.
