# Comparison with the original submission

The original group submission is the first commit on `main` (`0ef0e2d`). This
page lists what changed, why, and where to find it.

## At a glance

| | Original | Now |
|---|---|---|
| Runtime dependencies | 14 (incl. deprecated `csurf`, compiled `bcrypt`, `axios`, `helmet`, `slugify`, `body-parser`, `nodemon`) | 8, no compiled add-ons, `npm audit`: 0 vulnerabilities |
| Third-party browser code | Bootstrap JS/CSS, Ionicons (`@latest`), Google Fonts, Material Symbols, no SRI | None |
| Security code written in the project | Validation, sanitising, session checks | Also CSRF, rate limiting, security headers, password hashing, TOTP, recovery codes, trusted browsers, encryption helpers, upload checks |
| Bot checks | None | Browser check (proof of work) on sign-up, sign-in and forgot password, before any hashing or email; optional Cloudflare Turnstile; hidden trap field, minimum fill-in time, throwaway-email list; one account per inbox (`you+1@` and `you@` count as one) |
| Signed-out forms | A session row for every visitor | No session until the password is right (signed form cookie), so bots can't fill the session table |
| CI/CD | None | Tests on every push, Render deploys only after they pass; the tests also run inside Docker, the image is linted and scanned (Trivy); CodeQL, Gitleaks, dependency review, SBOM, OWASP ZAP scan, OpenSSF Scorecard, Dependabot (npm, actions, Docker); a daily check of the live site |
| Containers | None | Dockerfile (non-root, read-only) and docker-compose with the app, its database and a test runner, so it runs the same on any computer |
| Automated tests | 39 unit tests (one file) | 449 (10 Dec 2026): unit, functional (every feature), security (each attack over HTTP), free-tier quota, browsing-allowance, API Top 10 and production-mode tests, validated by deliberate-break checks (N1-N116 and the M series; the second-layer cases cannot fail on their own, by design) ([test-validation.md](testing/test-validation.md), [test-catalogue.md](testing/test-catalogue.md)) |
| Roles | Members only | Members and admins, two-admin rule, audit log |
| Hosting limits | Localhost only, none | 131 limits in one file; daily budgets for data sent and database time that keep a month inside Render's and Neon's free plans (with carry-over), per-account storage caps sized for 200 full accounts, a signed-out preview (10 pages an hour, 20 a day) and member browsing allowances, database size guard, strict hourly garbage collection, calm "back at midnight" pages |

## The five required vulnerabilities

| Vulnerability | Original | Now |
|---|---|---|
| **Account enumeration** | Sign-up said "An account with that email address already exists". Lockout said "permanently locked" only for real accounts. Login decrypted every user row until a match, so timing differed. | Same message and same work (password hash) for every case; emails sent in the background; temporary lockout shown as the normal failure; per-address email limits. Tests ST-03 to ST-07, ST-30. |
| **Session hijacking** | Regenerated session at login; HttpOnly; SameSite=Strict; `secure` would silently fail behind a proxy; IP + browser binding (logs out mobile users). | Same core, plus: trust proxy setting, `__Host-` cookie and Secure in production; browser binding without IP; idle timeout per role; every session ended on password change/reset, ban or deletion; "sign out everywhere"; personal data no longer copied into the session. Tests ST-11 to ST-14, PT-03. |
| **SQL injection** | Parameterised queries (good). App connected with the database owner account. | Still parameterised everywhere; ids validated as UUIDs; least-privilege `blog_app` account that can't change tables or edit the audit log; query timeout. Test ST-15, ST-25. |
| **XSS** | Escaped on input **and** on output, which corrupted text ("Mac &amp; Cheese") and broke video links. CSP turned off. Inline scripts. | Stored as typed, escaped once on output; strict Content Security Policy, no inline scripts; only YouTube ids stored; uploads served sandboxed. Tests ST-16, ST-17, FT-07. |
| **CSRF** | `csurf` (deprecated, unmaintained). Uploads written to disk before the token was checked. | Hand-written synchroniser tokens + Origin/Sec-Fetch-Site check + SameSite cookie; uploads checked in memory before anything is written; multipart refused on other routes. Tests ST-18, ST-19, ST-27. |

## Authentication and data protection

| Area | Original | Now |
|---|---|---|
| Password hashing | `bcrypt(password + pepper)`, cost 10. bcrypt ignores input past 72 bytes, so the pepper was dropped for long passwords. | `scrypt(HMAC-SHA256(pepper, password))` with a random salt (OWASP settings), Node's built-in crypto, settings stored with each hash so they can be raised later. |
| Password rules | 8+ characters with upper, lower and a number. | NIST SP 800-63B-4 / NCSC: 8+ characters with a second factor on every sign-in (code, app, or a hashed, rotating trusted-browser secret), no composition rules, any characters, breached and context-word blocklist, show-password buttons. |
| Encryption | AES-256-GCM (code adapted from Stack Overflow) on names, email, phone. Email lookups decrypted every row; the UNIQUE constraint on email did nothing. | AES-256-GCM with column binding; keyed blind index for one-query email lookups and a working unique constraint; phone number no longer collected. |
| Second factor | Email code (hashed, 5 attempts). | Email code, or an authenticator app written from RFC 6238 (tested against the RFC's own vectors), recovery codes, optional 14-day trusted browser for members. |
| Lockout | Permanent after 6 failures (anyone could lock anyone out). | 15-minute pause after 5 failures, owner emailed; per-IP limits. |
| Account recovery | Password reset only. | Reset link, recovery codes, admin-assisted 2FA removal, server break-glass scripts (`create-admin`, `reset-2fa`, `reset-link`). |
| Email confirmation | None: sign-up logged you straight in. | Email must be confirmed before first sign-in. |

## Bugs fixed

- Text corrupted by double escaping; YouTube embeds broken by escaped `/`.
- Editing a recipe that failed validation posted to `/recipe/undefined/edit` and lost ingredients/steps.
- Raw error messages (database errors, configuration errors) shown to users.
- Logout error redirected to `/profile`, which doesn't exist.
- `GET /reset-password/:token` had no error handling.
- README promised comments, but there were no comment routes.
- Login link text said "Login" on the sign-up prompt; `<button><a>` nesting in the header.
- `dotenv` was a dev dependency but needed at runtime; `nodemon` was a runtime dependency.
- Deleting a recipe left its images on disk.
- Public profile URLs were built from the person's name and sign-up time.

## New features

Comments, follow and personal feed, blocking, reporting, account settings
(password, authenticator app, recovery codes, trusted browsers, sign out other
devices, deletion request), pagination and tag filters, an admin area (users,
reports, moderation, audit log, two-admin approval), recipe drafts kept in the
browser, phone photos resized before upload, return to your page after
signing in, a responsive design without frameworks, health check, graceful
shutdown, hourly housekeeping, CI with dependency audit, Dependabot.

## Kept from the original

The overall structure (Express routes, EJS views, PostgreSQL), parameterised
queries, server-side sessions in PostgreSQL, session regeneration at sign-in,
the email one-time code, the Have I Been Pwned check, hashed reset tokens that
end all sessions, upload magic-byte checks, and the clickjacking test page.
