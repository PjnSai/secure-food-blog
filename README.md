# Secure Food Blog

A free recipe-sharing community built with Node.js, Express, EJS and PostgreSQL,
designed around security and built to run on free hosting (Render, Neon, Mailjet)
without a payment card.

It began as a group project for the University of East Anglia module CMP-6045B
*Developing Secure Software* (Shakur Mustafa Omer, Pujan Shahi, Stephen Oke
Mathew). This repository is the production version, developed by Pujan Shahi
after the module: the first commit is the original group submission, and the
history after it shows how it was hardened for public use.

## What changed since the assessment

| Area | Assessment version | Production version |
|---|---|---|
| Hosting | Localhost only | Render + Neon + Mailjet free tiers, HTTPS, HSTS, health check, migrations, backups, CI |
| Abuse controls | None | 128 limits in one file ([`docs/limits.md`](docs/limits.md)): per address, per account and site-wide; daily quotas; kill switches; email and photo budgets; free browser check (captcha) on sign-up, sign-in and reset |
| Sign-in | Password + email code | Also authenticator apps, recovery codes, trusted browsers, NIST/NCSC password rules, breached-password check, per-account lock-outs |
| Free-tier resilience | n/a | Daily budgets for data sent (Render 5 GB a month) and database time (Neon 100 CU-hours), kept across restarts; database size guard; photo cache and transfer budget; strict hourly garbage collection; calm "back at midnight" pages instead of a suspended month |
| Admin | n/a | Admin area, two-admin approval, append-only audit log, settings page |
| Legal | n/a | Privacy notice and terms for the UK (UK GDPR, PECR, Online Safety Act), age and terms agreement at sign-up |
| Tests | 39 unit tests | Unit, functional, security, production-mode, rate-limit and hardening tests, each listed with its purpose in [`docs/testing/test-catalogue.md`](docs/testing/test-catalogue.md) |

Full comparison: [`docs/comparison-with-original.md`](docs/comparison-with-original.md).

## Features

- **Accounts:** sign up with email confirmation; sign in with a password **and** a
  6-digit code (by email, or from an authenticator app); forgotten-password reset
- **Recipes:** add, edit and delete recipes with photos, tags and an optional
  YouTube video; search by title, description or ingredient; filter by tag
- **Community:** comments, following with a personal feed, blocking, reporting
- **Account settings:** change password, set up an authenticator app with
  recovery codes, sign out other devices, request account deletion
- **Trusted browsers:** members can skip the sign-in code on their own browser
  for up to 14 days (password still required; never for admins; an admin can
  shorten it or set it to 0 to switch it off)
- **Recovery:** password reset by email, one-time recovery codes for a lost
  phone, admin-assisted 2FA removal, server-side break-glass scripts
- **Usability:** password rules from NIST and NCSC ("three random words"), show
  password buttons, return to your page after signing in, recipe drafts saved
  in the browser, phone photos resized before upload
- **Admin area:** user list, reports queue, hide/delete content, suspend, ban,
  delete members, append-only audit log, and two-admin approval for admin changes

## Security at a glance

| Threat | Main defences |
|---|---|
| Account enumeration | Same message and same amount of work whether or not an email is registered; emails sent in the background; temporary lockout shown with the normal failure message |
| Session hijacking | Server-side sessions; new session id at sign-in; HttpOnly + SameSite=Lax cookie (+ Secure and `__Host-` prefix in production); 30-minute idle (15 for admins) and 8-hour absolute timeout; session tied to the browser; sessions ended on password change, reset, ban or deletion |
| SQL injection | Every query parameterised; ids validated; database account that can't change tables; query timeout |
| Cross-site scripting | All output escaped; text stored as typed; strict Content Security Policy with no inline scripts; only YouTube ids stored for videos |
| Cross-site request forgery | Hand-written synchroniser tokens (signed double-submit cookie for signed-out forms, so they need no session row) + Origin/Sec-Fetch-Site checks + SameSite cookie |
| Bots signing up or guessing passwords | Free browser check (proof of work, no outside service) on sign-up, sign-in and forgot password, checked before any password hashing or email; optional Cloudflare Turnstile on sign-up and reset; hidden trap field, minimum fill-in time, throwaway-email list |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` |
| Denial of service / brute force / spam | Hand-written rate limiter (per IP or IPv6 network, per account, per email address); daily limits per account; every list paged; request, upload, image-size and memory limits; database and slow-request timeouts ([full list](docs/security.md#limits-and-abuse-controls)) |
| Bots and scrapers using up free quotas | `robots.txt` disallows everything and every response says `noindex`; crawlers that name themselves (AI and SEO scrapers) get a plain 403 before any database work; signed-out pages are served from a memory cache (so the database can sleep); a daily budget of database-built signed-out pages and database-awake time, after which signed-out visitors see a calm "busy today" page while members, sign-in and cached pages carry on. Signed-out visitors get a free preview counted by address (10 pages an hour, 20 a day, then "create a free account or sign in"), members have their own allowances by account, and a small notice says how much is left ([details](docs/security.md#bots-and-signed-out-traffic), [numbers](docs/limits.md)) |
| Malicious uploads | Files checked by content, held in memory until the CSRF check passes, stored in the database under random names, photo metadata removed, served sandboxed |
| Stolen database | Passwords: scrypt with salt and pepper. Names, emails and 2FA secrets: AES-256-GCM. Email lookups: keyed blind index |
| Admin misuse | Least-privilege roles, two-admin approval for admin changes, password re-entry, audit log the app can't edit |

Full details: [`docs/security.md`](docs/security.md) ·
OWASP Top 10 (2021 and 2025): [`docs/owasp-top-10.md`](docs/owasp-top-10.md) ·
Test plans: [`docs/testing/`](docs/testing/) ·
Test validation: [`docs/testing/test-validation.md`](docs/testing/test-validation.md) ·
Changes since the original: [`docs/comparison-with-original.md`](docs/comparison-with-original.md) ·
Next steps: [`ROADMAP.md`](ROADMAP.md)

## Requirements

- Node.js 20.11 or newer (22 LTS recommended)
- PostgreSQL 13 or newer (pgAdmin is fine for setup)
- For real emails: an SMTP account, e.g. a Gmail address with an
  [app password](https://support.google.com/accounts/answer/185833). Without one,
  emails are printed in the terminal (development only).

## Setup

### 1. Install

```bash
git clone https://github.com/<your-username>/<repo>.git
cd <repo>
npm install
```

### 2. Create the database

**pgAdmin:** create a database called `foodblog`. Open the Query Tool on it and run
the contents of `db/schema.sql`, then `db/roles.sql`, then (choosing your own
password):

```sql
ALTER ROLE blog_app PASSWORD 'choose-a-strong-password';
```

**Or with psql:**

```bash
psql -U postgres -c "CREATE DATABASE foodblog"
psql -U postgres -d foodblog -f db/schema.sql
psql -U postgres -d foodblog -f db/roles.sql
psql -U postgres -c "ALTER ROLE blog_app PASSWORD 'choose-a-strong-password'"
```

`blog_app` is the login the website uses. It can read and write data but can't
change tables or edit the audit log.

### 3. Configure

```bash
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env
npm run secrets             # prints four random keys
```

Paste the four keys into `.env`, set `DB_PASSWORD` to the `blog_app` password,
and for Gmail set `SMTP_USER` (your address) and `SMTP_PASS` (the app password).
Never commit `.env`.

### 4. Run

```bash
npm run dev     # restarts when files change
npm start       # normal start
```

Open http://localhost:3000.

### Updating an existing database

If your database was created before a change to `db/schema.sql`, run the files
in `db/migrations/` in order (pgAdmin Query Tool, as the database owner).

### 5. Make yourself an admin

Sign up and confirm your email, then run:

```bash
npm run create-admin -- you@example.com
```

This command is the only way to create the first admin (and to recover if every
admin is locked out). If an admin loses their phone and recovery codes,
`npm run reset-2fa -- them@example.com` switches them back to email codes, and
`npm run reset-link -- them@example.com` prints a one-time password reset link
for someone who can't get into their email. All three
need access to the server and its `.env`, which keeps
"runs the server" separate from "is an admin on the website". Each use is flagged
in the audit log.

## Tests

```bash
npm run test:unit    # unit tests, no database needed
npm test             # unit + functional + security tests
```

The functional and security tests send real requests to the app and need a
**separate, empty** database. They delete all of its data on every run, so
they refuse to run unless the database name ends in `_test`.

1. In pgAdmin create a database `foodblog_test`, then in a Query Tool on it run
   `db/schema.sql` and `db/roles.sql` (the `blog_app` password is shared with
   your main database, so there's no need to set it again).
2. Copy your `.env` to `.env.test` (keep it wherever you keep `.env`) and change
   `DB_NAME=foodblog_test`.
3. Tell the tests where it is and run them. PowerShell:

   ```powershell
   $env:TEST_ENV_FILE = "$env:USERPROFILE\foodblog-secrets\.env.test"
   npm test
   ```

   Or put `.env.test` in the project folder (it's git-ignored) and just run `npm test`.

| Suite | File | What it covers |
|---|---|---|
| Unit | `tests/unit/` | Encryption, hashing, TOTP (RFC 6238 test vectors), CSRF, headers, rate limiter, uploads, validation |
| Functional | `tests/integration/features.test.js` | Every feature end to end: sign-up to deletion, recipes, search, comments, follow/block, reports, admin |
| Security | `tests/integration/security.test.js` | Each vulnerability attacked over HTTP: enumeration, session hijacking, SQL injection, XSS, CSRF, uploads, access control |
| Production | `tests/integration/production.test.js` | Starts the app in production mode: HTTPS redirect, HSTS, `__Host-` secure cookies, start-up refusals |
| Manual | `docs/testing/manual-test-checklist.md`, `tests/manual/` | Browser checks and attack pages (clickjacking, CSRF); results in `docs/testing/manual-test-results.md` |

GitHub Actions runs the whole suite and `npm audit` on every push. The tests were
validated by breaking each defence on purpose and checking the right test fails
(91 checks, see [`docs/testing/test-validation.md`](docs/testing/test-validation.md)).

## Docker (optional)

The same app and database on any computer, with nothing to install but Docker:

```bash
cp .env.example .env          # then fill in the four secrets (npm run secrets, or the line below)
docker compose run --rm app npm run secrets
docker compose up --build     # http://localhost:3000 with its own PostgreSQL
docker compose --profile test run --rm --build test   # the full test suite against a throwaway database
docker compose down           # stop (add -v to delete the local database too)
```

The database is created from `db/schema.sql` and `db/roles.sql` the first time,
and the app connects as the least-privilege `blog_app` role. Ports are bound to
127.0.0.1 only. The app container runs as a non-root user with a read-only file
system and no Linux capabilities. Render still runs the app with its own Node
runtime; CI builds this image, runs the tests inside it and scans it (Trivy).

## CI/CD

- `ci.yml` (every push and pull request): dependency audit, syntax check,
  migrations, the full test suite, generated docs up to date, then the
  container: Dockerfile lint, tests inside Docker, production image build,
  health check, and an image vulnerability scan.
- `security.yml` (push, pull request, weekly): CodeQL, Gitleaks, dependency
  review, SBOM, OWASP ZAP baseline scan of the running app, OpenSSF Scorecard.
- `live-check.yml` (daily): the live site is up, sends its security headers
  and redirects HTTP to HTTPS.
- Render deploys only after the checks pass (`autoDeployTrigger: checksPass`).
- Dependabot: npm, GitHub Actions and Docker base images, weekly.

How to handle Dependabot pull requests, failed checks and security alerts, and
how to make a change safely: [docs/maintenance.md](docs/maintenance.md).
Features still to build, each with the limits it needs: [ROADMAP.md](ROADMAP.md).

## Deploying

The app is ready to run behind a hosting platform with a managed PostgreSQL
database and an SMTP provider. Set `NODE_ENV=production`, `APP_BASE_URL` (https),
`TRUST_PROXY=3` (on Render; see the Network page in Admin > Settings), `DATABASE_URL` (or the `DB_*` values) with `DB_SSL=require`, the
four secrets, the email settings, `OPERATOR_NAME` and `SECURITY_CONTACT`. In
production the app refuses to start without HTTPS, database TLS, email settings,
or the operator name and contact address the privacy notice must show.
`/healthz` reports whether the app (and, while people are using it, the
database) is up. See [`DEPLOYMENT-CHECKLIST.md`](DEPLOYMENT-CHECKLIST.md) for the free-hosting steps and [`ROADMAP.md`](ROADMAP.md) for what's still to do.

### Limits for free hosting

The default `DEPLOY_PROFILE=free-tier` uses strict limits sized for free plans (Render, Neon, Mailjet). Run `npm run capacity` to estimate how many people they support, override any limit with `LIMIT_<NAME>` (see `.env.example`), and adjust the low-risk ones, or switch sign-ups, uploads, comments and search off, at `/admin/settings`. Existing databases need the migrations in `db/migrations/` up to `011_one_account_per_inbox.sql` (and the app role re-granted with `db/roles.sql`; `npm run migrate` applies them).

### Sleeping and waking

Render's free service sleeps after 15 minutes without visitors and takes about a minute to start again (Render shows its own loading page meanwhile). Neon's free database scales to zero after 5 idle minutes. The app is built for this: it starts waking the database as soon as it boots, retries connections to a waking database (only before any SQL is sent, so nothing runs twice), runs housekeeping on real visits rather than timers, and if the database still can't be reached it shows a "back soon" page that retries by itself. Don't use an uptime pinger to keep it awake: it uses up the free compute hours.

### Before going live (UK)

- Set `OPERATOR_NAME` and `SECURITY_CONTACT`; check `/privacy` and `/terms` describe your real setup (Render region Frankfurt, Neon region Frankfurt).
- Check whether you must pay the ICO data protection fee with the [ICO self-assessment](https://ico.org.uk/for-organisations/data-protection-fee/self-assessment/).
- Complete the Online Safety Act illegal-content risk assessment within three months of launch (draft: [`docs/legal/online-safety-risk-assessment.md`](docs/legal/online-safety-risk-assessment.md)) and review it yearly. Recipe photos are stored in the database, limited per account and for the whole site; `npm run import-uploads` copies photos from an older `public/uploads/` folder into it.

## Project structure

```text
config.js            Loads and checks configuration (won't start with missing or weak secrets)
index.js             Express app: middleware order, sessions, routes, errors, shutdown
db/                  Schema, least-privilege role, connection pool, user queries
middleware/          Sign-in/session checks, CSRF, rate limiting, security headers, uploads
routes/              auth, recipes, users (profiles/follow/block), account, admin
utils/               Crypto, passwords, TOTP, validation, email, audit log, housekeeping
views/               EJS templates (no inline scripts or styles)
public/              CSS, browser JavaScript, images (recipe photos are stored in the database)
scripts/             Secret generator and admin recovery script
tests/               unit/, integration/ and manual/ attack pages
docs/                Security design, OWASP mapping, test plans
```

## Dependencies

| Package | Why |
|---|---|
| express | Web server and routing |
| express-session, connect-pg-simple | Server-side sessions stored in PostgreSQL |
| pg | PostgreSQL driver (parameterised queries) |
| ejs | Templates with automatic output escaping |
| multer | Reading file-upload forms |
| nodemailer | Sending email over SMTP |
| dotenv | Loading `.env` |

CSRF protection, rate limiting, security headers, password hashing, two-factor
codes, encryption and input validation are written in this repository using
Node's built-in `crypto` module. How each library provides security is explained
in [`docs/security.md`](docs/security.md#libraries-and-how-they-provide-security).

## Credits

Original group project (UEA, CMP-6045B): Shakur Mustafa Omer, Pujan Shahi,
Stephen Oke Mathew. Think-aloud testing: Ethan La. Production version: Pujan Shahi.
Home page photo by Linus Mimietz on Unsplash.
