# Secure Food Blog

A recipe-sharing site built with Node.js, Express, EJS and PostgreSQL, focused on
security. It started as a group project for the University of East Anglia module
CMP-6045B *Developing Secure Software* (Shakur Mustafa Omer, Pujan Shahi,
Stephen Oke Mathew).

> **Note:** this version was reworked after the module was submitted and marked.
> It is not the version that was assessed. The `main` branch history shows the
> original group work.

## What it does

- Sign up with email confirmation, sign in with a password **and** a one-time
  code (by email, or from an authenticator app), reset a forgotten password
- Create, edit, delete and search recipes, with photos and an optional YouTube video
- Comment on recipes, follow cooks, block people, report content
- Account page: change password, set up an authenticator app, sign out other
  devices, request account deletion
- Admin area: users, reports, moderation (hide/delete content, suspend, ban),
  an append-only audit log, and a two-admin approval process for admin changes

## Security features at a glance

| Threat | Main defences | Where |
|---|---|---|
| Account enumeration | Same message and same work (bcrypt) whether or not an email exists; emails sent in the background; temporary lockout reported with the normal failure message | `routes/auth.js` |
| Session hijacking | Server-side sessions; new session id at login; HttpOnly, SameSite=Strict (+Secure, `__Host-` in production) cookie; 15-min idle and 8-hour absolute timeout; session bound to the browser; all sessions ended on password change/reset; bans take effect on the next request | `index.js`, `middleware/auth.js` |
| SQL injection | Every query parameterised; ids validated as UUIDs; app connects as a least-privilege database role that cannot change the schema; 5-second statement timeout | all routes, `db/roles.sql` |
| Cross-site scripting | All output escaped by EJS; text stored as typed (no double escaping); strict Content Security Policy with no inline scripts; only a validated YouTube id is stored for videos | `views/`, `middleware/securityHeaders.js`, `utils/validation.js` |
| Cross-site request forgery | Hand-written synchroniser tokens (constant-time compare), Origin/Sec-Fetch-Site checks, SameSite=Strict cookie | `middleware/csrf.js` |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` | `middleware/securityHeaders.js` |
| Brute force / DoS | Hand-written rate limiter per IP and per account; request size limits; pagination; database timeouts | `utils/rateLimiter.js`, `middleware/rateLimit.js` |
| Malicious uploads | Files checked by their actual bytes, held in memory until the CSRF check passes, saved under random names | `middleware/upload.js`, `utils/images.js` |
| Weak or reused passwords | 12+ characters; checked against Have I Been Pwned (k-anonymity, fails closed) | `utils/passwords.js` |
| Data theft from the database | Names, emails and authenticator secrets encrypted (AES-256-GCM); passwords hashed with bcrypt (cost 12) after an HMAC pepper; email lookup through a keyed blind index | `utils/crypto.js`, `utils/passwords.js` |
| Abuse of admin power | Least-privilege roles; two-admin approval for admin changes; password re-entry for those actions; append-only audit log enforced by the database | `routes/admin.js`, `db/schema.sql`, `db/roles.sql` |

More detail: [`docs/security.md`](docs/security.md). Test plans: [`docs/testing/`](docs/testing/).

## Requirements

- Node.js 20.11 or newer (22 LTS recommended)
- PostgreSQL 13 or newer
- Optional: a Gmail account with an app password to send real emails. Without
  it, emails are printed in the terminal (development only).

## Setup

### 1. Install

```bash
git clone <repository-url>
cd secure-food-blog
npm install
```

### 2. Create the database

In a terminal with `psql` (on Windows, the *SQL Shell (psql)* from the PostgreSQL
installer, or add PostgreSQL's `bin` folder to your PATH):

```bash
psql -U postgres -c "CREATE DATABASE foodblog"
psql -U postgres -d foodblog -f db/schema.sql
psql -U postgres -d foodblog -v app_password="'choose-a-strong-password'" -f db/roles.sql
```

The last step creates the `blog_app` login the website uses. It can read and write
data but cannot change tables or edit the audit log.

### 3. Configure

```bash
cp .env.example .env        # Windows PowerShell: Copy-Item .env.example .env
npm run secrets             # prints four random keys
```

Paste the four keys into `.env`, set `DB_PASSWORD` to the `blog_app` password from
step 2, and (optionally) `EMAIL_USER` / `EMAIL_PASS`. Never commit `.env`.

### 4. Run

```bash
npm run dev       # restarts on file changes
# or
npm start
```

Open http://localhost:3000.

### 5. Make yourself an admin

Sign up on the site and confirm your email (the link is printed in the terminal
if email isn't configured). Then, on the server:

```bash
npm run create-admin -- you@example.com
```

This command-line route is the only way to create the first admin (and to recover
if every admin is locked out). It needs access to the server and its `.env`, which
keeps "runs the server" and "is an admin on the website" as separate roles. Each
use is flagged in the audit log.

## Tests

```bash
npm run test:unit          # no database needed
npm test                   # unit + integration tests
```

The integration tests send real HTTP requests to the app and need their own
empty database:

```bash
psql -U postgres -c "CREATE DATABASE foodblog_test"
psql -U postgres -d foodblog_test -f db/schema.sql
psql -U postgres -d foodblog_test -v app_password="'test-password'" -f db/roles.sql
```

Create `.env.test` with the same keys as `.env`, but `DB_NAME=foodblog_test` and
`DB_PASSWORD=test-password`. The tests delete all data in that database each time
they run, so never point them at your real database.

Test plans with expected and actual results are in `docs/testing/`.

## Project structure

```text
config.js            Loads and checks configuration (refuses to start with missing/weak secrets)
index.js             Express app: middleware order, session, routes, error handling
db/                  Schema, least-privilege role, connection pool, user queries
middleware/          Auth & session checks, CSRF, rate limiting, security headers, uploads
routes/              auth, recipes, users (profiles/follow/block), account, admin
utils/               Crypto, passwords, TOTP, validation, mail, audit log, permissions
views/               EJS templates (no inline scripts or styles)
public/              CSS, client-side JS, images; uploads/ is created at runtime
scripts/             Secret generator and break-glass admin script
tests/               unit/, integration/ and manual/ attack pages
docs/                Security design and test plans
```

## Dependencies

Kept small on purpose. Each one is explained in `docs/security.md`.

| Package | Why |
|---|---|
| express | Web server and routing |
| express-session, connect-pg-simple | Server-side sessions stored in PostgreSQL |
| pg | PostgreSQL driver (parameterised queries) |
| ejs | Templates with automatic output escaping |
| bcrypt | Password hashing |
| multer | Reading multipart file uploads |
| nodemailer | Sending email |
| dotenv | Loading `.env` |

CSRF protection, rate limiting, security headers, TOTP, encryption helpers and
input validation are written by hand in this repository.
