# Free-tier deployment checklist

Only what is needed to set up and run this app on free hosting. Checked against provider pages on 4 Dec 2026; free plans change often, so re-check the limits before you rely on them (`LC-21` in `tests/unit/limit-config.test.js` holds the figures).

## Recommended stack

| Part | Choice | Why |
|---|---|---|
| Web app | **Render** free web service (Node runtime, no Docker needed) | Runs the Express app as it is; HTTPS and a health check included. Free instance: 0.1 CPU, 512 MB, 750 hours a month, sleeps after 15 idle minutes. The free (Hobby) workspace includes **5 GB of outbound data a month**; without a payment method, going over suspends the site for the rest of the month, so the app stops at 150 MB a day |
| Database | **Neon** free Postgres | 1 GB, 100 CU-hours and 5 GB transfer a month, no expiry, scales to zero after 5 minutes. The app caps database time at 12 hours a day |
| Email | **Brevo** (300 a day) or **Mailjet** (200 a day), sent through their **HTTPS API** | Render's free tier blocks SMTP, so an API is required. Set `BREVO_API_KEY`, or `MAILJET_API_KEY` and `MAILJET_SECRET_KEY` (and `MAIL_PROVIDER` only if both are set). The app stops at 150 a day by default (under Mailjet's 200); with Brevo you may raise `LIMIT_EMAIL_DAILY_BUDGET` to 250. It's an environment setting, not in Admin > Settings |
| DNS, CDN, WAF | **Cloudflare** free (optional, needs a domain) | DNS, caching, DDoS protection. Caching photos and styles there would take most of the data off Render's 5 GB |

Run `npm run capacity` for what this supports: about 100 daily active people in a typical pattern (33 if every visitor is new and everything goes wrong at once), set by Render's 5 GB of data and Neon's compute hours; around 200 people can be browsing at the same moment before the 0.1 CPU slows pages.

## 1. Before you deploy (one-off)

- [ ] **Push the code to GitHub** (private or public). Check `.env` and `.env.test` are not tracked (`git ls-files | grep env` shows only `.env.example`).
- [ ] **Generate production secrets** on your PC with `npm run secrets`. Save all four values in a password manager. Losing `ENCRYPTION_KEY`, `EMAIL_INDEX_KEY` or `PEPPER` makes existing data unreadable and passwords invalid.
- [ ] **Create a Neon project** and copy the **direct** connection string (host without `-pooler`). Reason: the app sets `statement_timeout` as a connection startup setting, which poolers can reject. I have not tested the pooled string.
- [ ] **Create the schema** on Neon with the owner login: run `db/schema.sql`, then `db/roles.sql`, then `MIGRATE_DATABASE_URL=<owner string> npm run migrate` (records the migrations, so later ones are picked up automatically). Set a strong password for the `blog_app` role (`ALTER ROLE blog_app PASSWORD '...'`). For an existing database, `npm run migrate` applies 007 (saved rate limits and search indexes), then re-run `db/roles.sql`.
- [ ] **Fix Neon's compute size at 0.25 CU** (Branch > Compute > Edit: minimum and maximum both 0.25). Free compute can autoscale to 2 CU, which would use the 100 CU-hours eight times faster than the app's 12-hours-a-day budget assumes.
- [ ] **Use `blog_app` in the app's `DATABASE_URL`**, not the owner login.
- [ ] **Brevo**: create an account, verify a sender address (ideally a domain with SPF and DKIM), and create an API key. Without a verified sender, mail goes to spam or is refused.
- [ ] **Create the Render web service** from the repo. The simplest way is "New > Blueprint" using `render.yaml` (free plan, build, start, health check and the fixed settings are filled in; it asks you for the secrets). Or by hand: build `npm ci`, start `npm start`, health check path `/healthz`, Free. Pick the region nearest the Neon region.
- [ ] **Set these environment variables on Render**:
  - `NODE_ENV=production`
  - `APP_BASE_URL=https://<your-service>.onrender.com` (https, no trailing slash)
  - `TRUST_PROXY=3` (Render's own proxy chain has three hops before the visitor; check the Network page)
  - `DATABASE_URL=...` (the `blog_app` string) and `DB_SSL=require`
  - the four secrets from `npm run secrets`
  - `BREVO_API_KEY` and `MAIL_FROM` (the verified sender)
  - `DEPLOY_PROFILE=free-tier`
  - `LIMIT_DB_POOL_MAX=5` (the free-tier default already)
- [ ] **Order for the first account, then close sign-ups.** Sign-ups start open, and the first admin must sign up like anyone else, so do this straight after the first deploy: sign up with your own email, confirm it, run `create-admin` (next step), sign in and set up your authenticator, then at Admin > Settings turn **New sign-ups accepted** off. While it is off, the sign-up page shows a short notice instead of a form (no session is created), every "Sign up" link disappears, and a crafted sign-up post still gets a 503. Signing in, email codes, password resets and email confirmation for existing accounts carry on as normal. Turn it back on in the same place when you want to open the site up (then see the UK legal steps in section 6).
- [ ] **Create the first admin from your PC**, not Render: Render's free tier has no shell. Run `npm run create-admin -- you@example.com` locally with a `.env.production` (kept outside the repo, never committed) that holds the same secrets and the production `DATABASE_URL`. Do the same for `npm run reset-2fa` and `npm run reset-link` if you ever need them.
- [ ] **Turn on 2FA for that admin** straight away and save the recovery codes.

## 2. First checks on the live site

- [ ] `https://<site>/healthz` shows `ok`.
- [ ] Sign up with a real address: the confirmation email arrives (not in spam).
- [ ] Sign in: the emailed code arrives and works.
- [ ] **Admin > Settings**: "Your address as the app sees it" shows your real public IP, not a Render address. If it is wrong, change `TRUST_PROXY` (3 on Render as measured on 8 Dec 2026: the header showed visitor, Cloudflare, Render internal; 4 if you add your own Cloudflare in front) until it is right. Wrong value = every visitor shares one rate limit, or the limit can be dodged.
- [ ] Response headers: HSTS, CSP and `__Host-` cookie present (browser dev tools, Network tab).
- [ ] Try five wrong 2FA codes on a test account: it pauses.
- [ ] Open a missing page: the custom 404 shows.
- [ ] Run `npm run capacity` with your measured hash time (time one sign-in in the logs) as `CAP_HASH_MS`.

## 3. Things the free tier will do to you (know them, plan around them)

- **Sleeps after 15 minutes** without traffic; the first request afterwards takes about a minute. The database also sleeps (Neon: after 5 minutes idle). Expect slow first loads.
- **Do not set up an uptime pinger.** Pinging every 14 minutes keeps the app awake, and the app keeps Neon awake, which burns Neon's 100 compute-hours a month in about 17 days at 24/7. Awake all month = out of hours = database suspended until next month.
- **Photos are stored in the database**, so they survive restarts and redeploys. They share Neon's free 1 GB with everything else, so the app caps them (free-tier profile: 90 KB a photo after the browser shrinks it, plus a 10 KB thumbnail for recipe cards, 2 MB an account, 450 MB for the whole site, sized so 200 full accounts fit; all adjustable in Admin > Settings). Neon free also allows about 5 GB of data transfer a month; browsers keep photos for 7 days, which keeps this low. Run `npm run import-uploads` once if you have photos from local development that you want to keep.
- **While asleep, Render answers `/robots.txt` itself** with "disallow all". Search engines may treat the site as closed if they arrive then. Not a problem for a portfolio demo.
- **In-memory rate limits reset** on restart. Account lock-outs, the 2FA pause and the email budget are in the database and survive.
- **Bots.** On a public site, bots can use up compute hours without ever signing in. The app keeps search engines out (`robots.txt`, `noindex`, 403 for known crawlers), serves signed-out pages from a 15-minute memory cache so the database can sleep, and stops building signed-out pages from the database after 3,000 a day or 4 hours of database-awake time a day (then visitors see a "busy today" page until midnight UTC; members and sign-in are unaffected). If you share the link widely (a job application round, say) and see the "busy" page, raise `anonPagesPerDay` / `anonAwakeMinutesPerDay` for the day in Admin > Settings. Set `ALLOW_INDEXING=1` only if you want search engines to list the site.
- **Hitting a Neon limit suspends the database** until the next month (compute hours) or until you free space (storage). Check usage in the Neon dashboard weekly.
- **Render free Postgres expires** (30 days, per Render's docs as I read them). Don't use it; use Neon.
- **Render may suspend a free service** that sends an unusually large amount of data out.
- **No SSH, no persistent disk, no private network** on the free web service.

## 4. Ongoing (monthly or per release)

- [ ] **Back up the database**. Neon free keeps only a short history (6 hours at the time of writing). Run `BACKUP_DATABASE_URL=<owner string> npm run backup` (needs the PostgreSQL client tools; writes to `backups/`, which git ignores) regularly and keep the file somewhere private. Also keep the four secrets backed up separately: a database backup is useless without them.
- [ ] **Regions match the privacy notice**: Render service in Frankfurt (`render.yaml` sets it), Neon project in AWS London (eu-west-2). If you choose others, update `views/privacy.ejs`.
- [ ] **Set `OPERATOR_NAME` and `SECURITY_CONTACT`** on Render (production won't start without them); open `/privacy` and `/terms` and check they're right.
- [ ] **ICO fee**: run the [ICO self-assessment](https://ico.org.uk/for-organisations/data-protection-fee/self-assessment/) and pay the fee if it says you must.
- [ ] **Online Safety Act**: complete `docs/legal/online-safety-risk-assessment.md` within three months of launch; review reports regularly.
- [ ] **Keeping it awake is optional**: an uptime pinger on `/healthz` doesn't use Neon time (the health check skips the database when nobody has visited for 5 minutes), but it uses about 744 of Render's 750 free hours. The app handles cold starts without one (see README, Sleeping and waking, and `docs/maintenance.md`).
- [ ] **Apply new migrations before deploying code that needs them**: `MIGRATE_DATABASE_URL=<owner string> npm run migrate` (add `-- --list` to preview). Re-run `db/roles.sql` if a migration adds a table. Make migrations backward compatible so the old code still works for the minutes between steps. Use the owner login only on your PC; never put it in Render.
- [ ] **Handle Dependabot pull requests every week** (steps in `docs/maintenance.md`): merge when every check is green, then `git pull` and `npm ci` on your PC before your next change.
- [ ] **Review flagged audit events** in Admin > Audit log (filter "Flagged only").
- [ ] **Set the reset days** in Admin > Settings (`renderResetDay`, `neonResetDay`) to the days Render and Neon reset your monthly usage, so unused days carry over correctly. Today's use of every budget is on the admin dashboard; the daily figures and stages are in `docs/limits.md` (Daily budgets).
- [ ] **Check your email provider's daily count** is well under its cap (Brevo 300, Mailjet 200). The app stops at 150 unless you change `LIMIT_EMAIL_DAILY_BUDGET`.
- [ ] **Check Neon compute hours and storage**; lower the limits in Admin > Settings if you are near a cap.

## 5. Gaps found and fixed in this pass

- Render's free tier blocks all outbound SMTP: added Brevo HTTPS API sending (`BREVO_API_KEY`), and Mailjet's (`MAILJET_API_KEY`, `MAILJET_SECRET_KEY`).
- Providers with their own database certificate authority (Aiven, Supabase) failed verification: added `DB_SSL_CA`. Verification stays on.
- Error page only had a "Home" button: now also "Browse recipes" and "Sign in" (when signed out).
- No `robots.txt`: added, keeps sign-in, account and admin pages out of search results.
- CI ran one Node version and could hang: now runs Node 22 (20 reached end of life), has a timeout, and cancels superseded runs.
- Capacity default for Neon storage updated to 1 GB (Neon raised it in October 2026).
- No migration runner: added `npm run migrate` (records applied migrations, one transaction each, `--list` to preview) and a CI check for it.
- No privacy notice: added `/privacy` (what is kept, retention periods read from the live settings, who else handles data, your rights, basic site rules), linked from the footer. It is a plain-language summary, not legal advice: check it says what you want, and add a contact address (`SECURITY_CONTACT` or `MAIL_FROM`).
- No backup routine: added `npm run backup` (pg_dump wrapper, password kept out of the process list).
- Render setup by hand was error-prone: added `render.yaml` (blueprint).
- Bots could use up the free database's compute hours with signed-out page views: added `robots.txt` disallow-all and `noindex`, a 403 for named AI/SEO crawlers (search engines too unless `ALLOW_INDEXING=1`), a memory cache for signed-out pages (home, browse, recipe) that costs the database nothing, and a daily budget (views and awake-time) for signed-out database-built pages. 35 tests (`tests/unit/bot-control.test.js`, `tests/integration/bots.test.js`).
- New tests: migration file selection, privacy page, robots.txt, 404 page links.

## 6. Still open (decide when needed)

- [ ] **Read and adjust `/privacy`** before going public, and set a contact address.
- [ ] **Migrations at deploy time**: `npm run migrate` is manual. Render's free tier has no pre-deploy command, so keep running it from your PC before each release.
- [ ] **Account deletion** is manual (an admin completes it). Fine at small scale.
- [ ] **Shared rate-limit store** only if you ever run more than one instance (see Redis below).
- [x] **CSP reporting** (`/csp-report`, see `docs/security.md`) and **key rotation** (`npm run rotate-keys`, procedure in `docs/security.md`) are built. `PEPPER` cannot be rotated without forcing password resets.

## 7. Other hosts considered

| Option | Verdict for this app |
|---|---|
| **Render** (web) | Best fit: runs the app unchanged. Costs: sleeps, no disk (photos are in the database instead), SMTP blocked (solved with the API) |
| **Google Cloud Run** | Works (2 million requests, 180,000 vCPU-seconds and 360,000 GiB-seconds a month free; scales to zero, usually quicker to wake than Render). Needs a billing card, so set a budget alert and `--max-instances=1`. With default billing the CPU is throttled between requests, so the 60 s settings refresh and hourly clean-up don't run reliably. A fair second choice |
| **Neon** (database) | Best default: 1 GB, 100 compute-hours a month, no expiry. Limit is the hours |
| **Aiven** free Postgres | 1 GB, 1 CPU, 1 GB RAM, **no compute-hours cap**, but only 20 connections, may be powered off when idle (you get a notice and switch it back on by hand), and Aiven may change its region. Needs `DB_SSL_CA`. Good if Neon's hours are your limit and traffic is steady |
| **Supabase** free Postgres | 500 MB, **pauses after 1 week of inactivity**, 2 projects. Too fragile for an app that may sit idle |
| **Cloudflare Pages / Workers** | **Not suitable** for this app: the free Workers CPU limit is 10 ms per request and the runtime is not Node, so Express and scrypt hashing can't run. Use Cloudflare for DNS, caching and R2 only |
| **Upstash Redis** | **Not needed now.** Free: 256 MB, 500,000 commands a month. Only worth it for a shared rate-limit store across several instances |
| **Docker** | **Not needed now.** Render and Cloud Run (source deploy) both build Node apps without a Dockerfile. Add one only if you want identical local, CI and production environments or move to a host that needs an image |

## 8. CI/CD (already set up in `.github/workflows/ci.yml`)

- Runs on every push to `main` and every pull request: `npm ci`, `npm audit` (production dependencies, high severity), builds a PostgreSQL 16 test database from `db/schema.sql` and `db/roles.sql`, then `npm test` (unit, functional, security and production-mode tests) on Node 22.
- **To make it protect `main`**: GitHub > Settings > Branches > require the CI check to pass before merging.
- **To deploy only after CI passes**: in Render, set Auto-Deploy to wait for CI (or use a deploy hook called from a final workflow job).
- **Known gap**: CI builds the database fresh from `schema.sql`, so it doesn't prove a migration applies to an older database. Until a migration test exists, apply each migration to a copy of your real database first.
- Tests worth adding with each new feature: an unlimited-use check (a new route has a rate limit), an access-control check (members and visitors refused), and a limit/kill-switch check like those in `tests/integration/abuse.test.js`.

## Sources

- Render free tier: https://render.com/docs/free
- Render SMTP block: https://render.com/changelog/free-web-services-will-no-longer-allow-outbound-traffic-to-smtp-ports
- Neon free plan: https://neon.com/faqs/free-plan-limits-and-quotas
- Aiven free PostgreSQL: https://aiven.io/docs/products/postgresql/concepts/pg-free-tier
- Supabase pricing: https://supabase.com/pricing
- Cloud Run pricing: https://cloud.google.com/run/pricing
- Upstash Redis pricing: https://upstash.com/pricing/redis
- Cloudflare Workers limits: https://developers.cloudflare.com/workers/platform/limits/

## 8. Cloudflare in front (optional, free, needs a domain)

Worth doing as soon as you have a domain: Cloudflare caches photos, styles and scripts at its edge, so most of the data no longer counts against Render's 5 GB a month, and it absorbs large floods the app can't.

- [ ] Add the domain to Cloudflare (free plan). Add a CNAME for the site's name (for example `blog`) pointing at `<your-service>.onrender.com`, **DNS only (grey cloud)** at first.
- [ ] In Render, add the custom domain to the service and wait until it is verified and has a certificate. Then switch the CNAME to **Proxied (orange cloud)**.
- [ ] Cloudflare SSL/TLS mode: **Full (strict)**. Turn on "Always Use HTTPS".
- [ ] Generate a long random value (`npm run secrets` prints suitable ones) and create a **Request Header Transform Rule**: for every request to the site, set header `x-origin-secret` to that value. Put the same value in Render as `ORIGIN_SECRET`. Requests that skip Cloudflare are then refused (403), so nobody can fake their address.
- [ ] In Render: set `APP_BASE_URL=https://blog.<your-domain>`, `TRUST_PROXY=4` (check the Network page), and **disable the onrender.com subdomain** (Settings > Custom Domains).
- [ ] Check Admin > Settings: "Your address as the app sees it" must show your own public IP, not a Cloudflare one.
- [ ] Leave Cloudflare's default caching as it is: it caches images, CSS and JS and never HTML, which is what this app needs (pages carry sign-in state and form tokens). Don't add a "cache everything" rule.
- [ ] Note: a deleted photo can stay in Cloudflare's cache for up to 7 days (the photo's cache lifetime); purge it in the dashboard if someone asks for it to go at once.

## 9. CI/CD (how updates go live)

- GitHub Actions (`.github/workflows/ci.yml`) runs on every push to `main` and every pull request: `npm audit`, the migration-runner check, and all tests on Node 22 against a real PostgreSQL 16.
- `render.yaml` sets `autoDeployTrigger: checksPass`: Render deploys a push to `main` only after every CI check on that commit has passed. A failing test means nothing is deployed. (For a service created by hand, set Settings > Auto-Deploy to "After CI Checks Pass".)
- Render routes traffic to a new version only after its health check passes, so a version that can't start never replaces the running one.
- Workflow for each change: work on a branch, open a pull request, wait for CI, merge to `main`. If the change has a migration, apply it from your PC **before** merging (migrations are written so the old code still works with the new schema).
- Roll back: Render dashboard > the service > Events > Rollback (the free plan keeps the two previous deploys), or `git revert` the bad commit on a new branch and merge it through a pull request (`main` only accepts pull requests).
