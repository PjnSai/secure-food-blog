# Roadmap

Where the project is and what comes next.

## Done

- [x] Core blog: registration, sign-in, search, add/edit/delete recipes
- [x] Mitigations for account enumeration, session hijacking, SQL injection, XSS and CSRF
- [x] Clickjacking and denial-of-service protection
- [x] Encryption at rest, salted and peppered password hashing, two-factor sign-in
- [x] Comments, following, blocking, reporting, account settings
- [x] Admin role with moderation, audit log and two-admin approval
- [x] Unit, functional and security tests; CI with dependency audit
- [x] Production configuration: TLS checks, proxy support, HTTPS redirect, health check, graceful shutdown
- [x] Account recovery: recovery codes, admin-assisted 2FA removal, break-glass scripts
- [x] Password rules from NIST SP 800-63B-4 and NCSC
- [x] Trusted browsers for members (14 days)
- [x] Tests validated by deliberately breaking each defence (N1-N116 and the M series, see docs/testing/test-validation.md)
- [x] Limits and abuse controls reviewed for every feature (rate limits, daily limits, paging, size and memory limits)
- [x] Live on Render, Neon and Mailjet free plans, with daily budgets that keep each one inside its allowance
- [x] One account per inbox (`you+1@` and `you@` count as one)
- [x] Docker (app, database, test runner) and a container job in CI with an image scan
- [x] Security workflow (CodeQL, Gitleaks, ZAP, SBOM, Scorecard), daily live check, Dependabot for npm, actions and Docker

## Next: deploy

See `DEPLOYMENT-CHECKLIST.md` for the step-by-step free-tier setup. Note: Render's free web services block SMTP, so email goes over Mailjet's HTTPS API (`MAILJET_API_KEY`, `MAILJET_SECRET_KEY`).

1. **Hosting.** Pick a Node host (e.g. Render, Railway, Fly.io) and a managed
   PostgreSQL (e.g. Neon, Supabase, the host's own). Set the environment variables
   from `.env.example` with `NODE_ENV=production`, `TRUST_PROXY=3` (Render), `DB_SSL=require`.
2. **Database setup.** Run `db/schema.sql` and `db/roles.sql` as the owner account;
   give `blog_app` a strong password; use `blog_app` in `DATABASE_URL`.
3. **Email.** Move from a Gmail app password to a transactional SMTP provider
   (e.g. Resend, Postmark, Amazon SES) with SPF, DKIM and DMARC set up on your domain.
4. **Photo storage.** Photos are stored in the database (table `images`), so they
   survive redeploys on hosts with no persistent disk. At larger scale, move them
   to object storage (e.g. Cloudflare R2, S3) behind `middleware/upload.js`, which
   is the only place that reads or writes them.
5. **Edge protection.** Put the site behind a CDN/WAF (e.g. Cloudflare) for
   large-scale DDoS protection and caching of static files.
6. **First admin.** Run `npm run create-admin -- you@example.com` once on the server.

## Later: hardening

Done since: trigram search index, audit-log retention, automatic account
deletion after the grace period, long rate-limit windows saved across
restarts, browser check (proof of work, optional Turnstile) on sign-up,
sign-in and forgot password, session-free signed-out forms.

- Shared rate-limit store (PostgreSQL table or Redis) if running more than one server
- Re-encode uploaded images (strip all metadata, normalise format)
- Transparent `PEPPER` rotation (needs a "verify with old pepper, re-hash with new" step at sign-in; `ENCRYPTION_KEY` and `EMAIL_INDEX_KEY` rotation is done: `npm run rotate-keys`)
- Passkeys (WebAuthn) as a sign-in option
- Moderator role (between member and admin) if the community grows

## Later: DevOps and security tooling (all free)

Already running: GitHub Actions tests on every push (Render deploys only after
they pass), the same tests inside Docker, a Dockerfile lint and an image scan
(Trivy), npm audit, Dependabot (npm, actions, Docker), CodeQL code scanning,
Gitleaks secret scan, dependency review on pull requests, an SBOM, an OWASP ZAP
baseline scan of a copy of the app started inside the job, OpenSSF Scorecard,
and a daily check of the live site. How to handle their results:
`docs/maintenance.md`.

- Outside uptime check (optional, see `docs/maintenance.md`)
- Mutation testing (Stryker): automates the deliberate-break checks
- Pin every GitHub Action to a commit hash (raises the Scorecard score)
- Sign the Docker image (cosign, keyless) and publish it to GitHub Container Registry
- Load test the Docker stack (k6) to check the capacity figures
- Threat model (OWASP Threat Dragon, STRIDE) and an incident runbook
- Branch protection on `main`: changes only through pull requests with passing checks
- Code coverage report in CI (`node --test --experimental-test-coverage`)
- A staging service (second free Render service + Neon branch) that deploys from a `staging` branch
- Lint and format checks (ESLint with `eslint-plugin-security`)
- Signed commits (SSH signing key on GitHub)

## Later: features (each with the limits it needs)

Every new feature is a new way to abuse the site or use up a free allowance.
Each idea below lists what it adds, the risks it brings, and the limits and
mitigations it must ship with. Values are starting points for the free-tier
profile: put each in `utils/limitConfig.js` with its reason, and give each
protection a test that fails without it.

| Feature | Why | New risks | Limits and mitigations | Free-tier cost |
| --- | --- | --- | --- | --- |
| Download my data (JSON) | UK GDPR right of access and portability | Big downloads use Render data; another person's data (IDOR) | Own account only; password re-entry; 1 a day; text only, photos listed by name; built on request, never stored; capped at 1 MB and counted in the member's data allowance | Data only, about 50 KB per download |
| Change email address | People change providers | Account takeover; enumeration; a second account per inbox | Password re-entry and second factor; confirm the new address by link (24 h) and email the old one; 1 change a week; one-account-per-inbox check; same reply whether or not the address is taken; ends other sessions | 2 emails per change |
| Edit a comment | Fix typos | Changing a comment after replies; spam edits | Edit within 15 minutes; 5 edits an hour; "edited" label; same escaping and length limit | None |
| Comment replies | Conversations | Deep threads, big pages | One level of replies only; same comment caps; replies count in the 50-per-page limit | Small rows |
| Ratings (1 to 5 stars) | Feedback for cooks | Vote stuffing with many accounts; rating your own recipe | One per member per recipe (primary key); not your own; accounts under 7 days old can't rate; counted in the write limit; the average only shows from 3 ratings; rows go with the recipe | One small row each |
| Recipe collections (named lists) | Organise saved recipes | Table growth; offensive names | 10 lists per account, 50 recipes each; names validated like titles; private by default | Small rows |
| In-app notifications (new comment, new follower) | People come back | Table growth; spam through notifications | Newest 100 per account; removed after 30 days by housekeeping; none from blocked users; no email | Small rows |
| Weekly email digest (opt-in) | Reminders | Uses the email budget; unwanted mail | Opt-in only; at most 1 a week; sent only when over half the day's email budget is left; one-click unsubscribe with a signed link | Up to 1 email per opted-in member a week |
| Passkeys | Sign-in that phishing can't steal | Adding a passkey to a stolen session | Up to 5 per account; adding one needs password re-entry and the second factor; owner emailed; listed with remove buttons | None |
| Recent sign-ins on the Account page | People spot a stranger | Showing too much | Last 20 sign-ins from the audit log; address shortened (first two parts); browser name only | None (reads existing rows) |
| Moderator role | Help with reports | A moderator abusing power | Can hide content and suspend up to 7 days, not ban or delete; can't act on admins; 30 actions an hour; every action audited; given only through the two-admin rule | None |
| Strip photo metadata on the server | Phone photos can carry GPS location | A parser bug; CPU at 0.1 CPU | Remove EXIF/XMP segments without re-encoding (no new dependency); fail closed on anything odd; size and pixel caps stay | Small CPU per upload |
| Ingredient suggestions while typing | Easier search | A query per keystroke | A static list of the 200 most used ingredients, rebuilt hourly by housekeeping and sent once (cached); no database query per key | One small file |
| Shopping list from recipes | Useful in the shop | Database growth | Kept in the browser only (localStorage); nothing stored on the server | None |
| Read-only public API (JSON) | Practice for API security; other apps | Scraping; data exposure | Members create one key each; 100 requests a day per key; same page size and deepest page; public recipes only, no emails; keys stored hashed; CORS off | Data per request |
| Contact the admins form | Questions and complaints | Spam | Members only; 3 a day; stored, not emailed; removed after 90 days | Small rows |
| Compress and cache legal pages, CSS and JS | About 3 times less data | BREACH on compressed pages with secrets | Only pages with no form token or personal data (tested); HTML with forms stays uncompressed | Saves data |
| Static legal pages on GitHub Pages | Cost Render nothing | Two addresses; pages drifting from settings | Built by a workflow from the same templates and settings; Render routes redirect | Saves data |
