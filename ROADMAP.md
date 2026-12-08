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
- [x] Tests validated by deliberately breaking each defence (55 checks)
- [x] Limits and abuse controls reviewed for every feature (rate limits, daily limits, paging, size and memory limits)

## Next: deploy

See `DEPLOYMENT-CHECKLIST.md` for the step-by-step free-tier setup. Note: Render's free web services block SMTP, so set `BREVO_API_KEY` there.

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

- Shared rate-limit store (PostgreSQL table or Redis) if running more than one server
- Trigram index (`pg_trgm`) for search once there are many recipes
- Re-encode uploaded images (strip all metadata, normalise format)
- Scheduled audit-log retention job run by the database owner (e.g. keep 1 year,
  remove IP addresses after 90 days)
- Automatic completion of account-deletion requests after a grace period
- Transparent `PEPPER` rotation (needs a "verify with old pepper, re-hash with new" step at sign-in; `ENCRYPTION_KEY` and `EMAIL_INDEX_KEY` rotation is done: `npm run rotate-keys`)
- Passkeys (WebAuthn) as a sign-in option
- Moderator role (between member and admin) if the community grows

## Later: features

- Change email address (with confirmation to both old and new addresses)
- Ratings and saved/favourite recipes
- Ingredient-based search suggestions
- Recipe drafts
