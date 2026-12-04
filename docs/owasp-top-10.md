# OWASP Top 10 coverage

How the site addresses each category in the OWASP Top 10 for 2021 and 2025.
Test ids refer to `docs/testing/` (UT = unit, FT = functional, ST = security,
MT = manual).

## OWASP Top 10:2025

| # | Category | Mitigations | Tests |
|---|---|---|---|
| A01 | Broken Access Control (now includes SSRF) | Role checks on every admin route; ownership condition inside each UPDATE/DELETE; random UUIDs; blocked users get the same 404 as missing pages; CSRF protection; admins can't act on other admins without the two-admin process; the server never fetches user-supplied URLs (only a fixed breached-password API) | ST-18-24, ST-28, FT-12, FT-22 |
| A02 | Security Misconfiguration | Hand-set security headers (CSP, frame-ancestors, nosniff, Referrer-Policy, Permissions-Policy, COOP/CORP, HSTS in production); start-up refuses missing/weak secrets, plain-HTTP base URL or untrusted DB connection in production; generic error pages; `X-Powered-By` off; dotfiles not served | ST-01, UT-19, FT-26 |
| A03 | Software Supply Chain Failures | 8 runtime dependencies, no compiled add-ons, no CDN scripts or fonts; lockfile + `npm ci`; `npm audit` in CI; Dependabot; deprecated packages removed | CI |
| A04 | Cryptographic Failures | scrypt + salt + pepper for passwords; AES-256-GCM with column binding for personal data; keyed blind index; random 256-bit tokens, stored only as hashes; TLS required in production (HSTS, secure cookies, DB TLS, SMTP TLS) | UT-01-06, UT-11-16, ST-10 |
| A05 | Injection | Parameterised SQL everywhere; LIKE wildcards escaped; EJS output escaping + strict CSP; email header injection blocked by validation; only YouTube ids stored | ST-15-17, UT-23-27, FT-09 |
| A06 | Insecure Design | Threat-led design documented in `docs/security.md`; temporary (not permanent) lockout; per-email email limits; two-admin rule; break-glass recovery outside the website; [limits and abuse controls](security.md#limits-and-abuse-controls) for every feature: daily limits per account (recipes, comments, open reports), password re-entry limited per account, every list paged, upload memory cap, pixel-flood check | ST-07, ST-23-24, ST-32-35, FT-23-24, FT-41-43, PT-07 |
| A07 | Authentication Failures | Second factor on every sign-in (email code or TOTP); passwords of 8+ characters (NIST SP 800-63B-4 allows 8 because a second factor is always required: code, app, or a hashed, rotating trusted-browser secret) checked against breaches and site-specific words; enumeration-safe messages and timing; lockout and rate limits; session regeneration, timeouts and revocation; email confirmation | ST-03-14, FT-01-06, FT-17-19 |
| A08 | Software or Data Integrity Failures | No third-party scripts; signed session cookies; GCM authentication tags detect tampered data; uploads verified by content; lockfile integrity hashes; CI runs tests before merge | UT-03, ST-26, FT-07 |
| A09 | Security Logging and Alerting Failures | Append-only audit log enforced by database permissions; flagged events on the admin dashboard; email alert to admins on bursts of flagged events; admins emailed on every admin-change request | ST-25, FT-21, MT-07 |
| A10 | Mishandling of Exceptional Conditions | Central error handler with generic messages; async errors always caught; fail-closed choices (breach check, limiter table, start-up config, password hash parsing, unreadable image sizes); malformed images/hashes handled without crashing; under load, uploads get "busy, try again" instead of exhausting memory, and a flood of refused requests is logged once; crash = log, shut down cleanly, restart | UT-16, UT-20, UT-21, UT-32, UT-34, FT-26, ST-35, PT-07 |

## OWASP Top 10:2021

| # | Category | Where it's covered |
|---|---|---|
| A01 | Broken Access Control | 2025 A01 |
| A02 | Cryptographic Failures | 2025 A04 |
| A03 | Injection (incl. XSS) | 2025 A05 |
| A04 | Insecure Design | 2025 A06 |
| A05 | Security Misconfiguration | 2025 A02 |
| A06 | Vulnerable and Outdated Components | 2025 A03 |
| A07 | Identification and Authentication Failures | 2025 A07 |
| A08 | Software and Data Integrity Failures | 2025 A08 |
| A09 | Security Logging and Monitoring Failures | 2025 A09 |
| A10 | Server-Side Request Forgery | No user-supplied URL is ever fetched by the server. Video links are reduced to an id; the only outbound request is to a fixed address (`api.pwnedpasswords.com`) with a 5-character hash prefix. |

Other attacks outside the Top 10 (host header injection, downgrade, race conditions, parameter pollution, ReDoS and more) are covered in [security.md](security.md#other-attacks-considered).
