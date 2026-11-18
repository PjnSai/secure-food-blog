# System security test plan

Automated tests are in `tests/integration/security.test.js` and `tests/integration/production.test.js` (run `npm test`).
Automated results below are from 18 Nov 2026: 145 of 145 tests passed (17 Nov: 131 of 131 on the development PC and in a separate clean environment). The tests were also validated by deliberately breaking each defence (see [test-validation.md](test-validation.md)).
Manual tests use the pages in `tests/manual/` and the browser's developer tools.
Fill in **Result** after each run and note any fix made because of a failure.

| ID | Threat | Test | Expected result | How | Result |
|---|---|---|---|---|---|
| ST-01 | Clickjacking / XSS | Request any page and inspect headers | CSP with `frame-ancestors 'none'` and `script-src 'self'`, `X-Frame-Options: DENY`, `nosniff`, no `X-Powered-By` | Auto || Pass (17 Nov 2026) |
| ST-02 | Session abuse | Browse as a visitor | No session cookie created | Auto || Pass (17 Nov 2026) |
| ST-03 | Account enumeration | Sign in with unknown email vs real email + wrong password | Identical status and page | Auto || Pass (17 Nov 2026) |
| ST-04 | Account enumeration (timing) | Time both cases above, 3 runs each | Average times within a factor of 2 | Auto || Pass (17 Nov 2026) |
| ST-05 | Account enumeration | Sign up with an existing vs a new email | Identical page (apart from the email typed) | Auto || Pass (17 Nov 2026) |
| ST-06 | Account enumeration | Forgot password for registered vs unknown email | Identical page | Auto || Pass (17 Nov 2026) |
| ST-07 | Brute force | 5 wrong passwords then the right one | Right password refused while paused; same message as a wrong password | Auto || Pass (17 Nov 2026) |
| ST-08 | Authentication | Correct password only | Not signed in until the emailed code is entered; wrong code refused | Auto || Pass (17 Nov 2026) |
| ST-09 | Authentication | Reuse an authenticator code in a second sign-in | Refused | Auto || Pass (17 Nov 2026) |
| ST-10 | Data at rest | Read the user row directly from the database | No plain-text email, password or authenticator secret; scrypt hash | Auto || Pass (17 Nov 2026) |
| ST-11 | Session fixation / theft | Inspect the cookie; compare session id before and after sign-in | `HttpOnly`, `SameSite=Lax`; id changes at sign-in | Auto || Pass (17 Nov 2026) |
| ST-12 | Session hijacking | Replay the cookie with a different User-Agent | Session ended, redirected to sign-in, event flagged | Auto || Pass (17 Nov 2026) |
| ST-13 | Session hijacking | Replay the cookie after logout | Not signed in | Auto || Pass (17 Nov 2026) |
| ST-14 | Access control | Ban a signed-in user | Their next request is signed out | Auto || Pass (17 Nov 2026) |
| ST-15 | SQL injection | `' OR 1=1; DROP TABLE recipes; --` in search, recipe id and login | No extra data, 404/401, tables unchanged | Auto || Pass (17 Nov 2026) |
| ST-16 | Stored XSS | Recipe title, description and comment containing `<script>` and `onerror` | Shown as text (`&lt;script&gt;`) | Auto || Pass (17 Nov 2026) |
| ST-17 | Reflected XSS | Script in the search box | Escaped | Auto || Pass (17 Nov 2026) |
| ST-18 | CSRF | Delete a recipe with no / a forged token | 403, recipe still exists | Auto || Pass (17 Nov 2026) |
| ST-19 | CSRF | Valid token but `Origin: https://evil.example` | 403 | Auto || Pass (17 Nov 2026) |
| ST-20 | CSRF (control) | Normal delete with a valid token | Works | Auto || Pass (17 Nov 2026) |
| ST-21 | IDOR | Another user edits/deletes my recipe by id | 404, recipe unchanged | Auto || Pass (17 Nov 2026) |
| ST-22 | Access control | Visitor and member open `/admin` | 401 and 403 | Auto || Pass (17 Nov 2026) |
| ST-23 | Separation of duties | Admin A requests a new admin; A approves; B approves | A's approval refused; B's approval works | Auto || Pass (17 Nov 2026) |
| ST-24 | Availability of admin | Only admin tries to step down | Refused | Auto || Pass (17 Nov 2026) |
| ST-25 | Log integrity | App database account updates/deletes `audit_log` | Permission denied | Auto || Pass (17 Nov 2026) |
| ST-26 | Malicious upload | Upload a script named `cat.jpg` with type `image/jpeg`; then a real PNG | Script refused (400); PNG saved under a random `.png` name | Auto || Pass (17 Nov 2026) |
| ST-27 | CSRF on uploads | Upload with a wrong token | 403, nothing saved | Auto || Pass (17 Nov 2026) |
| ST-28 | Blocking | Blocked user opens blocker's profile/recipe and comments | 404; comment not saved | Auto || Pass (17 Nov 2026) |
| ST-29 | Session hijacking | Copy a trust cookie to another account, and reuse it after the owner signs in again | Code still required in both cases | Auto || Pass (17 Nov 2026) |
| ST-30 | Account enumeration | Wrong password vs unknown email on a trusted browser | Identical responses | Auto || Pass (17 Nov 2026) |
| ST-31 | Separation of duties (database layer) | Update a request so the approver is the requester, directly in the database | Rejected by a CHECK constraint | Auto | Pass (17 Nov 2026) |
| ST-32 | Pixel flood | Upload a small PNG whose header claims 60000 x 60000 pixels | Rejected (400), nothing saved | Auto | Pass (18 Nov 2026) |
| ST-33 | Password guessing with a stolen session | 10 wrong passwords on "Request deletion", then the right one | 11th attempt refused (429) even with the right password; nothing changed; flagged once; other accounts unaffected | Auto | Pass (18 Nov 2026) |
| ST-34 | Session table flooding | Load the sign-in page; then sign in | Signed-out session lasts 1 hour; signed-in session 8 hours | Auto | Pass (18 Nov 2026) |
| ST-35 | Memory exhaustion via uploads | Hold 4 uploads open, send a 5th; release them, send again | 5th refused (503, Retry-After 30); accepted once the others end | Auto | Pass (18 Nov 2026) |
| PT-01 | HTTP downgrade (production) | Plain-HTTP request with a fake Host header | 308 redirect to the configured https:// address, not the fake host | Auto | Pass (17 Nov 2026) |
| PT-02 | Transport security (production) | HTTPS response headers | HSTS (1 year) and `upgrade-insecure-requests` | Auto | Pass (17 Nov 2026) |
| PT-03 | Session hijacking (production) | Session cookie attributes | `__Host-` prefix, Secure, HttpOnly, SameSite=Lax, no Domain | Auto | Pass (17 Nov 2026) |
| PT-04 | Information leakage (production) | Error page | No stack traces or file paths | Auto | Pass (17 Nov 2026) |
| PT-05 | Availability (production) | Health check over plain HTTP | 200 "ok" (not redirected) | Auto | Pass (17 Nov 2026) |
| PT-06 | Fail-safe start-up | Start in production with http:// address, no email settings, short pepper, remote database without TLS | Refuses to start with a clear message each time | Auto | Pass (17 Nov 2026) |
| PT-07 | Search flooding / log flooding (limits on) | 80 searches in a row | First 60 allowed, rest 429; browsing without a search still works; one log row for the 20 refusals | Auto | Pass (18 Nov 2026) |
| MT-01 | Clickjacking | Open `tests/manual/clickjack-test.html` while the site runs | Frame stays empty; console shows the CSP/X-Frame-Options refusal | Manual | |
| MT-02 | CSRF | Sign in, then open `tests/manual/csrf-attack.html` and click the button | Request blocked (403 "Request blocked" page); recipe not deleted | Manual | |
| MT-03 | Cookie theft via XSS | In developer tools console run `document.cookie` while signed in | Session cookie not shown (HttpOnly) | Manual | |
| MT-04 | Inline script | Developer tools console: `document.body.insertAdjacentHTML("beforeend", "<img src=x onerror=alert(1)>")` | No alert; console shows a CSP violation | Manual | |
| MT-05 | Rate limiting | Submit the sign-in form 21 times quickly | "Too many requests" page (429) | Manual | |
| MT-06 | Idle timeout | Sign in, wait 16 minutes, click a link | Signed out with the inactivity message | Manual | |
| MT-07 | Audit log | After the tests above, open Admin → Audit log → Flagged only | Lockouts, CSRF rejections, session integrity failures, upload rejections listed | Manual | |
