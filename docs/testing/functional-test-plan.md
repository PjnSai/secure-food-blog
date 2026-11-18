# Functional test plan

Checks that every feature works end to end through the website, with a real
database. Automated tests are in `tests/integration/features.test.js` (`npm test`).
Automated results below are from 18 Nov 2026 (145 of 145 tests passed). The tests were validated by deliberately breaking the code they protect: see [test-validation.md](test-validation.md).

| ID | Feature | Test | Expected | Result |
|---|---|---|---|---|
| FT-01 | Registration & sign-in | Sign up, try to sign in before confirming, confirm by email link, sign in with emailed code; reuse the link | Blocked before confirming; signed in after; link works once || Pass (17 Nov 2026) |
| FT-02 | Registration | Short password, mismatched passwords, invalid email | Clear error for each; typed name kept || Pass (17 Nov 2026) |
| FT-03 | Sign-in | Sign in with password + authenticator app code | Signed in || Pass (17 Nov 2026) |
| FT-04 | Sign-out | Sign out | Session ended || Pass (17 Nov 2026) |
| FT-05 | Sign-in | Ask for a new code within a minute | "Please wait" (429) || Pass (17 Nov 2026) |
| FT-06 | Password reset | Request link, open it, set a new password, reuse link, sign in with old and new passwords | Works once; other sessions ended; only new password works || Pass (17 Nov 2026) |
| FT-07 | Recipes (add/edit/delete) | Create with 3 photos, tags and video; edit title, remove and add a photo; delete | All saved and shown; "&" shown correctly; photos removed from disk on delete || Pass (17 Nov 2026) |
| FT-08 | Recipes | Invalid form (0 servings) | Error shown, typed values kept, no files saved || Pass (17 Nov 2026) |
| FT-09 | Search | By title, description, ingredient, tag; no results; "50%"; paging | Correct results; % literal; Older/Newer links || Pass (17 Nov 2026) |
| FT-10 | Home page | Visit home | Latest recipes listed || Pass (17 Nov 2026) |
| FT-11 | Comments | Comment; recipe owner removes it; comments turned off | Shown escaped; removed; new comments refused || Pass (17 Nov 2026) |
| FT-12 | Comments | Another user deletes my comment | 404, comment kept || Pass (17 Nov 2026) |
| FT-13 | Follow | Follow a cook; check feed and follower count; unfollow | Recipes in feed; count 1; gone after unfollow || Pass (17 Nov 2026) |
| FT-14 | Block | Block; unblock | Follows removed and recipes hidden; visible again after unblock || Pass (17 Nov 2026) |
| FT-15 | Reports & moderation | Report a recipe; admin hides it | Report listed then closed; hidden from others, owner sees a notice || Pass (17 Nov 2026) |
| FT-16 | Reports | Report own recipe; `back=//evil.example` | 404; redirect stays on site || Pass (17 Nov 2026) |
| FT-17 | Account | Change password with wrong then right current password | Refused, then changed; other devices signed out; email sent || Pass (17 Nov 2026) |
| FT-18 | Account | Set up authenticator app, sign in with it, try to turn off with an old code | Works; prompt mentions the app; old code refused || Pass (17 Nov 2026) |
| FT-19 | Account | Sign out all other devices | Other device signed out, this one stays || Pass (17 Nov 2026) |
| FT-20 | Account deletion | Request, cancel, request again; admin deletes (wrong then right handle) | Request shown to admin; deletion needs the exact handle; account and recipes gone; user signed out || Pass (17 Nov 2026) |
| FT-21 | Admin moderation | Suspend, reinstate, ban | Member told why at sign-in; all three in audit log || Pass (17 Nov 2026) |
| FT-22 | Admin limits | Admin bans another admin directly | Refused || Pass (17 Nov 2026) |
| FT-23 | Two-admin rule | Sole admin makes a second admin; then steps down (approved by the other, wrong password first) | Immediate first time; then needs the other admin; wrong password refused || Pass (17 Nov 2026) |
| FT-24 | Two-admin rule | Requester cancels; another admin rejects | Cancelled; rejected; role unchanged || Pass (17 Nov 2026) |
| FT-25 | Admin pages | Dashboard, user search by handle and exact email, user detail, audit log | All load; full email never listed || Pass (17 Nov 2026) |
| FT-26 | Errors & health | Unknown page, bad id, bad handle, `/healthz`, CSS, `/.env` | 404s; health "ok"; CSS served; `.env` not served || Pass (17 Nov 2026) |
| FT-27 | Uploads | Fetch an uploaded image; signed-in page headers | Served as image with sandbox CSP and nosniff; `no-store` || Pass (17 Nov 2026) |
| FT-28 | Housekeeping | Run maintenance | Expired codes and week-old unconfirmed sign-ups removed; recent ones kept || Pass (17 Nov 2026) |
| FT-29 | Password policy | Sign up with an 8-character password; with the site's name | Accepted; refused as too easy to guess || Pass (17 Nov 2026) |
| FT-30 | Account recovery | Turn on app, save 10 codes, sign in with a code, reuse it, move the app to a new phone | Codes shown once and stored hashed; code works once; email sent; moving needs the password || Pass (17 Nov 2026) |
| FT-31 | Account recovery | Admin removes a member's app | Member signed out, emailed, can sign in with email codes || Pass (17 Nov 2026) |
| FT-32 | Usability | Open a members-only page while signed out, sign in; try `next=//evil.example` | Returned to the page; other sites ignored || Pass (17 Nov 2026) |
| FT-33 | Session timeout | 20 minutes idle | Member still signed in; admin signed out || Pass (17 Nov 2026) |
| FT-34 | Admin recovery | An admin resets their password by email | Other admins emailed; flagged in the audit log || Pass (17 Nov 2026) |
| FT-35 | Admin usability | Admin without an authenticator app opens the admin area | Works, with a reminder to set up the app || Pass (17 Nov 2026) |
| FT-36 | Break-glass | `npm run reset-link` for an admin | One-time link printed; works once; flagged || Pass (17 Nov 2026) |
| FT-37 | Trusted browser | Tick "Trust this browser", sign out, sign in again; wrong password | Only the password needed; cookie HttpOnly, SameSite=Strict, 14 days; wrong password still refused || Pass (17 Nov 2026) |
| FT-38 | Trusted browser | Admin signs in; member becomes admin | Not offered to admins; trust ignored after promotion || Pass (17 Nov 2026) |
| FT-39 | Trusted browser | Change password / sign out everywhere / remove browser | Code required again each time || Pass (17 Nov 2026) |
| FT-40 | Vulnerability reporting | Fetch `/.well-known/security.txt` | Contact and expiry lines (when a contact is configured) | Pass (17 Nov 2026) |
| FT-41 | Comment paging | 120 comments on a recipe; open pages 1, 3 and 99; post a new comment | 50 per page, oldest first; past the end shows the last page; posting opens the last page with the new comment || Pass (18 Nov 2026) |
| FT-42 | Daily limits | 20 recipes, 100 comments and 20 open reports already today; try one more of each; repeat a day later | Each refused (429 or a warning) and nothing saved; allowed again after 24 hours || Pass (18 Nov 2026) |
| FT-43 | Admin report paging | 30 open reports | 25 on page 1, 5 on page 2 || Pass (18 Nov 2026) |
