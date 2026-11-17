# Functional test plan

Checks that every feature works end to end through the website, with a real
database. Automated tests are in `tests/integration/features.test.js` (`npm test`).
Fill in **Result** after each run.

| ID | Feature | Test | Expected | Result |
|---|---|---|---|---|
| FT-01 | Registration & sign-in | Sign up, try to sign in before confirming, confirm by email link, sign in with emailed code; reuse the link | Blocked before confirming; signed in after; link works once | |
| FT-02 | Registration | Short password, mismatched passwords, invalid email | Clear error for each; typed name kept | |
| FT-03 | Sign-in | Sign in with password + authenticator app code | Signed in | |
| FT-04 | Sign-out | Sign out | Session ended | |
| FT-05 | Sign-in | Ask for a new code within a minute | "Please wait" (429) | |
| FT-06 | Password reset | Request link, open it, set a new password, reuse link, sign in with old and new passwords | Works once; other sessions ended; only new password works | |
| FT-07 | Recipes (add/edit/delete) | Create with 3 photos, tags and video; edit title, remove and add a photo; delete | All saved and shown; "&" shown correctly; photos removed from disk on delete | |
| FT-08 | Recipes | Invalid form (0 servings) | Error shown, typed values kept, no files saved | |
| FT-09 | Search | By title, description, ingredient, tag; no results; "50%"; paging | Correct results; % literal; Older/Newer links | |
| FT-10 | Home page | Visit home | Latest recipes listed | |
| FT-11 | Comments | Comment; recipe owner removes it; comments turned off | Shown escaped; removed; new comments refused | |
| FT-12 | Comments | Another user deletes my comment | 404, comment kept | |
| FT-13 | Follow | Follow a cook; check feed and follower count; unfollow | Recipes in feed; count 1; gone after unfollow | |
| FT-14 | Block | Block; unblock | Follows removed and recipes hidden; visible again after unblock | |
| FT-15 | Reports & moderation | Report a recipe; admin hides it | Report listed then closed; hidden from others, owner sees a notice | |
| FT-16 | Reports | Report own recipe; `back=//evil.example` | 404; redirect stays on site | |
| FT-17 | Account | Change password with wrong then right current password | Refused, then changed; other devices signed out; email sent | |
| FT-18 | Account | Set up authenticator app, sign in with it, try to turn off with an old code | Works; prompt mentions the app; old code refused | |
| FT-19 | Account | Sign out all other devices | Other device signed out, this one stays | |
| FT-20 | Account deletion | Request, cancel, request again; admin deletes (wrong then right handle) | Request shown to admin; deletion needs the exact handle; account and recipes gone; user signed out | |
| FT-21 | Admin moderation | Suspend, reinstate, ban | Member told why at sign-in; all three in audit log | |
| FT-22 | Admin limits | Admin bans another admin directly | Refused | |
| FT-23 | Two-admin rule | Sole admin makes a second admin; then steps down (approved by the other, wrong password first) | Immediate first time; then needs the other admin; wrong password refused | |
| FT-24 | Two-admin rule | Requester cancels; another admin rejects | Cancelled; rejected; role unchanged | |
| FT-25 | Admin pages | Dashboard, user search by handle and exact email, user detail, audit log | All load; full email never listed | |
| FT-26 | Errors & health | Unknown page, bad id, bad handle, `/healthz`, CSS, `/.env` | 404s; health "ok"; CSS served; `.env` not served | |
| FT-27 | Uploads | Fetch an uploaded image; signed-in page headers | Served as image with sandbox CSP and nosniff; `no-store` | |
| FT-28 | Housekeeping | Run maintenance | Expired codes and week-old unconfirmed sign-ups removed; recent ones kept | |
| FT-29 | Password policy | Sign up with an 8-character password; with the site's name | Accepted; refused as too easy to guess | |
| FT-30 | Account recovery | Turn on app, save 10 codes, sign in with a code, reuse it, move the app to a new phone | Codes shown once and stored hashed; code works once; email sent; moving needs the password | |
| FT-31 | Account recovery | Admin removes a member's app | Member signed out, emailed, can sign in with email codes | |
| FT-32 | Usability | Open a members-only page while signed out, sign in; try `next=//evil.example` | Returned to the page; other sites ignored | |
| FT-33 | Session timeout | 20 minutes idle | Member still signed in; admin signed out | |
| FT-34 | Admin recovery | An admin resets their password by email | Other admins emailed; flagged in the audit log | |
| FT-35 | Admin usability | Admin without an authenticator app opens the admin area | Works, with a reminder to set up the app | |
| FT-36 | Break-glass | `npm run reset-link` for an admin | One-time link printed; works once; flagged | |
| FT-37 | Trusted browser | Tick "Trust this browser", sign out, sign in again; wrong password | Only the password needed; cookie HttpOnly, SameSite=Strict, 14 days; wrong password still refused | |
| FT-38 | Trusted browser | Admin signs in; member becomes admin | Not offered to admins; trust ignored after promotion | |
| FT-39 | Trusted browser | Change password / sign out everywhere / remove browser | Code required again each time | |
