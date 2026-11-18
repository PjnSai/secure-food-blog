# Manual test results

Results for [manual-test-checklist.md](manual-test-checklist.md), run on
18 Nov 2026.

## How it was run

The checklist was driven in a real browser (headless Chromium, using
Playwright) against the running app and a fresh PostgreSQL database
(`schema.sql` + `roles.sql`), so every step went through the actual pages,
forms, cookies and JavaScript, not through HTTP calls.

- Two or more people were simulated with separate browser profiles (separate cookies).
- Emails were read from the app's terminal output (no SMTP configured), which is what you see when running locally without Gmail.
- Authenticator codes were generated with the RFC 6238 algorithm, the same one phone apps use.
- The breached-password check was turned off (`PWNED_CHECK=off`) because the test machine had no internet access.
- Screenshots of each step are in [screenshots/](screenshots/).

| Result | Count |
|---|---|
| Pass | 50 |
| Pass (partly checked, see notes) | 3 |
| Fail | 0 |

## Bugs found and fixed during this run

1. **Password reset form could never be saved in a real browser.** The reset
   page sent `Referrer-Policy: no-referrer` so the secret link wouldn't leak.
   With that policy, browsers send `Origin: null` when the page's own form is
   submitted, and the CSRF origin check rejected it ("Request blocked").
   The automated tests missed it because they set the Origin header
   themselves. Fixed by using `Referrer-Policy: same-origin` on the reset and
   confirm pages (the link is still never sent to another site); FT-06
   updated to check the new header.
2. **Unclear message on "Move the app".** A wrong password showed "Enter your
   password to set up the app on a new phone." It now says "Your password was
   not correct.", like every other form.
3. **Comment in `tests/manual/csrf-attack.html`** said the session cookie was
   `SameSite=Strict`; it is `SameSite=Lax` (still not sent on a cross-site POST).

The full automated suite (131 tests) was run again after the fixes: all pass.

## Results

### Setup

| # | Check | Result | Notes |
|---|---|---|---|
| 1 | Install, database, `.env` | Pass (partly) | Fresh database with 11 tables and the `blog_app` role. Your own pgAdmin database and `.env` are set up by you. |
| 2 | App starts | Pass | Log shows "Secure Food Blog running at http://localhost:3000". |
| 3 | `npm test` | Pass (partly) | 131/131 against a test database here; also passed on the Windows PC. |

### Accounts

| # | Check | Result | Notes |
|---|---|---|---|
| 4 | Sign up | Pass | "Check your email" page; "Confirm your email address" email with a link. |
| 5 | Sign in before confirming | Pass | "Please confirm your email address first. We've sent you a new link." The new link replaces the old one. |
| 6 | Confirm, then sign in with emailed code | Pass | "Email confirmed. You can now sign in."; code accepted; home page, signed in. |
| 7 | Sign up again with the same email | Pass | Page text identical to the first sign-up; email "Someone tried to sign up with your email". |
| 8 | Wrong password vs unknown email | Pass | Same message for both: "Incorrect email or password, or sign-in is paused for this account. Try again, or reset your password." |
| 9 | 5 wrong passwords, then the right one | Pass | Right password refused with the same message; "Sign-in paused on your account" email; lock lasts 15 minutes. |
| 10 | Forgot password | Pass | Same page for registered and unregistered emails. Link worked once ("Password changed. Please sign in with your new password."), then "Link not valid". *(Failed before the fix above.)* |
| 11 | Set up authenticator app | Pass | Setup key shown; code accepted; 10 recovery codes shown; next sign-in asked for the app code. |
| 12 | Sign in with a recovery code | Pass | "You signed in with a recovery code. You have 9 left..."; "A recovery code was used on your account" email; same code refused the second time. |
| 13 | "Move the app" and "Make new recovery codes" need the password | Pass | Both have a required password field and refuse a wrong one. |
| 14 | Admin removes a member's authenticator app | Pass | Member signed out at once, emailed "Your authenticator app was removed", next sign-in used an emailed code. |
| 15 | Show buttons and pasting | Pass | Every password field (sign-up, sign-in, account page: 7 fields) has a working Show/Hide button. Ctrl+V paste works. |
| 16 | Trust this browser (member) | Pass | Trust cookie: HttpOnly, SameSite=Strict, 14 days. After restarting the app and signing out, only the password was asked. Account page: "Chrome on Linux - this browser". After Remove, the code was asked again. |
| 17 | No trust box for admins | Pass | Admin's code page has no checkbox and no trust cookie is set. |
| 18 | Password rules | Pass | 8-character password accepted. "Secure Food Blog" refused: "That password is too easy to guess because it's your name, email or this site's name." |
| 19 | Change password signs out the other browser | Pass | "Password changed. You've been signed out on every other device."; other browser sent to sign-in on its next click. |
| 20 | Sign out everywhere else | Pass | Account page showed 2 devices; other browser sent to sign-in on its next click. |
| 21 | Idle timeout | Pass | After 16 minutes idle, the admin's click went to sign-in: "You were signed out because you were inactive for a while. Sign in to carry on where you left off." Signing in again returned them to the recipe they clicked. A member idle for the same time stayed signed in. |
| 22 | Recipe draft | Pass | After closing the tab: "You have unsaved changes from ... Restore them or discard." Restore put the title back. |
| 23 | Link from email while signed in | Pass | Link clicked on a page from another site: arrived on the recipe still signed in (SameSite=Lax). |

### Recipes

| # | Check | Result | Notes |
|---|---|---|---|
| 24 | Recipe with photos, tags and video | Pass (partly) | Title, ingredients, steps, tags and 3 photos shown; video embedded from `youtube-nocookie.com`. Playback not checked (no internet on the test machine). Photos are served with `default-src 'none'; sandbox`. |
| 25 | Title `Mac & Cheese <best>` | Pass | Shown exactly as typed on the recipe page, in the tab title and on the browse card. |
| 26 | Edit and delete | Pass | Text changed; removed photo deleted from the database and the disk; new photo added. Delete asked "Delete this recipe permanently?", then the recipe gave 404. |
| 27 | Text file renamed to `.jpg` | Pass | Sent to the server: 400 "One of the files is not a JPG, PNG, GIF or WebP image."; nothing saved. |
| 28 | Search and paging | Pass | Found by title word, description word and ingredient; tag filter correct. 14 extra recipes were added in the database to test paging: 12 on page 1, 2 on page 2. |
| 29 | Edit someone else's recipe | Pass | 404 "Not found". A delete request with a valid CSRF token from another user also gave 404; recipe kept. |

### Community

| # | Check | Result | Notes |
|---|---|---|---|
| 30 | Comments | Pass | Own comment posted and removed; recipe owner removed someone else's comment. |
| 31 | Follow | Pass | The cook's recipes appeared under Following; empty again after unfollowing. |
| 32 | Block | Pass | Blocked person got 404 for the profile and recipe, the recipe disappeared from their search, and a comment request gave 404. Unblocking restored access. |
| 33 | Reports | Pass | Recipe, comment and user reported: "Thanks. An admin will review your report." |

### Admin

| # | Check | Result | Notes |
|---|---|---|---|
| 34 | Overview, reports, hide, dismiss | Pass | Overview counts correct (3 open reports). Hidden recipe gave 404 to others; owner saw "This recipe has been hidden by an admin. Only you can see it." Hiding also closed that report as actioned; another report was dismissed. |
| 35 | User search, masked emails | Pass | Found by handle and by exact email. Emails shown masked (e.g. `b**@example.test`). Part of an email doesn't search emails. |
| 36 | Member capabilities | Pass | User page has a "What this member can and can't do" section. |
| 37 | Suspend, reinstate, ban, delete | Pass | Suspended member signed out at once and told "This account is suspended until ..." at sign-in. Reinstate, ban and delete worked; delete refused until the handle was typed correctly. |
| 38 | Only admin makes another admin | Pass | "You're the only admin, so this takes effect straight away."; the new admin saw the Admin link on their next page. |
| 39 | Step down needs approval | Pass | Request waited ("Waiting for another admin", no Approve button for the requester). Second admin's wrong password refused; correct password approved it. The admin who stepped down was signed out completely. |
| 40 | Admin password reset alerts the other admin | Pass | Other admin received "[Admin] An admin's password was reset". |
| 41 | `npm run reset-link` | Pass | Printed a one-time link; worked once, then "Link not valid". |
| 42 | Audit log | Pass | All actions above recorded. "Flagged only" listed lockouts, recovery code use, break-glass, admin role changes, failed step-up, bans, deletions, denied edits, rejected uploads, CSRF, session hijack and rate-limit events. |

### Security attacks

| # | Check | Result | Notes |
|---|---|---|---|
| 43 | Clickjacking | Pass | Frame empty. Console: "Framing 'http://localhost:3000/' violates ... "frame-ancestors 'none'". The request has been blocked." |
| 44 | CSRF attack page | Pass | 403 "Request blocked"; recipe still there; event in the audit log. |
| 45 | XSS in comment and title | Pass | Both shown as text; no alert. |
| 46 | XSS via developer console | Pass | No alert. Console: "Executing inline event handler violates the following Content Security Policy directive 'script-src 'self''..." |
| 47 | `document.cookie` | Pass | Empty; the session cookie is HttpOnly. |
| 48 | SQL injection | Pass | Search: 200, no results, no error. Sign-in: normal "Incorrect email or password" (401). No database errors in the log. |
| 49 | Stolen session cookie | Pass | Other browser sent to sign-in: "For your security you were signed out." The original session was ended too. |
| 50 | Rate limiting | Pass | Attempts 1-20 accepted, attempt 21: 429 "Too many requests". |
| 51 | Response headers | Pass | `Content-Security-Policy` (incl. `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`; no `X-Powered-By`. |

### Database

| # | Check | Result | Notes |
|---|---|---|---|
| 52 | Encrypted columns | Pass | No readable emails, names or passwords; hashes start `scrypt$32768$8$3$`. |
| 53 | `blog_app` permissions | Pass | `UPDATE`/`DELETE` on `audit_log`: "permission denied". `DROP TABLE recipes`: "must be owner of table recipes". |

## Still to check by hand

These need things the test machine doesn't have:

- Real email delivery through Gmail, and whether messages land in spam
- A real phone authenticator app (Google or Microsoft Authenticator) scanning the setup key
- Playing the YouTube video
- Other browsers (Firefox, Safari) and a phone, including uploading an iPhone (HEIC) photo
- Printing the recovery codes
- The breached-password check with internet access (e.g. `password123` should be refused)
- Your own setup on Windows (pgAdmin database, `.env`)
- Think-aloud sessions with real users ([think-aloud-test-plan.md](think-aloud-test-plan.md))
