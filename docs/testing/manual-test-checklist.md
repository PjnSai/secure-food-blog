# Manual test checklist

Run these in a normal browser with the site on http://localhost:3000. Use two
browsers (or one normal and one private window) when two users are needed.
Tick each box and note anything odd.

## Setup

- [ ] `npm install`, database created (`db/schema.sql`, `db/roles.sql`), `.env` filled in
- [ ] `npm run dev` starts without errors and shows "Secure Food Blog running at ..."
- [ ] `npm test` passes

## Accounts

- [ ] Sign up. The page says "Check your email". Confirmation email arrives (or appears in the terminal).
- [ ] Before confirming, signing in says to confirm your email first.
- [ ] Confirm, then sign in: password, then a 6-digit code by email. You land on the home page signed in.
- [ ] Sign up again with the same email: the page looks exactly the same as the first time; the inbox gets an "already registered" email instead.
- [ ] Sign in with a wrong password, then with an email that doesn't exist: identical message.
- [ ] Enter a wrong password 5 times, then the right one: still refused for 15 minutes; a "sign-in paused" email arrives.
- [ ] Forgot password with a registered and an unregistered email: identical message. Reset link works once.
- [ ] Account page: set up an authenticator app (Google/Microsoft Authenticator). Save the 10 recovery codes shown. Sign out, sign in with the app code.
- [ ] Sign out, sign in with a recovery code instead of the app code: works once, a warning shows how many are left, an email arrives. The same code fails a second time.
- [ ] Account page: "New phone? Move the app" and "Make new recovery codes" both ask for your password.
- [ ] As admin, on a member's page, "Remove authenticator app": they're signed out, emailed, and can sign in with email codes.
- [ ] Every password field has a working "Show" button; pasting a password works.
- [ ] As a member, tick "Trust this browser for 14 days" when entering the code. Stop and restart the app, sign out, sign in: only the password is asked for. The Account page lists the browser as "this browser". Remove it: the next sign-in asks for a code.
- [ ] As an admin, the "Trust this browser" box never appears.
- [ ] Sign up with an 8-character password (accepted) and with `Secure Food Blog` as the password (refused).
- [ ] Change password: other browser is signed out.
- [ ] "Sign out everywhere else" signs out the other browser.
- [ ] As admin, leave the site idle for 16 minutes, then click a link: signed out with the inactivity message (members get 30 minutes). Sign in again: you're taken back to the page you clicked.
- [ ] Start a new recipe, type a title, close the tab, open "New recipe" again: offered to restore the draft.
- [ ] Follow a link to a recipe from your email while signed in: you're still shown as signed in.

## Recipes

- [ ] Add a recipe with a main photo, extra photos, tags and a YouTube link. It shows correctly, video plays.
- [ ] Title with `Mac & Cheese <best>` displays exactly like that.
- [ ] Edit: change text, remove an extra photo, add one. Delete the recipe (asks to confirm).
- [ ] Try uploading a text file renamed to `.jpg`: rejected.
- [ ] Search by a word in a title, in a description and in an ingredient; filter by tag; page through results.
- [ ] As another user, open `/recipes/<id>/edit` of someone else's recipe: "Not found".

## Community

- [ ] Comment on a recipe; delete it. As the recipe owner, remove someone else's comment.
- [ ] Follow a cook; their recipe appears under "Following". Unfollow.
- [ ] Block a cook: in their browser your profile and recipes give "Not found" and they can't comment on yours. Unblock.
- [ ] Report a recipe, a comment and a user.

## Admin (make yourself admin with `npm run create-admin -- your@email`)

- [ ] Admin overview shows counts; reports page shows the reports; hide a reported recipe (gone for others, owner sees a notice); dismiss a report.
- [ ] Users: search by handle and by someone's exact email; emails are masked.
- [ ] A user's page shows what they can and can't do.
- [ ] Suspend a member for 1 day (they're signed out and told why at sign-in); reinstate; ban; delete a member (needs their handle typed).
- [ ] As the only admin, make another user admin: takes effect immediately.
- [ ] Now ask to step down: it waits for approval. As the other admin, approve (needs password). You're signed out of admin.
- [ ] With two admins: reset one admin's password by email. The other admin gets an "admin's password was reset" email.
- [ ] `npm run reset-link -- you@example.com` prints a link that works once.
- [ ] Audit log shows all of the above; "Flagged only" shows lockouts, admin changes etc.

## Security attacks (should all fail)

- [ ] **Clickjacking:** open `tests/manual/clickjack-test.html`. The frame stays empty; developer tools console shows it was refused.
- [ ] **CSRF:** while signed in, open `tests/manual/csrf-attack.html`, enter one of your recipe ids, click the button. "Request blocked" page; recipe still there.
- [ ] **XSS:** post a comment `<script>alert(1)</script>` and a recipe title `<img src=x onerror=alert(1)>`. Shown as text, no alert.
- [ ] **XSS (CSP):** developer tools console: `document.body.insertAdjacentHTML("beforeend", "<img src=x onerror=alert(1)>")`. No alert; console shows a Content Security Policy error.
- [ ] **Cookie theft:** console `document.cookie` while signed in. The session cookie isn't listed.
- [ ] **SQL injection:** search for `' OR 1=1 --` and sign in with email `' OR '1'='1' --`. No errors, no extra results, sign-in fails normally.
- [ ] **Session hijacking:** copy the `foodblog.sid` cookie (developer tools → Application → Cookies) into a different browser. You're sent to sign-in and the original session ends.
- [ ] **Rate limiting:** submit the sign-in form 21 times quickly: "Too many requests".
- [ ] **Headers:** developer tools → Network → any page → Response headers include `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`.

## Database checks (pgAdmin)

- [ ] `SELECT email_enc, first_name_enc, password_hash FROM users;` shows only scrambled values, no readable emails, names or passwords.
- [ ] Connected as `blog_app`: `UPDATE audit_log SET action = 'x';` fails with "permission denied". `DROP TABLE recipes;` fails.
