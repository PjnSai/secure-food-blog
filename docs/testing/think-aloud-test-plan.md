# Think-aloud user test plan

**Goal:** check that the security features don't make the site hard to use, and
find anything that would make people look for shortcuts.

**Participants:** 3–5 people who haven't seen the site, ideally including one
non-technical person.

**Method:** the participant does each task while saying what they're thinking.
The facilitator only reads the task and doesn't help unless the participant is
stuck for over 2 minutes. Note quotes, hesitations, errors and time taken.
Afterwards ask the questions at the end.

**Setup:** site running locally; email not configured (codes printed in the
terminal, which the facilitator reads out as if from an inbox), or a real test inbox.

## Tasks

| # | Task given to the participant | Security feature being observed | Success looks like |
|---|---|---|---|
| 1 | "Create an account." | Password rules (12+ chars), breach check, email confirmation | Account created and confirmed without help |
| 2 | "Sign in." | Email one-time code | Finds and enters the code within 5 minutes |
| 3 | "Find a recipe with chickpeas." | Search | Finds results |
| 4 | "Share one of your own recipes with a photo." | Upload checks, form validation | Recipe published |
| 5 | "Change the cooking time of your recipe." | Ownership checks | Edits without confusion |
| 6 | "Leave a comment, then delete it." | CSRF-protected forms | Both done |
| 7 | "Turn on the authenticator app and sign in again with it." | TOTP setup | Set up on own phone and signed in |
| 8 | "You've forgotten your password. Get back into your account." | Reset flow, generic messages | Resets and signs in |
| 9 | "Someone keeps commenting rudely on your recipes. Stop them." | Block, report | Uses Block or Report |
| 10 | (Admin participant) "A recipe has been reported. Deal with it." | Admin reports, audit log | Hides/deletes and closes the report |

## Results

| Participant | Task | Completed? | Time | What they said / did | Problem found | Change made |
|---|---|---|---|---|---|---|
| | | | | | | |

## Questions after the tasks

1. Was anything confusing or annoying? Which step?
2. Did any security step feel unnecessary?
3. How confident are you that your account is safe? Why?
4. On a scale of 1–5, how easy was signing in?

## Changes made from think-aloud testing

Record each problem, what was changed, and the result when the task was tested again.

| Problem | Change made | Re-test result |
|---|---|---|
| | | |
