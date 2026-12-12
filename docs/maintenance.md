# Keeping the app up to date

How to look after the live site week to week: dependency updates, failed
checks, security alerts, and making a change safely. The monthly hosting
checks are in `DEPLOYMENT-CHECKLIST.md` (section 4).

## Every week: Dependabot pull requests

Dependabot (`.github/dependabot.yml`) opens pull requests on Mondays:

| Pull request | What it is | What to do |
| --- | --- | --- |
| "Bump the minor-and-patch group" | Small npm updates, grouped | Merge when every check is green |
| "Bump the actions group" | New versions of the GitHub Actions the workflows use | Merge when green |
| "Bump node" or "Bump postgres" (minor or patch) | Base images in `Dockerfile` and `docker-compose.yml` | Merge when green (the container job builds and scans the new image) |
| One package, a new major version (for example ejs 3 to 7) | Can change how the package works | See "Major versions" below |
| A security update (marked as such) | Fixes a known vulnerability | Do it the same day if the checks pass |

Security updates only arrive if they're switched on: GitHub repository >
Settings > Code security > "Dependabot alerts" and "Dependabot security
updates".

Steps for each pull request:

1. Open it on GitHub and wait for the checks (CI, Security). Every check must
   be green. Render never deploys a pull request, only `main`.
2. Read the "Release notes" or "Changelog" section Dependabot includes. Look
   for the words "breaking", "removed" or "security".
3. Merge it on GitHub ("Squash and merge"). Render then deploys `main` once its
   checks pass.
4. On your PC, bring the change into your copy before you start anything
   else:

   ```powershell
   git switch production
   git pull
   npm ci
   npm test
   ```

5. Open the live site and sign in once to check it still works.

If two Dependabot pull requests change `package-lock.json`, merge one, then ask
Dependabot to update the other: comment `@dependabot rebase` on it.

## Major versions

A major version (the first number changes) can break things, so it gets its
own pull request and more care. Today the pending ones are `ejs` 3 to 7 and
`dotenv` 16 to 18. Neither has a known vulnerability in the version used now,
so there's no rush.

1. Read the package's upgrade notes (the pull request links them).
2. On your PC: `git fetch`, then `git checkout` the pull request's branch
   (its name is on the pull request page), then `npm ci` and `npm test`.
3. Click through the site locally (`npm run dev`, or `docker compose up --build`):
   sign up, sign in, add a recipe with a photo, comment, the admin pages.
4. If something breaks and the fix is small, fix it on that branch and push.
   If not, close the pull request with a comment saying why, and Dependabot
   won't raise that version again. It will raise the next one.
5. Go back to your main copy: `git switch production`, then `git pull`.

New major versions of Node or PostgreSQL are never raised automatically. To
move Node to a new major version, change all of these together: `NODE_VERSION`
in `render.yaml` (and on Render), `node-version` in the workflows, the
`NODE_VERSION` argument in `Dockerfile`, and `engines` in `package.json`.

## When a check fails

| Check | Usual cause | What to do |
| --- | --- | --- |
| CI: "Check dependencies for known vulnerabilities" | A high-severity advisory for a package | Run `npm audit` on your PC. If `npm audit fix` fixes it without a major version, commit that. If not, wait for the Dependabot security pull request |
| CI: tests | A real bug, or a test that depends on time or order | Run the failing test on its own (`node --import ./tests/setup-env.js --test --test-name-pattern="XX-00" tests/...`). Never change a test just to make it pass |
| CI: "Generated docs are up to date" | A limit or test changed without regenerating the docs | `npm run limits-doc` and `npm run test-catalogue`, then commit |
| Container: Hadolint | A Dockerfile line that breaks good practice | Fix the line it names |
| Container: Trivy | A fixable high or critical issue in the base image or a package | Usually fixed by the next "Bump node" pull request. To fix now, rebuild with the newest image tag |
| Security: Gitleaks | Something that looks like a secret was committed | Treat it as real: change that secret where it's used (Render, Neon, Mailjet), then remove it from the code. Removing it from history isn't enough on its own |
| Security: CodeQL | A possible bug in the code (shown under Security > Code scanning) | Read the alert. Fix it, or dismiss it with a reason if it's a false alarm |
| Live check | The site is down, or a security header went missing | Open the site. Check Render's logs and Neon's usage page |

## Security alerts: prevent, detect, respond

- **Prevent:** checks must pass before Render deploys; Dependabot keeps
  packages current; branch protection on `main` stops untested changes.
- **Detect:** GitHub emails you when a workflow fails, when Dependabot finds a
  vulnerable package, and when secret scanning finds a secret. The app emails
  admins about bursts of flagged events and failed sign-ins.
- **Respond:** use the kill switches in Admin > Settings (sign-ups, uploads,
  comments, search, signed-out browsing) to stop an attack straight away, then
  fix. If a secret leaked: change it on the service, then on Render. Encryption
  keys: `npm run rotate-keys` (see README).

## How changes reach `main`

`main` is protected on GitHub (Settings > Branches): every change goes through
a pull request, the `Tests (Node 22)` and `Container build, tests and image
scan` checks must pass before it can be merged, nobody can bypass that (the
owner included), and force pushes and deleting `main` are blocked. No approval
is required, because GitHub doesn't let you approve your own pull request.
Pushing straight to `main` is refused.

The local branch `production` is your copy of `main`. Each change gets its own
short-lived branch:

```powershell
git switch production
git pull                          # start from the latest main
git switch -c fix-something       # a short name for the change
# make the change, npm test, commit
git push origin fix-something
```

Then on GitHub: "Compare & pull request" > "Create pull request", wait for
every check to go green, "Squash and merge" (one tidy commit on `main`), then
"Delete branch". Render deploys `main` once its checks pass. Back on your PC:

```powershell
git switch production
git pull
git branch -D fix-something       # -D because a squash merge isn't seen as merged locally
```

## Making a change safely

1. Start a branch from the latest `main` (see above).
2. Database change: a new file in `db/migrations/` (next number, safe to run
   twice), the same change in `db/schema.sql`, then apply it to Neon with
   `npm run migrate` BEFORE merging the pull request that needs it.
3. A new limit: one line in `utils/limitConfig.js`, its reason in
   `scripts/limits-doc.js`, then `npm run limits-doc`.
4. Tests: every new protection gets a test, and the test must fail when the
   protection is removed (record it in `docs/testing/test-validation.md`).
   Test names must be unique. Then `npm run test-catalogue`.
5. `npm test` (all must pass).
6. Before committing, check no image picked up hidden tool metadata:
   `git diff --stat` should show no image you didn't mean to change.
7. Commit, push the branch, open a pull request and merge it when every
   check is green (see above).

## Keeping the site awake (optional)

The free Render service sleeps after 15 idle minutes, and the first visit
after that waits about a minute. A free uptime monitor (UptimeRobot, every 5
minutes on `/healthz`) keeps it awake and tells you when it's down.

- It doesn't use Neon time: `/healthz` doesn't touch the database when nobody
  has visited for 5 minutes.
- It uses about 744 of Render's 750 free instance hours a month, so no other
  free Render service could run in the same account.
- Without it, the app already handles waking up (README, Sleeping and waking).
