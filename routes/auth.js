// Sign-up, email verification, two-step sign-in, sign-out, password reset.
//
// Account enumeration defences used throughout this file:
//  * The same message is shown whether or not an email is registered.
//  * The same work (a password hash check) is done either way, so response times
//    match. Emails are sent in the background for the same reason.
//  * Lockouts are temporary and are reported with the normal failure
//    message, so they don't confirm that an account exists.
import express from "express";
import { forgetSession } from "../utils/visitors.js";
import crypto from "node:crypto";
import { config } from "../config.js";
import { db } from "../db/pool.js";
import {
  findByInbox, findById, encryptProfile, decryptField, newHandle, revokeSessions,
} from "../db/users.js";
import {
  hashPassword, verifyPassword, burnPasswordCheck, passwordProblem, isPwned, needsRehash, hashCode, checkCode,
} from "../utils/passwords.js";
import { hashToken, randomToken, mailboxIndex, decrypt } from "../utils/crypto.js";
import { verifyTotp } from "../utils/totp.js";
import { normaliseRecoveryCode, hashRecoveryCode } from "../utils/recoveryCodes.js";
import { validateEmail, validateName, ValidationError } from "../utils/validation.js";
import { mail, sendInBackground } from "../utils/mailer.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";
import { alertOtherAdmins } from "../utils/adminAlerts.js";
import { trustThisBrowser, useTrustedBrowser, isTrustedBrowser, forgetTrustedBrowsers, trustDays } from "../utils/trustedDevices.js";
import { startSession, safeNext } from "../middleware/auth.js";
import { withCsrf } from "../middleware/csrf.js";
import { limits, RateLimiter } from "../middleware/rateLimit.js";
import { isOn } from "../utils/settings.js";
import { TERMS_VERSION, MIN_AGE } from "../utils/legal.js";
import { noStore } from "../middleware/securityHeaders.js";
import {
  STAMP_FIELD, signupStamp, stampForForm, checkSignupStamp, trapFilled, isDisposableEmail,
} from "../utils/signupGuard.js";
import { POW_FIELD, TURNSTILE_FIELD, issuePuzzle, checkPuzzle, checkTurnstile, turnstile } from "../utils/captcha.js";

const router = express.Router();
router.use(noStore);

const LOGIN_FAILED = "Incorrect email or password, or sign-in is paused for this account. Try again, or reset your password.";
const MAX_FAILED = config.limits.maxFailedLogins;
const LOCK_MINUTES = config.limits.lockMinutes;
const OTP_TTL_MS = config.limits.codeLifetimeMin * 60_000;
const OTP_MAX_ATTEMPTS = config.limits.triesPerCode;
const PENDING_TTL_MS = config.limits.signInStepMin * 60_000;
const RESEND_SECONDS = config.limits.codeResendSec;
const ANONYMOUS_SESSION_MS = config.limits.anonymousSessionMin * 60_000;
const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

// Prepare the dummy hash at start-up so the very first "unknown email"
// login is not slower than the rest.
burnPasswordCheck("warm-up", config.pepper).catch(() => {});


// Limits how many account emails (confirmation, "already registered",
// password reset) one address can be sent, so the forms can't be used to
// flood someone's inbox. Only limits emails, never sign-in, so it can't be
// used to lock anyone out. Counted per inbox, so writing the address
// differently (you+1@, you+2@) doesn't get round it.
const mailPerHour = new RateLimiter({ windowMs: 60 * 60_000, max: config.limits.accountEmailsPerHour, id: "account-mail-hour" });
const mailPerDay = new RateLimiter({ windowMs: 24 * 60 * 60_000, max: config.limits.accountEmailsPerDay, id: "account-mail-day" });
const canEmail = email => {
  const key = mailboxIndex(email, config.emailIndexKey);
  if (mailPerDay.isBlocked(key)) return false;
  if (!mailPerHour.hit(key).allowed) return false;
  return mailPerDay.hit(key).allowed;
};

// Emailed sign-in codes per account per day: each one costs from the small
// daily email budget. People who sign in more often should use an
// authenticator app or trust their browser (neither uses email).
const codesPerDay = new RateLimiter({ windowMs: 24 * 60 * 60_000, max: config.limits.loginCodesPerDay, id: "login-codes-day" });
const CODES_USED_UP = "You've had a lot of sign-in codes by email today. Please try again tomorrow, or set up an authenticator app on the Account page so you don't need email codes.";

// Site-wide failed sign-ins (credential stuffing from many addresses slips
// under every per-address limit). Over the hourly threshold, every sign-in
// answer is slowed by 2 seconds (a timer, no CPU) and admins are emailed
// once an hour.
const failedSitewide = new RateLimiter({ windowMs: 60 * 60_000, max: config.limits.failedLoginsSiteHour, id: "failed-logins-site" });
let breakerAlertedAt = 0;
async function recordFailedLogin(req) {
  const { allowed, firstBlocked } = failedSitewide.hit("all");
  if (allowed) return;
  if (firstBlocked && Date.now() - breakerAlertedAt > 60 * 60_000) {
    breakerAlertedAt = Date.now();
    await audit(req, "login.site_breaker", { actorId: null, flagged: true, details: { perHour: config.limits.failedLoginsSiteHour } });
    await alertOtherAdmins(null, "Many failed sign-ins",
      `More than ${config.limits.failedLoginsSiteHour} sign-ins failed in the last hour, which usually means password guessing from many addresses. Sign-in is being slowed down automatically.`);
  }
}
const slowIfUnderAttack = () => (failedSitewide.isBlocked("all") ? new Promise(r => setTimeout(r, 2000)) : null);
// While the site is under a password-guessing attack (above), and Turnstile
// is set up, sign-in asks for Turnstile too. The proof of work alone can't
// stop many addresses using up the one slow password hash at a time that
// 0.1 CPU allows; a human check can. Normally sign-in never uses Turnstile,
// so a Cloudflare outage can't lock members out on an ordinary day.
export const signInNeedsTurnstile = () => turnstile.enabled && failedSitewide.isBlocked("all");
export const failedSignInsSitewide = failedSitewide;

// "Sign-in paused" emails: at most one a day per account and kind. Otherwise
// someone could keep an account locked (or just keep hitting it) and turn
// the notice into a stream of email to the owner, using up the daily email
// budget as well.
const pauseMailLimiter = new RateLimiter({ windowMs: 24 * 60 * 60_000, max: 1, id: "pause-mail-day" });
const canSendPauseMail = (kind, userId) => pauseMailLimiter.hit(`${kind}:${userId}`).allowed;

const pausedMessage = minutes =>
  `Code entry is paused for this account for about ${minutes} minute${minutes === 1 ? "" : "s"} after too many wrong codes. If that wasn't you, reset your password now.`;

// Pages whose URL contains a secret token: never send the URL to another site.
// "same-origin" rather than "no-referrer": with no-referrer, browsers send
// "Origin: null" when the page's own form is submitted, which the CSRF
// origin check (rightly) rejects, so the reset form could never be saved.
const noReferrer = (req, res, next) => { res.set("Referrer-Policy", "same-origin"); next(); };

const NOTICES = {
  timeout: ["info", "You were signed out because you were inactive for a while. Sign in to carry on where you left off."],
  integrity: ["warning", "For your security you were signed out. Please sign in again."],
  signedout: ["info", "You have been signed out."],
  verified: ["success", "Email confirmed. You can now sign in."],
  reset: ["success", "Password changed. Please sign in with your new password."],
};

// ---------------------------------------------------------------- sign up

// Sends a fresh confirmation link without killing the one before it, so
// someone who opens an older email still gets in. Only the two newest links
// work: sending a third drops the oldest.
const issueVerifyLink = (userId, token) => db.query(
  `UPDATE users SET verify_token_prev_hash = verify_token_hash, verify_token_hash = $1,
                    verify_expires = NOW() + INTERVAL '24 hours' WHERE user_id = $2`,
  [hashToken(token), userId],
);

// While sign-ups are switched off the sign-up page offers no form, so it also
// needs no form token (and no session row for a visitor who can't use it).
const whenSignupsOpen = middleware => (req, res, next) => (isOn("signupsOpen") ? middleware(req, res, next) : next());

// Puts the sign-up form's time stamp (utils/signupGuard.js) where the page can
// print it. After a refused post the same stamp is kept, so waiting out the
// minimum and trying again works.
const withSignupStamp = (req, res, next) => {
  res.locals.signupStamp = req.formKey ? stampForForm(req.formKey, req.body?.[STAMP_FIELD]) : "";
  next();
};

// A fresh browser-check puzzle (utils/captcha.js) for the form on this page,
// also when the form is shown again after a mistake.
const withPuzzle = (req, res, next) => {
  res.locals.pow = issuePuzzle(req.formKey);
  res.locals.turnstileSiteKey = turnstile.enabled ? turnstile.siteKey : "";
  next();
};

// Checks the browser check before any expensive work (password hashing,
// database lookups, email). Returns a message for the person, or null.
const CHECK_MESSAGES = {
  missing: "Your browser hadn't finished its quick security check. Please wait a moment and press the button again (JavaScript must be on).",
  expired: "This form has timed out. Please try again.",
  unavailable: "We couldn't complete the security check just now. Please try again in a minute.",
};
async function browserCheckProblem(req, action, { withTurnstile }) {
  const pow = checkPuzzle(req.formKey, req.body?.[POW_FIELD]);
  let problem = pow === "ok" ? null : pow;
  if (!problem && withTurnstile) {
    const result = await checkTurnstile(req.body?.[TURNSTILE_FIELD], req.ip, action);
    if (result !== "ok" && result !== "off") problem = `turnstile-${result}`;
  }
  if (!problem) return null;
  await audit(req, "captcha.failed", { actorId: null, details: { form: action, reason: problem } });
  return CHECK_MESSAGES[problem] ?? CHECK_MESSAGES[problem.replace(/^turnstile-/, "")] ?? CHECK_MESSAGES.missing;
}

router.get("/signup", whenSignupsOpen(withCsrf), withSignupStamp, withPuzzle, (req, res) => {
  if (req.user) return res.redirect("/");
  res.render("signup.ejs", { error: null, values: {} });
});

// Order matters: the per-address limits first (cheap), then the bot checks,
// then the form itself, and only a sign-up that passes all of them counts
// towards the WHOLE SITE's sign-up limits. Otherwise scripts posting junk from
// many addresses could use up the day's sign-ups and lock real people out.
router.post("/signup", limits.signup, limits.signupDay, withSignupStamp, withPuzzle, async (req, res, next) => {
  if (!isOn("signupsOpen")) {
    return res.status(503).render("signup.ejs", { error: "New sign-ups are paused for the moment. Please try again later.", values: {} });
  }
  const values = { firstName: req.body.firstName, lastName: req.body.lastName, email: req.body.email };

  // A filled-in hidden field means a script. It gets the ordinary reply, so it
  // can't tell it was caught, but no account is made and no email is sent.
  if (trapFilled(req.body)) {
    await audit(req, "signup.blocked", { actorId: null, details: { reason: "trap" } });
    return res.render("message.ejs", { title: "Check your email", message: checkEmailMessage(req.body.email) });
  }
  // The form must carry a genuine stamp that is at least a moment old.
  const stampProblem = checkSignupStamp(req.formKey, req.body[STAMP_FIELD]);
  if (stampProblem !== "ok") {
    await audit(req, "signup.blocked", { actorId: null, details: { reason: stampProblem } });
    return res.status(400).render("signup.ejs", {
      error: stampProblem === "too-fast"
        ? "That was quick. Please check your details and press the button again in a moment."
        : "This form has timed out. Please check your details and try again.",
      values,
    });
  }
  const checkProblem = await browserCheckProblem(req, "signup", { withTurnstile: true });
  if (checkProblem) return res.status(400).render("signup.ejs", { error: checkProblem, values });
  let firstName, lastName, email;
  try {
    firstName = validateName(req.body.firstName, "first name");
    lastName = validateName(req.body.lastName, "last name");
    email = validateEmail(req.body.email);
    if (isDisposableEmail(email)) {
      throw new ValidationError("Temporary email addresses can't be used here. Please use your regular email address.");
    }
    const { password, passwordConfirm } = req.body;
    const problem = passwordProblem(password, { email, firstName, lastName });
    if (problem) throw new ValidationError(problem);
    if (password !== passwordConfirm) throw new ValidationError("The two passwords don't match.");
    // Agreement to the terms and privacy notice, and the minimum age, are
    // required (checked on the server: the browser's "required" is only a hint).
    if (req.body.agree !== "on") {
      throw new ValidationError(`To create an account, confirm you're ${MIN_AGE} or older and agree to the terms of use and privacy notice.`);
    }
    if (await isPwned(password, { enabled: config.pwnedCheck })) {
      throw new ValidationError("This password has appeared in a data breach, so it isn't safe to use. Please choose another.");
    }
  } catch (err) {
    if (!err.expose) throw err;
    return res.status(400).render("signup.ejs", { error: err.message, values });
  }
  req.signup = { firstName, lastName, email };
  return next();
}, limits.signupSite, limits.signupSiteDay, async (req, res) => {
  const { firstName, lastName, email } = req.signup;

  // Hash before looking anything up, so both paths below do the same work.
  const passwordHash = await hashPassword(req.body.password, config.pepper);
  // An account for the same inbox under another spelling (you+food@ for
  // you@) counts as already registered: one inbox, one account, so nobody can
  // multiply the per-account allowances from a single email address.
  const existing = await findByInbox(email);
  const verifyToken = randomToken();

  if (existing && !canEmail(email)) {
    await audit(req, "signup.email_suppressed", { actorId: null, targetId: existing.user_id });
  } else if (existing) {
    if (!existing.email_verified) {
      // Never finished signing up: send a fresh confirmation link (to the
      // address just typed, which reaches the same inbox).
      await issueVerifyLink(existing.user_id, verifyToken);
      sendInBackground(() => mail.verifyEmail(email, decryptField(existing, "firstName"), `${config.baseUrl}/verify-email/${verifyToken}`));
    } else {
      sendInBackground(() => mail.alreadyRegistered(email, `${config.baseUrl}/forgot-password`));
    }
    await audit(req, "signup.duplicate_email", { actorId: null, targetId: existing.user_id });
  } else {
    const profile = encryptProfile({ email, firstName, lastName });
    try {
      const { rows } = await db.query(
        `INSERT INTO users (handle, email_hash, email_enc, first_name_enc, last_name_enc,
                            password_hash, verify_token_hash, verify_expires, terms_accepted_at, terms_version, mailbox_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW() + INTERVAL '24 hours', NOW(), $8, $9)
         RETURNING user_id`,
        [newHandle(), profile.emailHash, profile.emailEnc, profile.firstNameEnc, profile.lastNameEnc,
          passwordHash, hashToken(verifyToken), TERMS_VERSION, profile.mailboxHash],
      );
      sendInBackground(() => mail.verifyEmail(email, firstName, `${config.baseUrl}/verify-email/${verifyToken}`));
      await audit(req, "signup.created", { actorId: rows[0].user_id, targetId: rows[0].user_id });
    } catch (err) {
      if (err.code !== "23505") throw err; // two sign-ups raced; same response
    }
  }

  return res.render("message.ejs", { title: "Check your email", message: checkEmailMessage(email) });
});

// The same words for every sign-up, whether or not an account was made.
const checkEmailMessage = email => `If ${String(email ?? "").slice(0, 254)} can be used for a new account, we've sent a link to confirm it. The link expires in 24 hours. Check your spam folder if it doesn't arrive.`;

router.get("/verify-email/:token", noReferrer, async (req, res) => {
  const token = req.params.token;
  const { rows } = TOKEN_RE.test(token)
    ? await db.query(
        `UPDATE users SET email_verified = TRUE, verify_token_hash = NULL, verify_token_prev_hash = NULL, verify_expires = NULL
         WHERE (verify_token_hash = $1 OR verify_token_prev_hash = $1) AND verify_expires > NOW() RETURNING user_id`,
        [hashToken(token)],
      )
    : { rows: [] };
  if (!rows.length) {
    return res.status(400).render("message.ejs", {
      title: "Link not valid",
      message: "This confirmation link has expired or was already used. If you haven't confirmed yet, sign in or sign up again with the same email to get a new link, then use the newest email.",
    });
  }
  await audit(req, "signup.verified", { actorId: rows[0].user_id, targetId: rows[0].user_id });
  return res.redirect("/login?notice=verified");
});

// ---------------------------------------------------------------- sign in

function renderLogin(req, res, { error = null, status = 200, step = "password" } = {}) {
  const pending = req.session.pending;
  const notice = NOTICES[req.query.notice] ?? null;
  return res.status(status).render("login.ejs", {
    clearDrafts: req.query.notice === "signedout",
    error,
    notice,
    step: pending && step !== "password" ? "code" : "password",
    method: pending?.method ?? null,
    canTrust: Boolean(pending?.canTrust) && trustDays() > 0,
    trustDays: trustDays(),
    codeLifetimeMin: config.limits.codeLifetimeMin,
  });
}

router.get("/login", withCsrf, withPuzzle, (req, res) => {
  if (req.user) return res.redirect("/");
  res.locals.loginTurnstile = signInNeedsTurnstile();
  if (req.query.restart) delete req.session.pending;
  // Where the person was going goes into the form (not a session), so they
  // land back there after signing in.
  res.locals.next = safeNext(req.query.next) ?? "";
  return renderLogin(req, res, { step: req.session.pending ? "code" : "password" });
});

router.post("/login", limits.login, withPuzzle, async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";
  const returnTo = safeNext(req.body.next);
  res.locals.next = returnTo ?? "";
  delete req.session.pending;

  // The browser check comes before the password hash: every guess must cost
  // the sender its own processor time first (utils/captcha.js).
  const underAttack = signInNeedsTurnstile();
  res.locals.loginTurnstile = underAttack;
  const checkProblem = await browserCheckProblem(req, "login", { withTurnstile: underAttack });
  if (checkProblem) return renderLogin(req, res, { error: checkProblem, status: 400 });

  const fail = async () => {
    await recordFailedLogin(req);
    await slowIfUnderAttack();
    return renderLogin(req, res, { error: LOGIN_FAILED, status: 401 });
  };

  if (!email || !password || password.length > 128 || email.length > 254) {
    await burnPasswordCheck("x", config.pepper);
    return fail();
  }

  const user = await findByInbox(email);
  if (!user) {
    await burnPasswordCheck(password, config.pepper);
    // Same database work as a wrong password for a real account (an audit
    // row), so timing doesn't tell the two apart.
    await audit(req, "login.failed", { actorId: null, details: { known: false } });
    return fail();
  }

  // A paused account can still be opened from a browser its owner trusted
  // earlier (members only). Otherwise anyone who knows an email address could
  // keep its owner locked out by typing wrong passwords every 15 minutes.
  const locked = user.locked_until && user.locked_until > new Date();
  if (locked && !(await isTrustedBrowser(req, user))) {
    await burnPasswordCheck(password, config.pepper);
    await audit(req, "login.while_locked", { actorId: null, targetId: user.user_id });
    return fail();
  }

  const passwordOk = await verifyPassword(password, user.password_hash, config.pepper);
  if (!passwordOk) {
    const { rows } = await db.query(
      `UPDATE users SET
         failed_attempts = failed_attempts + 1,
         locked_until = CASE WHEN failed_attempts + 1 >= $2
                             THEN NOW() + make_interval(mins => $3) ELSE locked_until END
       WHERE user_id = $1 RETURNING failed_attempts`,
      [user.user_id, MAX_FAILED, LOCK_MINUTES],
    );
    if (rows[0].failed_attempts >= MAX_FAILED) {
      await db.query("UPDATE users SET failed_attempts = 0 WHERE user_id = $1", [user.user_id]);
      await audit(req, "login.locked", { actorId: null, targetId: user.user_id });
      if (canSendPauseMail("password", user.user_id)) {
        sendInBackground(() => mail.accountLocked(decryptField(user, "email"), decryptField(user, "firstName"), LOCK_MINUTES));
      }
    } else {
      await audit(req, "login.failed", { actorId: null, targetId: user.user_id, details: { known: true } });
    }
    return fail();
  }
  await slowIfUnderAttack();
  // The per-address sign-in limit counts wrong passwords, not people signing
  // in: on a shared network (a university, a phone network) one person's
  // mistakes shouldn't lock everyone else out.
  limits.login.refund(req);

  // From here the person has proved they know the password, so it is safe
  // to tell them about the state of their own account.
  await db.query("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE user_id = $1", [user.user_id]);
  if (needsRehash(user.password_hash)) {
    // Upgrade hashes made with older settings while we have the password.
    await db.query("UPDATE users SET password_hash = $1 WHERE user_id = $2", [await hashPassword(password, config.pepper), user.user_id]);
  }

  if (!user.email_verified) {
    // Same per-address email limit as sign-up, so repeated sign-in attempts
    // can't turn into a stream of confirmation emails.
    if (canEmail(decryptField(user, "email"))) {
      const token = randomToken();
      await issueVerifyLink(user.user_id, token);
      sendInBackground(() => mail.verifyEmail(decryptField(user, "email"), decryptField(user, "firstName"), `${config.baseUrl}/verify-email/${token}`));
      return renderLogin(req, res, { error: "Please confirm your email address first. We've sent you a new link; the link in your earlier email still works too.", status: 403 });
    }
    return renderLogin(req, res, { error: "Please confirm your email address first. Check your inbox (and spam folder) for the link we sent.", status: 403 });
  }

  const suspended = user.status === "suspended" && (!user.suspended_until || user.suspended_until > new Date());
  if (user.status === "banned" || suspended) {
    await audit(req, "login.blocked_status", { actorId: user.user_id, targetId: user.user_id, details: { status: user.status } });
    const until = suspended && user.suspended_until ? ` until ${user.suspended_until.toUTCString()}` : "";
    return renderLogin(req, res, {
      error: user.status === "banned"
        ? "This account has been closed by an administrator."
        : `This account is suspended${until}.`,
      status: 403,
    });
  }

  // Trusted browser (members only): the password was correct and this
  // browser was trusted after a previous full sign-in, so skip the code.
  if (await useTrustedBrowser(req, res, user)) {
    await db.query("UPDATE users SET last_login_at = NOW() WHERE user_id = $1", [user.user_id]);
    await startSession(req, user);
    await audit(req, "login.success", { actorId: user.user_id, details: { method: "trusted-browser" } });
    return res.redirect(303, returnTo ?? "/");
  }

  // Second factor. Code entry can be paused for this account after too many
  // wrong codes (below); the person has proved they know the password, so it
  // is safe to say so. Trusted browsers (above) are not affected.
  if (user.twofa_locked_until && user.twofa_locked_until > new Date()) {
    const minutes = Math.max(1, Math.ceil((user.twofa_locked_until - Date.now()) / 60_000));
    return renderLogin(req, res, { error: pausedMessage(minutes), status: 429 });
  }
  const method = user.totp_enabled ? "totp" : "email";
  if (method === "email" && codesPerDay.isBlocked(user.user_id)) {
    return renderLogin(req, res, { error: CODES_USED_UP, status: 429 });
  }
  // The first session row for this visitor: they have a correct password.
  // It lasts as long as a signed-out form (signing in replaces it).
  req.session.cookie.maxAge = ANONYMOUS_SESSION_MS;
  req.session.pending = {
    userId: user.user_id, method, startedAt: Date.now(), attempts: 0, canTrust: user.role === "member", returnTo,
  };
  if (method === "email") await sendLoginCode(req, user);
  await audit(req, "login.password_ok", { actorId: user.user_id, details: { method } });
  return res.redirect(303, "/login");
});

async function sendLoginCode(req, user) {
  codesPerDay.hit(user.user_id);
  const code = crypto.randomInt(0, 1_000_000).toString().padStart(6, "0");
  const codeHash = hashCode(code, config.pepper);
  await db.query(
    `INSERT INTO login_otps (user_id, code_hash, attempts, expires_at, created_at)
     VALUES ($1, $2, 0, $3, NOW())
     ON CONFLICT (user_id) DO UPDATE
       SET code_hash = EXCLUDED.code_hash, attempts = 0, expires_at = EXCLUDED.expires_at, created_at = NOW()`,
    [user.user_id, codeHash, new Date(Date.now() + OTP_TTL_MS)],
  );
  sendInBackground(() => mail.loginCode(decryptField(user, "email"), decryptField(user, "firstName"), code));
}

function pendingLogin(req) {
  const pending = req.session.pending;
  if (!pending || Date.now() - pending.startedAt > PENDING_TTL_MS) {
    delete req.session.pending;
    return null;
  }
  return pending;
}

router.post("/login/verify", limits.otp, async (req, res) => {
  const pending = pendingLogin(req);
  if (!pending) return res.redirect("/login?restart=1");
  const code = String(req.body.code ?? "").replace(/\s+/g, "");
  const user = await findById(pending.userId);
  if (!user || user.status !== "active") {
    delete req.session.pending;
    return res.redirect("/login?restart=1");
  }
  if (user.twofa_locked_until && user.twofa_locked_until > new Date()) {
    delete req.session.pending;
    await db.query("DELETE FROM login_otps WHERE user_id = $1", [user.user_id]);
    const minutes = Math.max(1, Math.ceil((user.twofa_locked_until - Date.now()) / 60_000));
    return renderLogin(req, res, { error: pausedMessage(minutes), status: 429 });
  }

  let ok = false;
  let usedRecoveryCode = false;
  const recoveryCode = pending.method === "totp" ? normaliseRecoveryCode(req.body.code) : null;
  if (recoveryCode) {
    // Lost phone: a one-time recovery code. Removing it in the same UPDATE
    // means it can never be used twice, even by two requests at once.
    const { rowCount } = await db.query(
      "UPDATE users SET recovery_codes = array_remove(recovery_codes, $1) WHERE user_id = $2 AND $1 = ANY (recovery_codes)",
      [hashRecoveryCode(recoveryCode, config.pepper), user.user_id],
    );
    ok = usedRecoveryCode = rowCount === 1;
  } else if (pending.method === "totp") {
    const secret = decrypt(user.totp_secret_enc, config.encryptionKey, "users.totp_secret");
    const step = verifyTotp(secret, code, { lastUsedStep: user.totp_last_step === null ? null : Number(user.totp_last_step) });
    if (step !== null) {
      // Conditional update: two requests racing with the same code cannot both succeed.
      const { rowCount } = await db.query(
        "UPDATE users SET totp_last_step = $1 WHERE user_id = $2 AND (totp_last_step IS NULL OR totp_last_step < $1)",
        [step, user.user_id],
      );
      ok = rowCount === 1;
    }
  } else {
    const { rows } = await db.query(
      "UPDATE login_otps SET attempts = attempts + 1 WHERE user_id = $1 AND expires_at > NOW() RETURNING code_hash, attempts",
      [user.user_id],
    );
    const row = rows[0];
    if (row && row.attempts <= OTP_MAX_ATTEMPTS && /^\d{6}$/.test(code)) {
      ok = checkCode(code, row.code_hash, config.pepper);
    }
    if (ok) await db.query("DELETE FROM login_otps WHERE user_id = $1", [user.user_id]);
  }

  if (!ok) {
    pending.attempts += 1;
    // Per-ACCOUNT counting. The per-session and per-address limits alone can be
    // dodged by someone who knows the password (start a new sign-in, ask for a
    // new code, switch address). After maxFailedCodes wrong codes, code entry
    // pauses for the account; after maxCodeStreak in a row (NIST allows at most
    // 100) it pauses for 24 hours, and then every further wrong code restarts
    // that pause. A correct code, or a password reset, clears the counters.
    const { rows: [state] } = await db.query(
      `UPDATE users SET
         failed_2fa = CASE WHEN failed_2fa + 1 >= $2 THEN 0 ELSE failed_2fa + 1 END,
         failed_2fa_streak = failed_2fa_streak + 1,
         twofa_locked_until = CASE
           WHEN failed_2fa_streak + 1 >= $3 THEN NOW() + INTERVAL '24 hours'
           WHEN failed_2fa + 1 >= $2 THEN NOW() + make_interval(mins => $4)
           ELSE twofa_locked_until END
       WHERE user_id = $1
       RETURNING (twofa_locked_until > NOW()) AS paused,
                 CEIL(EXTRACT(EPOCH FROM (twofa_locked_until - NOW())) / 60)::int AS minutes`,
      [user.user_id, config.limits.maxFailedCodes, config.limits.maxCodeStreak, config.limits.codeLockMinutes],
    );
    await audit(req, "otp.failed", { actorId: user.user_id, details: { method: pending.method } });
    if (state?.paused) {
      delete req.session.pending;
      await db.query("DELETE FROM login_otps WHERE user_id = $1", [user.user_id]);
      await audit(req, "2fa.paused", { actorId: user.user_id, targetId: user.user_id, flagged: true, details: { minutes: state.minutes } });
      if (canSendPauseMail("2fa", user.user_id)) {
        sendInBackground(() => mail.twoFactorPaused(decryptField(user, "email"), decryptField(user, "firstName"), state.minutes));
      }
      return renderLogin(req, res, { error: pausedMessage(state.minutes), status: 429 });
    }
    if (pending.attempts >= OTP_MAX_ATTEMPTS) {
      delete req.session.pending;
      await db.query("DELETE FROM login_otps WHERE user_id = $1", [user.user_id]);
      await audit(req, "otp.too_many", { actorId: user.user_id });
      return renderLogin(req, res, { error: "Too many incorrect codes. Please sign in again.", status: 401 });
    }
    return renderLogin(req, res, { error: "That code is incorrect or has expired.", status: 401, step: "code" });
  }

  delete req.session.pending;
  limits.otp.refund(req); // a correct code isn't counted against the address
  const returnTo = safeNext(pending.returnTo) ?? "/";
  const { rows: [after] } = await db.query(
    `UPDATE users SET last_login_at = NOW(), failed_2fa = 0, failed_2fa_streak = 0, twofa_locked_until = NULL
     WHERE user_id = $1 RETURNING cardinality(recovery_codes) AS codes_left`,
    [user.user_id],
  );
  await startSession(req, user);
  // Only offered (and only honoured) for members, never admins.
  if (req.body.trust === "on" && !usedRecoveryCode && await trustThisBrowser(req, res, user)) {
    await audit(req, "trusted_browser.added", { actorId: user.user_id });
  }
  if (usedRecoveryCode) {
    await audit(req, "2fa.recovery_code_used", { actorId: user.user_id, flagged: true, details: { codesLeft: after.codes_left } });
    sendInBackground(() => mail.recoveryCodeUsed(decryptField(user, "email"), decryptField(user, "firstName"), after.codes_left));
    setFlash(req, "warning", `You signed in with a recovery code. You have ${after.codes_left} left. If you've lost your phone, set up your authenticator app again on the Account page.`);
  }
  await audit(req, "login.success", { actorId: user.user_id, details: { method: usedRecoveryCode ? "recovery-code" : pending.method } });
  return res.redirect(303, returnTo);
});

router.post("/login/resend", limits.otp, async (req, res) => {
  const pending = pendingLogin(req);
  if (!pending || pending.method !== "email") return res.redirect("/login?restart=1");
  const { rows } = await db.query(
    "SELECT EXTRACT(EPOCH FROM NOW() - created_at) AS age FROM login_otps WHERE user_id = $1",
    [pending.userId],
  );
  if (rows[0] && Number(rows[0].age) < RESEND_SECONDS) {
    return renderLogin(req, res, { error: `Please wait ${Math.ceil(RESEND_SECONDS - Number(rows[0].age))} seconds before asking for another code.`, status: 429, step: "code" });
  }
  if (codesPerDay.isBlocked(pending.userId)) {
    return renderLogin(req, res, { error: CODES_USED_UP, status: 429, step: "code" });
  }
  const user = await findById(pending.userId);
  if (user) await sendLoginCode(req, user);
  setFlash(req, "info", "We've sent a new code.");
  return res.redirect(303, "/login");
});

router.post("/logout", (req, res, next) => {
  const userId = req.session.userId;
  forgetSession(req.sessionID);
  req.session.destroy(err => {
    if (err) return next(err);
    res.clearCookie(req.app.get("sessionCookieName"), req.app.get("sessionCookieClear"));
    if (userId) audit(req, "logout", { actorId: userId });
    return res.redirect(303, "/login?notice=signedout");
  });
});

// ---------------------------------------------------------- password reset

router.get("/forgot-password", withCsrf, withPuzzle, (req, res) => {
  res.render("forgot-password.ejs", { error: null });
});

router.post("/forgot-password", limits.passwordReset, withPuzzle, async (req, res) => {
  const checkProblem = await browserCheckProblem(req, "reset", { withTurnstile: true });
  if (checkProblem) return res.status(400).render("forgot-password.ejs", { error: checkProblem });
  let email;
  try {
    email = validateEmail(req.body.email);
  } catch {
    return res.status(400).render("forgot-password.ejs", { error: "Enter a valid email address." });
  }

  // All the lookup and sending happens after the response, so the reply is
  // identical in content and timing for registered and unknown emails.
  sendInBackground(async () => {
    const user = await findByInbox(email);
    if (!user || user.status === "banned" || !canEmail(email)) return;
    const token = randomToken();
    await db.query(
      "UPDATE users SET reset_token_hash = $1, reset_expires = NOW() + INTERVAL '1 hour' WHERE user_id = $2",
      [hashToken(token), user.user_id],
    );
    await audit(req, "password.reset_requested", { actorId: null, targetId: user.user_id });
    await mail.passwordReset(email, decryptField(user, "firstName"), `${config.baseUrl}/reset-password/${token}`);
  });

  return res.render("message.ejs", {
    title: "Check your email",
    message: "If an account uses that email address, we've sent it a link to reset the password. The link expires in 1 hour.",
  });
});

async function userForResetToken(token) {
  if (!TOKEN_RE.test(token)) return null;
  const { rows } = await db.query(
    "SELECT * FROM users WHERE reset_token_hash = $1 AND reset_expires > NOW()",
    [hashToken(token)],
  );
  return rows[0] ?? null;
}

const invalidResetLink = res => res.status(400).render("message.ejs", {
  title: "Link not valid",
  message: "This reset link has expired or was already used. You can ask for a new one on the sign-in page.",
});

router.get("/reset-password/:token", noReferrer, withCsrf, async (req, res) => {
  const user = await userForResetToken(req.params.token);
  if (!user) return invalidResetLink(res);
  return res.render("reset-password.ejs", { token: req.params.token, error: null });
});

router.post("/reset-password/:token", limits.passwordReset, async (req, res) => {
  const { token } = req.params;
  const user = await userForResetToken(token);
  if (!user) return invalidResetLink(res);

  const { password, passwordConfirm } = req.body;
  const email = decryptField(user, "email");
  let problem = passwordProblem(password, {
    email, firstName: decryptField(user, "firstName"), lastName: decryptField(user, "lastName"), handle: user.handle,
  });
  if (!problem && password !== passwordConfirm) problem = "The two passwords don't match.";
  if (!problem && (await isPwned(password, { enabled: config.pwnedCheck }))) {
    problem = "This password has appeared in a data breach, so it isn't safe to use. Please choose another.";
  }
  if (problem) return res.status(400).render("reset-password.ejs", { token, error: problem });

  const passwordHash = await hashPassword(password, config.pepper);
  // The token check is repeated in the UPDATE so a link can only be used once
  // even if two requests arrive together.
  const { rows } = await db.query(
    `UPDATE users SET password_hash = $1, reset_token_hash = NULL, reset_expires = NULL,
            failed_attempts = 0, locked_until = NULL, email_verified = TRUE,
            failed_2fa = 0, failed_2fa_streak = 0, twofa_locked_until = NULL
     WHERE reset_token_hash = $2 AND reset_expires > NOW() RETURNING user_id`,
    [passwordHash, hashToken(token)],
  );
  if (!rows.length) return invalidResetLink(res);

  await revokeSessions(user.user_id); // sign out everywhere (stolen sessions die too)
  await forgetTrustedBrowsers(user.user_id); // and every trusted browser
  const isAdmin = user.role === "admin";
  await audit(req, isAdmin ? "admin.password_reset" : "password.reset_completed", { actorId: user.user_id, targetId: user.user_id });
  if (isAdmin) {
    await alertOtherAdmins(user.user_id, "An admin's password was reset",
      `The password for admin @${user.handle} was just reset using an email link, and all of their sessions were ended.`);
  }
  sendInBackground(() => mail.passwordChanged(email, decryptField(user, "firstName")));
  return res.redirect(303, "/login?notice=reset");
});

export default router;
