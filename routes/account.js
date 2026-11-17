// The signed-in user's own settings: password, two-factor, sessions,
// account deletion request.
import express from "express";
import { config } from "../config.js";
import { db } from "../db/pool.js";
import { requireAuth } from "../middleware/auth.js";
import { limits } from "../middleware/rateLimit.js";
import { noStore } from "../middleware/securityHeaders.js";
import { decryptField, revokeSessions } from "../db/users.js";
import { hashPassword, verifyPassword, passwordProblem, isPwned } from "../utils/passwords.js";
import { encrypt, decrypt, maskEmail } from "../utils/crypto.js";
import { generateSecret, verifyTotp, otpauthUri, formatSecret, currentStep } from "../utils/totp.js";
import { mail, sendInBackground } from "../utils/mailer.js";
import { generateRecoveryCodes, hashRecoveryCode, normaliseRecoveryCode } from "../utils/recoveryCodes.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";
import { alertOtherAdmins } from "../utils/adminAlerts.js";
import { listTrustedBrowsers, forgetTrustedBrowsers, forgetTrustedBrowser } from "../utils/trustedDevices.js";
import { isUuid } from "../utils/validation.js";

const router = express.Router();
router.use(requireAuth, noStore);

const back = (req, res, type, text) => {
  setFlash(req, type, text);
  return res.redirect(303, "/account");
};

async function checkPassword(req) {
  const password = typeof req.body.currentPassword === "string" ? req.body.currentPassword : "";
  if (!password || password.length > 128) return false;
  return verifyPassword(password, req.user.password_hash, config.pepper);
}

async function renderAccount(req, res, { setup = null, recoveryCodes = null } = {}) {
  const { rows } = await db.query(
    `SELECT COUNT(*)::int AS n FROM "session" WHERE sess->>'userId' = $1 AND expire > NOW()`,
    [req.user.user_id],
  );
  const { rows: [codes] } = await db.query(
    "SELECT cardinality(recovery_codes) AS n FROM users WHERE user_id = $1",
    [req.user.user_id],
  );
  res.render("account.ejs", {
    email: maskEmail(decryptField(req.user, "email")),
    totpEnabled: req.user.totp_enabled && !setup,
    replacingApp: Boolean(setup && req.user.totp_enabled),
    sessionCount: rows[0].n,
    recoveryCodesLeft: codes.n,
    trustedBrowsers: req.user.role === "member" ? await listTrustedBrowsers(req, req.user.user_id) : [],
    deletionRequestedAt: req.user.deletion_requested_at,
    role: req.user.role,
    setup,
    recoveryCodes,
  });
}

router.get("/", (req, res) => renderAccount(req, res));

// ---------------------------------------------------------- password

router.post("/password", limits.passwordReset, async (req, res) => {
  if (!(await checkPassword(req))) {
    await audit(req, "password.change_failed");
    return back(req, res, "error", "Your current password was not correct.");
  }
  const { newPassword, newPasswordConfirm } = req.body;
  const email = decryptField(req.user, "email");
  let problem = passwordProblem(newPassword, {
    email, firstName: decryptField(req.user, "firstName"), lastName: decryptField(req.user, "lastName"), handle: req.user.handle,
  });
  if (!problem && newPassword !== newPasswordConfirm) problem = "The two new passwords don't match.";
  if (!problem && (await isPwned(newPassword, { enabled: config.pwnedCheck }))) {
    problem = "This password has appeared in a data breach, so it isn't safe to use. Please choose another.";
  }
  if (problem) return back(req, res, "error", problem);

  await db.query("UPDATE users SET password_hash = $1 WHERE user_id = $2", [
    await hashPassword(newPassword, config.pepper), req.user.user_id,
  ]);
  await revokeSessions(req.user.user_id, req.sessionID); // other devices signed out
  await forgetTrustedBrowsers(req.user.user_id);
  const isAdmin = req.user.role === "admin";
  await audit(req, isAdmin ? "admin.password_changed" : "password.changed", { targetId: req.user.user_id });
  if (isAdmin) {
    await alertOtherAdmins(req.user.user_id, "An admin changed their password",
      `Admin @${req.user.handle} changed their password from the Account page.`);
  }
  sendInBackground(() => mail.passwordChanged(email, decryptField(req.user, "firstName")));
  return back(req, res, "success", "Password changed. You've been signed out on every other device.");
});

router.post("/sessions/revoke", async (req, res) => {
  await revokeSessions(req.user.user_id, req.sessionID);
  await forgetTrustedBrowsers(req.user.user_id);
  await audit(req, "session.revoked_others");
  return back(req, res, "success", "Signed out of all other devices.");
});

// ---------------------------------------------------------- authenticator app

// Start setting up an app. Replacing an existing app (e.g. a new phone)
// needs the password, so an unattended signed-in browser can't swap it.
router.post("/2fa/start", limits.otp, async (req, res) => {
  if (req.user.totp_enabled && !(await checkPassword(req))) {
    return back(req, res, "error", "Enter your password to set up the app on a new phone.");
  }
  // The secret stays in the server-side session until the user proves
  // their app works, so a half-finished setup can never lock them out.
  const secret = generateSecret();
  req.session.totpSetup = { secret, startedAt: Date.now() };
  return renderAccount(req, res, { setup: { secret: formatSecret(secret), uri: otpauthUri(secret, req.user.handle) } });
});

async function issueRecoveryCodes(userId) {
  const codes = generateRecoveryCodes();
  await db.query("UPDATE users SET recovery_codes = $1 WHERE user_id = $2", [
    codes.map(code => hashRecoveryCode(code, config.pepper)), userId,
  ]);
  return codes;
}

router.post("/2fa/confirm", limits.otp, async (req, res) => {
  const setup = req.session.totpSetup;
  if (!setup || Date.now() - setup.startedAt > 15 * 60_000) {
    delete req.session.totpSetup;
    return back(req, res, "error", "Setup timed out. Please start again.");
  }
  const step = verifyTotp(setup.secret, String(req.body.code ?? "").replace(/\s+/g, ""));
  if (step === null) return back(req, res, "error", "That code didn't match. Start setup again and check your phone's clock is correct.");

  await db.query(
    "UPDATE users SET totp_secret_enc = $1, totp_enabled = TRUE, totp_last_step = $2 WHERE user_id = $3",
    [encrypt(setup.secret, config.encryptionKey, "users.totp_secret"), step, req.user.user_id],
  );
  delete req.session.totpSetup;
  await forgetTrustedBrowsers(req.user.user_id); // sign-in protection changed: trust again from scratch
  const codes = await issueRecoveryCodes(req.user.user_id);
  await audit(req, "2fa.totp_enabled");
  req.user.totp_enabled = true;
  res.locals.flash = { type: "success", text: "Authenticator app turned on. Save your recovery codes below." };
  return renderAccount(req, res, { recoveryCodes: codes });
});

router.post("/2fa/recovery-codes", limits.otp, async (req, res) => {
  if (!req.user.totp_enabled) return back(req, res, "info", "Recovery codes are only used with an authenticator app.");
  if (!(await checkPassword(req))) return back(req, res, "error", "Your password was not correct.");
  const codes = await issueRecoveryCodes(req.user.user_id);
  await audit(req, "2fa.recovery_codes_replaced", { flagged: true });
  return renderAccount(req, res, { recoveryCodes: codes });
});

// Turning the app off needs the password AND proof of the second factor
// (a current app code or a recovery code).
router.post("/2fa/disable", limits.otp, async (req, res) => {
  if (!req.user.totp_enabled) return back(req, res, "info", "No authenticator app is set up.");
  const passwordOk = await checkPassword(req);
  let factorOk = false;
  const recovery = normaliseRecoveryCode(req.body.code);
  if (passwordOk && recovery) {
    const { rowCount } = await db.query(
      "UPDATE users SET recovery_codes = array_remove(recovery_codes, $1) WHERE user_id = $2 AND $1 = ANY (recovery_codes)",
      [hashRecoveryCode(recovery, config.pepper), req.user.user_id],
    );
    factorOk = rowCount === 1;
  } else if (passwordOk) {
    const secret = decrypt(req.user.totp_secret_enc, config.encryptionKey, "users.totp_secret");
    const lastStep = req.user.totp_last_step === null ? null : Number(req.user.totp_last_step);
    factorOk = verifyTotp(secret, String(req.body.code ?? ""), { lastUsedStep: lastStep }) !== null;
  }
  if (!passwordOk || !factorOk) {
    await audit(req, "2fa.disable_failed", { flagged: true });
    return back(req, res, "error", "Password or code incorrect. Your authenticator app is still on.");
  }
  await db.query(
    "UPDATE users SET totp_secret_enc = NULL, totp_enabled = FALSE, recovery_codes = '{}', totp_last_step = $2 WHERE user_id = $1",
    [req.user.user_id, currentStep() + 1],
  );
  await forgetTrustedBrowsers(req.user.user_id);
  await audit(req, "2fa.totp_disabled");
  return back(req, res, "success", "Authenticator app turned off. You'll get sign-in codes by email instead.");
});

// ---------------------------------------------------------- trusted browsers

router.post("/trusted/:deviceId/remove", async (req, res) => {
  if (isUuid(req.params.deviceId) && await forgetTrustedBrowser(req.user.user_id, req.params.deviceId)) {
    await audit(req, "trusted_browser.removed");
  }
  return back(req, res, "success", "That browser will ask for a code next time.");
});

router.post("/trusted/remove-all", async (req, res) => {
  await forgetTrustedBrowsers(req.user.user_id);
  await audit(req, "trusted_browser.removed_all");
  return back(req, res, "success", "No browsers are trusted now. Every sign-in will ask for a code.");
});

// ---------------------------------------------------------- deletion request

router.post("/delete-request", async (req, res) => {
  if (!(await checkPassword(req))) return back(req, res, "error", "Your password was not correct.");
  await db.query("UPDATE users SET deletion_requested_at = NOW() WHERE user_id = $1 AND deletion_requested_at IS NULL", [req.user.user_id]);
  await audit(req, "account.deletion_requested", { flagged: true });
  return back(req, res, "success", "Deletion requested. An admin will delete your account and all your recipes. You can cancel until then.");
});

router.post("/delete-cancel", async (req, res) => {
  await db.query("UPDATE users SET deletion_requested_at = NULL WHERE user_id = $1", [req.user.user_id]);
  await audit(req, "account.deletion_cancelled");
  return back(req, res, "success", "Deletion request cancelled.");
});

export default router;
