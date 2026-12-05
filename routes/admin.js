// Admin area: users, moderation, reports, audit log and admin changes.
//
// Separation of duties: with ONE admin, that admin acts alone. Once there
// are TWO OR MORE admins, the major actions (granting admin, removing
// admin - including stepping down - and deleting an admin's account) need
// a request from one admin and approval from a DIFFERENT admin. The
// database also refuses an approval by the requester (CHECK constraint).
import express from "express";
import { config } from "../config.js";
import { db, withTransaction } from "../db/pool.js";
import { requireAdmin } from "../middleware/auth.js";
import { limits } from "../middleware/rateLimit.js";
import { noStore } from "../middleware/securityHeaders.js";
import { deleteImages } from "../middleware/upload.js";
import { findById, displayName, decryptField, countAdmins, revokeSessions } from "../db/users.js";
import { confirmCurrentPassword } from "../utils/stepUp.js";
import { emailIndex, maskEmail } from "../utils/crypto.js";
import { isUuid, pageNumber, validateReason, ValidationError } from "../utils/validation.js";
import { mail, sendInBackground } from "../utils/mailer.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";
import { ROLE_PERMISSIONS, MAJOR_ACTIONS } from "../utils/permissions.js";
import { forgetTrustedBrowsers } from "../utils/trustedDevices.js";
import { limit, isOn, saveSetting, clearSetting, changedKeys } from "../utils/settings.js";
import { ADMIN_EDITABLE, ADMIN_SECTIONS, SWITCH_KEYS, limitDefinition, switchDefinition, resolveLimits } from "../utils/limitConfig.js";
import { paceDetails } from "../utils/monthlyPace.js";
import { outboundStats } from "../utils/outboundBudget.js";
import { awakeMinutesToday } from "../utils/dbAwake.js";
import { photoReadStats } from "../utils/imageCache.js";
import { anonymousBudgetStats } from "../utils/anonymousBudget.js";
import { checkStorage } from "../utils/storageGuard.js";

// Today's use of every free-plan budget, for the dashboard. Monthly plans
// (Render data, Neon time and transfer) carry unused days over
// (utils/monthlyPace.js); daily ones (emails, sign-ups) don't.
async function usageToday() {
  const row = (label, used, max, unit, extra = {}) => ({
    label, used: Math.round(used * 10) / 10, max: Math.round(max * 10) / 10, unit,
    pct: max > 0 ? Math.min(100, Math.round((used / max) * 100)) : 100, ...extra,
  });
  const monthly = (label, name, used, toUnit, unit) => {
    const p = paceDetails(name);
    return row(label, used, p.today / toUnit, unit, {
      monthly: true, daily: p.daily / toUnit, carried: Math.max(0, (p.today - p.daily) / toUnit),
      periodUsed: p.usedBefore === null ? null : Math.round((p.usedBefore / toUnit + used) * 10) / 10,
      periodCap: Math.round(p.periodCap / toUnit), nextReset: p.nextReset,
    });
  };
  const { rows: [counts] } = await db.query(`SELECT
      (SELECT COALESCE(MAX(count), 0) FROM daily_counters WHERE day = (NOW() AT TIME ZONE 'UTC')::date AND name = 'email')::int AS emails,
      (SELECT COUNT(*) FROM users WHERE created_at >= date_trunc('day', NOW() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')::int AS signups,
      (SELECT COALESCE(SUM(size_bytes), 0) FROM images)::bigint AS photo_bytes`);
  let storage = { mb: 0 };
  try { storage = await checkStorage(); } catch { /* shown as 0 */ }
  return [
    monthly("Data sent to visitors (Render)", "out", outboundStats().mbToday, 1024, "MB"),
    monthly("Database awake time (Neon)", "awake", awakeMinutesToday() / 60, 60, "hours"),
    monthly("Photos read from the database (Neon)", "photo", photoReadStats().mbToday, 1024, "MB"),
    row("Emails sent", counts.emails, limit("emailDailyBudget"), "emails"),
    row("Sign-ups", counts.signups, limit("rateSignupSiteDay"), "sign-ups"),
    row("Signed-out pages built from the database", anonymousBudgetStats().views, limit("anonPagesPerDay"), "pages"),
    row("Database size", storage.mb, limit("dbSizeMb"), "MB", { total: true }),
    row("Photo storage", Number(counts.photo_bytes) / 1024 / 1024, limit("maxTotalImageMb"), "MB", { total: true }),
  ];
}

const router = express.Router();
router.use(requireAdmin, noStore);

const notFound = res => res.status(404).render("error.ejs", { title: "Not found", message: "That item doesn't exist." });
for (const name of ["id", "requestId", "reportId"]) {
  router.param(name, (req, res, next, value) => (isUuid(value) ? next() : notFound(res)));
}

// Where to return after a moderation action. Only same-site paths.
const safeBack = value =>
  typeof value === "string" && /^\/(?!\/)[a-z0-9/_-]*$/i.test(value) ? value : "/admin/reports";

const backTo = (req, res, url, type, text) => {
  setFlash(req, type, text);
  return res.redirect(303, url);
};

// Step-up check: major actions need the admin's password again, so an
// unattended signed-in browser can't be used to take over the site.
// Wrong guesses are limited per account (utils/stepUp.js).
const confirmPassword = req => confirmCurrentPassword(req);

// Returns true when the admin's password was right. Otherwise it flags the
// attempt, sends the admin back with a message, and returns false.
async function stepUpOrBack(req, res, url, targetId) {
  if (await confirmPassword(req)) return true;
  await audit(req, "admin.step_up_failed", { targetId, flagged: true });
  backTo(req, res, url, "error", "Your password was not correct.");
  return false;
}

function reasonOrFlash(req, res, url) {
  try {
    return validateReason(req.body.reason);
  } catch (err) {
    backTo(req, res, url, "error", err.message);
    return null;
  }
}

async function notifyAdmins(exceptId, subject, text, alsoExceptId = null) {
  const { rows } = await db.query(
    "SELECT user_id, email_enc FROM users WHERE role = 'admin' AND status = 'active' AND user_id <> $1 AND ($2::uuid IS NULL OR user_id <> $2)",
    [exceptId, alsoExceptId],
  );
  for (const admin of rows) {
    sendInBackground(() => mail.adminNotice(decryptField(admin, "email"), subject, `${text}\n\nReview it in the admin area: ${config.baseUrl}/admin/requests`));
  }
}

async function imagesOf(client, userId) {
  const { rows } = await client.query(
    "SELECT main_image, extra_images FROM recipes WHERE user_id = $1",
    [userId],
  );
  return rows.flatMap(r => [r.main_image, ...r.extra_images]);
}

// ---------------------------------------------------------------- dashboard

router.get("/", async (req, res) => {
  await db.query("UPDATE admin_requests SET status = 'expired' WHERE status = 'pending' AND expires_at < NOW()");
  const { rows } = await db.query(`
    SELECT
      (SELECT COUNT(*) FROM users)::int AS users,
      (SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active')::int AS admins,
      (SELECT COUNT(*) FROM users WHERE status <> 'active')::int AS restricted,
      (SELECT COUNT(*) FROM users WHERE deletion_requested_at IS NOT NULL)::int AS deletion_requests,
      (SELECT COUNT(*) FROM recipes)::int AS recipes,
      (SELECT COUNT(*) FROM reports WHERE status = 'open')::int AS open_reports,
      (SELECT COUNT(*) FROM admin_requests WHERE status = 'pending')::int AS pending_requests,
      (SELECT COUNT(*) FROM audit_log WHERE flagged AND created_at > NOW() - INTERVAL '24 hours')::int AS flagged_24h`);
  res.render("admin/dashboard.ejs", {
    stats: rows[0], section: "dashboard", usesApp: req.user.totp_enabled, usage: await usageToday(),
    stages: { warn: limit("budgetWarnPct"), signedOut: limit("outSignedOutPct"), members: limit("budgetMembersPct"), carryDays: limit("carryMaxDays"),
      carryMode: ["switched off", "spread over the next week", "kept in a pot", "spread over the rest of the month"][limit("carryMode")] },
  });
});

// ---------------------------------------------------------------- users

router.get("/users", async (req, res) => {
  const q = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 254) : "";
  const filter = ["admins", "restricted", "deletion"].includes(req.query.filter) ? req.query.filter : "";
  const page = pageNumber(req.query.page, limit("maxBrowsePage"));
  const pageSize = limit("adminRowsPerPage");
  // An email search uses the blind index: the exact address finds the
  // account without the admin ever seeing other people's addresses.
  const byEmail = q.includes("@") ? emailIndex(q, config.emailIndexKey) : null;
  const { rows } = await db.query(
    `SELECT u.user_id, u.handle, u.email_enc, u.first_name_enc, u.last_name_enc, u.role, u.status,
            u.suspended_until, u.email_verified, u.created_at, u.last_login_at, u.deletion_requested_at,
            (SELECT COUNT(*) FROM recipes r WHERE r.user_id = u.user_id)::int AS recipe_count
     FROM users u
     WHERE ($1::text IS NULL OR u.email_hash = $1)
       AND ($2 = '' OR $1::text IS NOT NULL OR u.handle LIKE $2 || '%')
       AND ($3 <> 'admins' OR u.role = 'admin')
       AND ($3 <> 'restricted' OR u.status <> 'active')
       AND ($3 <> 'deletion' OR u.deletion_requested_at IS NOT NULL)
     ORDER BY u.created_at DESC LIMIT $4 OFFSET $5`,
    [byEmail, byEmail ? "" : q.toLowerCase().replace(/[^a-z0-9]/g, ""), filter, pageSize + 1, (page - 1) * pageSize],
  );
  // Looking someone up by email is recorded (not flagged), so lookups of
  // personal data are accountable.
  if (byEmail) await audit(req, "admin.email_lookup", { details: { found: rows.length > 0 } });
  const users = rows.slice(0, pageSize).map(u => ({
    ...u, name: displayName(u), email: maskEmail(decryptField(u, "email")),
  }));
  res.render("admin/users.ejs", { users, q, filter, page, hasNext: rows.length > pageSize, section: "users" });
});

router.get("/users/:id", async (req, res) => {
  const target = await findById(req.params.id);
  if (!target) return notFound(res);
  const { rows: [counts] } = await db.query(
    `SELECT (SELECT COUNT(*) FROM recipes WHERE user_id = $1)::int AS recipes,
            (SELECT COUNT(*) FROM comments WHERE user_id = $1)::int AS comments,
            (SELECT COUNT(*) FROM reports WHERE target_type = 'user' AND target_id = $1)::int AS reports_against,
            (SELECT COUNT(*) FROM reports WHERE reporter_id = $1)::int AS reports_made`,
    [target.user_id],
  );
  const { rows: requests } = await db.query(
    "SELECT * FROM admin_requests WHERE target_user_id = $1 AND status = 'pending' AND expires_at > NOW()",
    [target.user_id],
  );
  const { rows: history } = await db.query(
    `SELECT a.action, a.created_at, a.details, actor.handle AS actor_handle
     FROM audit_log a LEFT JOIN users actor ON actor.user_id = a.actor_id
     WHERE a.target_id = $1 ORDER BY a.created_at DESC LIMIT 15`,
    [target.user_id],
  );
  res.render("admin/user.ejs", {
    target: {
      ...target,
      name: displayName(target),
      email: maskEmail(decryptField(target, "email")),
    },
    counts,
    requests,
    history,
    adminCount: await countAdmins(),
    isSelf: target.user_id === req.user.user_id,
    permissions: ROLE_PERMISSIONS[target.role],
    majorActions: MAJOR_ACTIONS,
    section: "users",
  });
});

// Ordinary moderation of members: one admin, logged. Admins can't be
// suspended, banned or deleted this way; that goes through the major
// action process below.
async function memberTarget(req, res) {
  const target = await findById(req.params.id);
  const url = `/admin/users/${req.params.id}`;
  if (!target) {
    notFound(res);
    return null;
  }
  if (target.user_id === req.user.user_id || target.role === "admin") {
    backTo(req, res, url, "error", "Admins can only be changed through the admin-change process.");
    return null;
  }
  return target;
}

router.post("/users/:id/suspend", limits.write, async (req, res) => {
  const target = await memberTarget(req, res);
  if (!target) return;
  const url = `/admin/users/${target.user_id}`;
  const reason = reasonOrFlash(req, res, url);
  if (!reason) return;
  const days = Number(req.body.days);
  if (!Number.isInteger(days) || days < 1 || days > 30) return backTo(req, res, url, "error", "Choose a suspension of 1 to 30 days.");
  await db.query(
    "UPDATE users SET status = 'suspended', suspended_until = NOW() + make_interval(days => $2) WHERE user_id = $1 AND role = 'member'",
    [target.user_id, days],
  );
  await revokeSessions(target.user_id);
  await audit(req, "user.suspended", { targetId: target.user_id, details: { days, reason } });
  return backTo(req, res, url, "success", `Suspended for ${days} day(s) and signed out.`);
});

router.post("/users/:id/ban", limits.write, async (req, res) => {
  const target = await memberTarget(req, res);
  if (!target) return;
  const url = `/admin/users/${target.user_id}`;
  const reason = reasonOrFlash(req, res, url);
  if (!reason) return;
  await db.query(
    "UPDATE users SET status = 'banned', suspended_until = NULL WHERE user_id = $1 AND role = 'member'",
    [target.user_id],
  );
  await revokeSessions(target.user_id);
  await audit(req, "user.banned", { targetId: target.user_id, details: { reason } });
  return backTo(req, res, url, "success", "Banned and signed out. Their recipes are hidden from everyone.");
});

router.post("/users/:id/reinstate", limits.write, async (req, res) => {
  const target = await memberTarget(req, res);
  if (!target) return;
  await db.query("UPDATE users SET status = 'active', suspended_until = NULL WHERE user_id = $1", [target.user_id]);
  await audit(req, "user.reinstated", { targetId: target.user_id });
  return backTo(req, res, `/admin/users/${target.user_id}`, "success", "Account reinstated.");
});

// A member who lost their phone AND their recovery codes asks for help.
// The admin removes the app (back to email codes); the member is emailed,
// signed out everywhere, and the event is flagged. Admins' own 2FA can only
// be reset from the server command line (scripts/reset-2fa.js).
router.post("/users/:id/reset-2fa", limits.write, async (req, res) => {
  const target = await memberTarget(req, res);
  if (!target) return;
  const url = `/admin/users/${target.user_id}`;
  const reason = reasonOrFlash(req, res, url);
  if (!reason) return;
  if (!(await stepUpOrBack(req, res, url, target.user_id))) return;
  await db.query(
    "UPDATE users SET totp_enabled = FALSE, totp_secret_enc = NULL, recovery_codes = '{}', failed_2fa = 0, failed_2fa_streak = 0, twofa_locked_until = NULL WHERE user_id = $1 AND role = 'member'",
    [target.user_id],
  );
  await revokeSessions(target.user_id);
  await forgetTrustedBrowsers(target.user_id);
  await audit(req, "2fa.reset_by_admin", { targetId: target.user_id, details: { reason } });
  sendInBackground(() => mail.twoFactorReset(decryptField(target, "email"), decryptField(target, "firstName")));
  return backTo(req, res, url, "success", "Authenticator app removed. They'll get sign-in codes by email and have been told.");
});

router.post("/users/:id/delete", limits.write, async (req, res) => {
  const target = await findById(req.params.id);
  if (!target) return notFound(res);
  const url = `/admin/users/${target.user_id}`;
  const reason = reasonOrFlash(req, res, url);
  if (!reason) return;
  if (req.body.confirmHandle !== target.handle) {
    return backTo(req, res, url, "error", "Type the account's handle exactly to confirm deletion.");
  }
  if (target.role === "admin") return requestMajor(req, res, target, "delete_admin", reason);
  if (!(await stepUpOrBack(req, res, url, target.user_id))) return;

  const images = await withTransaction(async client => {
    const files = await imagesOf(client, target.user_id);
    const { rowCount } = await client.query("DELETE FROM users WHERE user_id = $1 AND role = 'member'", [target.user_id]);
    return rowCount ? files : null;
  });
  if (!images) return backTo(req, res, url, "error", "The account could not be deleted.");
  await deleteImages(images);
  sendInBackground(() => mail.accountDeleted(decryptField(target, "email"), decryptField(target, "firstName")));
  await revokeSessions(target.user_id);
  await audit(req, "user.deleted_by_admin", {
    targetId: target.user_id,
    details: { reason, handle: target.handle, requestedByUser: Boolean(target.deletion_requested_at) },
  });
  return backTo(req, res, "/admin/users", "success", `Account ${target.handle} and all its content were deleted.`);
});

// ---------------------------------------------------------------- major actions

async function applyMajor(client, action, targetId) {
  if (action === "grant_admin") {
    const { rowCount } = await client.query(
      "UPDATE users SET role = 'admin' WHERE user_id = $1 AND role = 'member' AND status = 'active' AND email_verified",
      [targetId],
    );
    if (!rowCount) throw new ValidationError("That person can't be made an admin (they must be an active, verified member).");
    await forgetTrustedBrowsers(targetId, client); // admins always need a code
    return [];
  }

  // Removing or deleting an admin must never leave the site with no admin.
  // FOR UPDATE locks the admin rows so two approvals can't race past this check.
  const { rows: admins } = await client.query(
    "SELECT user_id FROM users WHERE role = 'admin' AND status = 'active' FOR UPDATE",
  );
  if (!admins.some(a => a.user_id === targetId)) throw new ValidationError("That person is no longer an admin.");
  if (admins.length < 2) throw new ValidationError("This would leave the site with no admin.");

  if (action === "revoke_admin") {
    await client.query("UPDATE users SET role = 'member' WHERE user_id = $1", [targetId]);
    return [];
  }
  const files = await imagesOf(client, targetId);
  await client.query("DELETE FROM users WHERE user_id = $1", [targetId]);
  return files;
}

async function requestMajor(req, res, target, action, reason) {
  const url = `/admin/users/${target.user_id}`;
  if (!(await confirmPassword(req))) {
    await audit(req, "admin.step_up_failed", { targetId: target.user_id, flagged: true });
    return backTo(req, res, url, "error", "Your password was not correct.");
  }
  const adminCount = await countAdmins();

  if (action !== "grant_admin" && adminCount < 2) {
    return backTo(req, res, url, "error",
      "You're the only admin, so this would leave the site without one. Make someone else an admin first.");
  }

  if (action === "grant_admin" && adminCount === 1) {
    // Sole admin: acts alone (there is nobody else to approve).
    try {
      await withTransaction(async client => {
        const { rows } = await client.query("SELECT role FROM users WHERE user_id = $1 FOR UPDATE", [req.user.user_id]);
        if (rows[0]?.role !== "admin") throw new ValidationError("You are no longer an admin.");
        await applyMajor(client, action, target.user_id);
      });
    } catch (err) {
      if (!err.expose) throw err;
      return backTo(req, res, url, "error", err.message);
    }
    await audit(req, "admin.granted", { targetId: target.user_id, details: { reason, mode: "sole-admin" } });
    return backTo(req, res, url, "success", `${target.handle} is now an admin. From now on, admin changes need two admins.`);
  }

  try {
    const { rows } = await db.query(
      `INSERT INTO admin_requests (action, target_user_id, requested_by, reason)
       VALUES ($1, $2, $3, $4) RETURNING request_id`,
      [action, target.user_id, req.user.user_id, reason],
    );
    await audit(req, "admin.request_created", { targetId: target.user_id, details: { action, reason, requestId: rows[0].request_id } });
  } catch (err) {
    if (err.code !== "23505") throw err;
    return backTo(req, res, url, "warning", "There's already a pending request for this.");
  }
  await notifyAdmins(req.user.user_id, "Approval needed",
    `${req.user.handle} has asked to: ${MAJOR_ACTIONS[action]} (${target.handle}).\nReason: ${reason}\n\nAnother admin must approve or reject this within 72 hours.`);
  return backTo(req, res, "/admin/requests", "success", "Request created. Another admin must approve it within 72 hours.");
}

router.post("/users/:id/grant-admin", limits.write, async (req, res) => {
  const target = await findById(req.params.id);
  if (!target) return notFound(res);
  const reason = reasonOrFlash(req, res, `/admin/users/${target.user_id}`);
  if (!reason) return;
  if (target.role === "admin") return backTo(req, res, `/admin/users/${target.user_id}`, "info", "They're already an admin.");
  return requestMajor(req, res, target, "grant_admin", reason);
});

router.post("/users/:id/revoke-admin", limits.write, async (req, res) => {
  const target = await findById(req.params.id);
  if (!target) return notFound(res);
  const reason = reasonOrFlash(req, res, `/admin/users/${target.user_id}`);
  if (!reason) return;
  if (target.role !== "admin") return backTo(req, res, `/admin/users/${target.user_id}`, "info", "They aren't an admin.");
  return requestMajor(req, res, target, "revoke_admin", reason);
});

router.get("/requests", async (req, res) => {
  await db.query("UPDATE admin_requests SET status = 'expired' WHERE status = 'pending' AND expires_at < NOW()");
  const { rows } = await db.query(
    `SELECT ar.*, t.handle AS target_handle, rq.handle AS requester_handle, d.handle AS decider_handle
     FROM admin_requests ar
     JOIN users t ON t.user_id = ar.target_user_id
     LEFT JOIN users rq ON rq.user_id = ar.requested_by
     LEFT JOIN users d ON d.user_id = ar.decided_by
     ORDER BY (ar.status = 'pending') DESC, ar.created_at DESC LIMIT 50`,
  );
  res.render("admin/requests.ejs", { requests: rows, majorActions: MAJOR_ACTIONS, section: "requests" });
});

router.post("/requests/:requestId/approve", limits.write, async (req, res) => {
  if (!(await confirmPassword(req))) {
    await audit(req, "admin.step_up_failed", { targetId: req.params.requestId, flagged: true });
    return backTo(req, res, "/admin/requests", "error", "Your password was not correct.");
  }
  let request;
  let files = [];
  let target = null;
  try {
    await withTransaction(async client => {
      const { rows } = await client.query(
        "SELECT * FROM admin_requests WHERE request_id = $1 FOR UPDATE",
        [req.params.requestId],
      );
      request = rows[0];
      if (!request || request.status !== "pending" || request.expires_at < new Date()) {
        throw new ValidationError("This request is no longer pending.");
      }
      if (request.requested_by === req.user.user_id) {
        throw new ValidationError("You can't approve your own request. Another admin must approve it.");
      }
      const me = await client.query("SELECT role FROM users WHERE user_id = $1 FOR UPDATE", [req.user.user_id]);
      if (me.rows[0]?.role !== "admin") throw new ValidationError("You are no longer an admin.");
      target = await findById(request.target_user_id, client); // read before it may be deleted

      files = await applyMajor(client, request.action, request.target_user_id);
      await client.query(
        "UPDATE admin_requests SET status = 'approved', decided_by = $1, decided_at = NOW() WHERE request_id = $2",
        [req.user.user_id, request.request_id],
      );
    });
  } catch (err) {
    if (!err.expose) throw err;
    return backTo(req, res, "/admin/requests", "error", err.message);
  }

  await deleteImages(files);
  if (request.action !== "grant_admin") await revokeSessions(request.target_user_id);
  const logAction = { grant_admin: "admin.granted", revoke_admin: "admin.revoked", delete_admin: "admin.account_deleted" }[request.action];
  await audit(req, "admin.request_approved", { targetId: request.target_user_id, details: { requestId: request.request_id } });
  await audit(req, logAction, { targetId: request.target_user_id, details: { requestId: request.request_id, requestedBy: request.requested_by } });
  await notifyAdmins(req.user.user_id, "Admin change approved", `${req.user.handle} approved: ${MAJOR_ACTIONS[request.action]} (@${target.handle}).`, target.user_id);
  // The person affected is always told.
  const to = decryptField(target, "email");
  const name = decryptField(target, "firstName");
  sendInBackground(() => (request.action === "delete_admin"
    ? mail.accountDeleted(to, name)
    : mail.adminNotice(to, request.action === "grant_admin" ? "You're now an admin" : "Your admin role was removed",
      request.action === "grant_admin"
        ? `Hello ${name},\n\nYou've been made an admin of Secure Food Blog (approved by @${req.user.handle}). Admins are signed out after 15 minutes of inactivity and always need a sign-in code.`
        : `Hello ${name},\n\nYour admin role was removed (approved by @${req.user.handle}). You've been signed out; your member account is unchanged.`)));
  return backTo(req, res, "/admin/requests", "success", "Approved and carried out.");
});

router.post("/requests/:requestId/reject", limits.write, async (req, res) => {
  // The requester cancels; anyone else rejects.
  const { rows } = await db.query(
    `UPDATE admin_requests
     SET status = CASE WHEN requested_by = $2 THEN 'cancelled' ELSE 'rejected' END,
         decided_by = $2, decided_at = NOW()
     WHERE request_id = $1 AND status = 'pending' RETURNING status, target_user_id`,
    [req.params.requestId, req.user.user_id],
  );
  if (!rows.length) return backTo(req, res, "/admin/requests", "error", "This request is no longer pending.");
  await audit(req, `admin.request_${rows[0].status}`, { targetId: rows[0].target_user_id, details: { requestId: req.params.requestId } });
  return backTo(req, res, "/admin/requests", "success", `Request ${rows[0].status}.`);
});

// ---------------------------------------------------------------- reports & content


router.get("/reports", async (req, res) => {
  const status = ["open", "actioned", "dismissed"].includes(req.query.status) ? req.query.status : "open";
  const page = pageNumber(req.query.page, limit("maxBrowsePage"));
  const pageSize = limit("reportsPerPage");
  const { rows } = await db.query(
    `SELECT rp.*, reporter.handle AS reporter_handle,
            r.title AS recipe_title, r.is_hidden AS recipe_hidden,
            c.body AS comment_body, c.recipe_id AS comment_recipe_id, c.is_hidden AS comment_hidden,
            tu.handle AS user_handle, tu.status AS user_status,
            COALESCE(r.user_id, c.user_id, tu.user_id) AS owner_id
     FROM reports rp
     LEFT JOIN users reporter ON reporter.user_id = rp.reporter_id
     LEFT JOIN recipes r  ON rp.target_type = 'recipe'  AND r.recipe_id = rp.target_id
     LEFT JOIN comments c ON rp.target_type = 'comment' AND c.comment_id = rp.target_id
     LEFT JOIN users tu   ON rp.target_type = 'user'    AND tu.user_id = rp.target_id
     WHERE rp.status = $1
     ORDER BY rp.created_at ${status === "open" ? "ASC" : "DESC"} LIMIT $2 OFFSET $3`,
    [status, pageSize + 1, (page - 1) * pageSize],
  );
  res.render("admin/reports.ejs", {
    reports: rows.slice(0, pageSize), status, page, hasNext: rows.length > pageSize, section: "reports",
  });
});

router.post("/reports/:reportId/close", limits.write, async (req, res) => {
  const outcome = req.body.outcome === "actioned" ? "actioned" : "dismissed";
  const { rowCount } = await db.query(
    "UPDATE reports SET status = $1, resolved_by = $2, resolved_at = NOW() WHERE report_id = $3 AND status = 'open'",
    [outcome, req.user.user_id, req.params.reportId],
  );
  if (rowCount) await audit(req, `report.${outcome}`, { targetId: req.params.reportId });
  return backTo(req, res, "/admin/reports", "success", `Report marked as ${outcome}.`);
});

const CONTENT = {
  recipe: { table: "recipes", key: "recipe_id" },
  comment: { table: "comments", key: "comment_id" },
};

// type and action come from fixed route patterns, so table names below are
// chosen by the code, never by user input.
for (const [type, { table, key }] of Object.entries(CONTENT)) {
  for (const [action, hidden] of [["hide", true], ["unhide", false]]) {
    router.post(`/${type}s/:id/${action}`, limits.write, async (req, res) => {
      const { rowCount } = await db.query(`UPDATE ${table} SET is_hidden = $1 WHERE ${key} = $2`, [hidden, req.params.id]);
      if (!rowCount) return notFound(res);
      await audit(req, `${type}.${action}`, { targetId: req.params.id });
      await db.query(
        "UPDATE reports SET status = 'actioned', resolved_by = $1, resolved_at = NOW() WHERE target_id = $2 AND status = 'open' AND $3",
        [req.user.user_id, req.params.id, hidden],
      );
      return backTo(req, res, safeBack(req.body.back), "success", `${type === "recipe" ? "Recipe" : "Comment"} ${hidden ? "hidden" : "restored"}.`);
    });
  }

  router.post(`/${type}s/:id/delete`, limits.write, async (req, res) => {
    const returning = type === "recipe" ? "main_image, extra_images" : key;
    const { rows } = await db.query(`DELETE FROM ${table} WHERE ${key} = $1 RETURNING ${returning}`, [req.params.id]);
    if (!rows.length) return notFound(res);
    if (type === "recipe") await deleteImages([rows[0].main_image, ...rows[0].extra_images]);
    await db.query(
      "UPDATE reports SET status = 'actioned', resolved_by = $1, resolved_at = NOW() WHERE target_id = $2 AND status = 'open'",
      [req.user.user_id, req.params.id],
    );
    await audit(req, `${type}.deleted_by_admin`, { targetId: req.params.id, flagged: true });
    const after = type === "recipe" && safeBack(req.body.back).startsWith("/recipes/") ? "/admin/reports" : safeBack(req.body.back);
    return backTo(req, res, after, "success", `${type === "recipe" ? "Recipe" : "Comment"} deleted.`);
  });
}

// ---------------------------------------------------------------- audit log

router.get("/audit", async (req, res) => {
  const flaggedOnly = req.query.flagged === "1";
  const page = pageNumber(req.query.page, limit("maxBrowsePage"));
  const pageSize = limit("auditRowsPerPage");
  const { rows } = await db.query(
    `SELECT a.log_id, a.action, a.target_id, a.details, a.ip_address, a.flagged, a.created_at,
            actor.handle AS actor_handle, target.handle AS target_handle
     FROM audit_log a
     LEFT JOIN users actor ON actor.user_id = a.actor_id
     LEFT JOIN users target ON target.user_id = a.target_id
     WHERE ($1 = FALSE OR a.flagged)
     ORDER BY a.created_at DESC LIMIT $2 OFFSET $3`,
    [flaggedOnly, pageSize + 1, (page - 1) * pageSize],
  );
  res.render("admin/audit.ejs", {
    entries: rows.slice(0, pageSize),
    hasNext: rows.length > pageSize,
    page,
    flaggedOnly,
    section: "audit",
  });
});

// ------------------------------------------------------------ settings
// Adjustable limits and on/off switches. Every value is clamped to the
// range in utils/limitConfig.js, so even a mistyped number or a hijacked
// admin session cannot remove a protection; security-critical limits (login
// attempts, lock times, hashing) are environment-only and not listed here.
router.get("/settings", async (req, res) => {
  const changed = changedKeys();
  // The value before any admin change (profile and environment), shown as "Default".
  const defaults = resolveLimits(process.env).values;
  res.render("admin/settings.ejs", {
    section: "settings",
    profile: config.deployProfile,
    sections: ADMIN_SECTIONS.map(s => ({
      ...s,
      rows: s.keys.map(key => ({ key, ...limitDefinition(key), value: limit(key), default: defaults[key], changed: changed.has(key) })),
    })),
    switches: SWITCH_KEYS.map(key => ({ key, text: switchDefinition(key).text, on: isOn(key), changed: changed.has(key) })),
    network: { ip: req.ip, forwardedFor: req.get("x-forwarded-for") ?? "(none)", trustProxy: config.trustProxy, secure: req.secure },
  });
});

router.post("/settings", limits.write, async (req, res) => {
  if (!(await confirmPassword(req))) {
    await audit(req, "admin.step_up_failed", { flagged: true });
    return backTo(req, res, "/admin/settings", "error", "Your password was not correct.");
  }
  const key = typeof req.body.key === "string" ? req.body.key : "";
  if (req.body.reset === "1") {
    if (!(await clearSetting(key))) return backTo(req, res, "/admin/settings", "error", "That setting can't be changed here.");
    await audit(req, "settings.reset", { details: { key }, flagged: true });
    const section = ADMIN_SECTIONS.find(s => s.keys.includes(key));
    return backTo(req, res, `/admin/settings${section ? `#limits-${section.id}` : ""}`, "success", "Setting put back to its default.");
  }
  const before = SWITCH_KEYS.includes(key) ? Number(isOn(key)) : limit(key);
  const value = await saveSetting(key, req.body.value, req.user.user_id);
  if (value === null) return backTo(req, res, "/admin/settings", "error", "That setting can't be changed here, or the value isn't a whole number.");
  await audit(req, "settings.changed", { details: { key, from: before, to: value }, flagged: true });
  const note = !SWITCH_KEYS.includes(key) && String(value) !== String(req.body.value).trim()
    ? ` (adjusted to ${value}, the nearest allowed value)` : "";
  const section = ADMIN_SECTIONS.find(s => s.keys.includes(key));
  return backTo(req, res, `/admin/settings${section ? `#limits-${section.id}` : ""}`, "success",
    `Saved ${limitDefinition(key)?.text ?? key}: ${value}${note}. It takes effect within a minute.`);
});

export default router;
