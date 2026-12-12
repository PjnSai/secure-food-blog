// Hourly housekeeping (the garbage collector): removes data the site no
// longer needs (UK GDPR data minimisation and storage limitation), closes
// anything that has expired, saves the free-tier budgets, and measures the
// database so it can never fill up by surprise. Every age is a limit in
// utils/limitConfig.js ("Housekeeping"), strict on the free tier.
import { db } from "../db/pool.js";
import { config } from "../config.js";
import { cacheDelete } from "./imageCache.js";
import { limit } from "./settings.js";
import { saveQuotaState } from "./quotaState.js";
import { checkStorage } from "./storageGuard.js";
import { BUDGET_COUNTERS } from "./monthlyPace.js";
import { audit } from "./audit.js";
import { mail, sendInBackground } from "./mailer.js";
import { decryptField } from "../db/users.js";
import { mailboxIndex } from "./crypto.js";

export async function runMaintenance() {
  const results = {};
  const run = async (name, sql, params = []) => {
    try {
      results[name] = (await db.query(sql, params)).rowCount;
    } catch (err) {
      console.error(`Maintenance task ${name} failed:`, err.message);
    }
  };
  await run("expiredSessions", `DELETE FROM "session" WHERE expire < NOW()`);
  await run("expiredCodes", "DELETE FROM login_otps WHERE expires_at < NOW()");
  await run("expiredTrustedBrowsers", "DELETE FROM trusted_devices WHERE expires_at < NOW()");
  await run("expiredResetLinks", "UPDATE users SET reset_token_hash = NULL, reset_expires = NULL WHERE reset_expires < NOW()");
  await run("expiredRequests", "UPDATE admin_requests SET status = 'expired' WHERE status = 'pending' AND expires_at < NOW()");
  await run("endedSuspensions", "UPDATE users SET status = 'active', suspended_until = NULL WHERE status = 'suspended' AND suspended_until < NOW()");
  // Sign-ups never confirmed are removed once their link (24 hours, renewed
  // by "send again") has been dead for a day, so nobody can hold an email
  // address they don't own and bots can't fill the users table.
  await run("unconfirmedAccounts", `DELETE FROM users WHERE email_verified = FALSE
     AND created_at < NOW() - make_interval(days => $1::int)
     AND (verify_expires IS NULL OR verify_expires < NOW() - INTERVAL '1 day')`, [limit("unconfirmedDays")]);
  // Members who asked for their account to be deleted, if no admin has done
  // it within the grace period (UK GDPR: erase without undue delay, at most a
  // month). Admins are never removed automatically, so the site can't be
  // left without one; their requests stay for another admin.
  try {
    const { rows: due } = await db.query(`SELECT user_id FROM users WHERE role = 'member'
       AND deletion_requested_at < NOW() - make_interval(days => $1::int) LIMIT 50`, [limit("deletionGraceDays")]);
    const rows = [];
    for (const { user_id: id } of due) {
      const { rows: photos } = await db.query("SELECT name FROM images WHERE owner_id = $1", [id]);
      const { rows: [gone] } = await db.query(`DELETE FROM users WHERE user_id = $1 AND role = 'member'
         AND deletion_requested_at IS NOT NULL RETURNING user_id, email_enc, first_name_enc`, [id]);
      if (!gone) continue;
      cacheDelete(photos.flatMap(p => [p.name, `t/${p.name}`])); // photos went with the account (ON DELETE CASCADE)
      rows.push(gone);
    }
    results.requestedDeletions = rows.length;
    for (const row of rows) {
      await audit(null, "account.deleted_on_request", { actorId: null, targetId: row.user_id, flagged: true });
      sendInBackground(() => mail.accountDeleted(decryptField(row, "email"), decryptField(row, "firstName")));
    }
  } catch (err) {
    console.error("Maintenance task requestedDeletions failed:", err.message);
  }
  // Accounts made before migration 011 get their inbox value (one account per
  // inbox), a batch at a time. It needs the app's key, so SQL can't do it.
  try {
    const { rows: missing } = await db.query(
      "SELECT user_id, email_enc FROM users WHERE mailbox_hash IS NULL LIMIT 200");
    for (const row of missing) {
      await db.query("UPDATE users SET mailbox_hash = $1 WHERE user_id = $2 AND mailbox_hash IS NULL",
        [mailboxIndex(decryptField(row, "email"), config.emailIndexKey), row.user_id]);
    }
    results.mailboxKeys = missing.length;
  } catch (err) {
    console.error("Maintenance task mailboxKeys failed:", err.message);
  }
  // Reports: closed ones after closedReportDays; open ones whose recipe,
  // comment or account no longer exists (nothing left to review).
  await run("closedReports", `DELETE FROM reports WHERE status <> 'open'
     AND COALESCE(resolved_at, created_at) < NOW() - make_interval(days => $1::int)`, [limit("closedReportDays")]);
  await run("orphanReports", `DELETE FROM reports p WHERE p.status = 'open' AND NOT EXISTS (
       SELECT 1 FROM recipes r WHERE p.target_type = 'recipe' AND r.recipe_id = p.target_id
       UNION ALL SELECT 1 FROM comments c WHERE p.target_type = 'comment' AND c.comment_id = p.target_id
       UNION ALL SELECT 1 FROM users u WHERE p.target_type = 'user' AND u.user_id = p.target_id)`);
  await run("closedAdminRequests", `DELETE FROM admin_requests WHERE status <> 'pending'
     AND COALESCE(decided_at, expires_at) < NOW() - make_interval(days => $1::int)`, [limit("closedRequestDays")]);
  await run("oldLimiterState", "DELETE FROM limiter_state WHERE saved_at < NOW() - INTERVAL '1 day'");
  // Saves of recipes an admin has hidden: the saver can't see them any more.
  await run("savesOfHiddenRecipes", `DELETE FROM saved_recipes s USING recipes r
     WHERE s.recipe_id = r.recipe_id AND r.is_hidden`);
  // My activity keeps each account's newest recipe and comment events only
  // (a database function; security events follow the audit log's floors).
  try {
    const { rows: [r] } = await db.query("SELECT prune_member_activity($1) AS n", [limit("activityRowsPerUser")]);
    results.oldActivityRows = r.n;
  } catch (err) {
    console.error("Maintenance task oldActivityRows failed:", err.message);
  }
  // Photos uploaded but never attached to a recipe (a failed save, an
  // abandoned form). The short grace period protects uploads in progress.
  try {
    const { rows } = await db.query(`DELETE FROM images i
       WHERE i.created_at < NOW() - make_interval(hours => $1::int)
         AND i.thumb_of IS NULL   -- thumbnails go with their photo (ON DELETE CASCADE)
         AND NOT EXISTS (SELECT 1 FROM recipes r WHERE r.main_image = i.name OR i.name = ANY(r.extra_images))
       RETURNING i.name`, [limit("orphanImageHours")]);
    results.orphanImages = rows.length;
    cacheDelete([...rows.map(r => r.name), ...rows.map(r => `t/${r.name}`)]);
  } catch (err) {
    console.error("Maintenance task orphanImages failed:", err.message);
  }
  // The monthly budgets' daily rows are kept for 40 days: carry-over sums
  // them back to the start of the provider's month (utils/monthlyPace.js).
  await run("oldCounters", `DELETE FROM daily_counters
     WHERE (name <> ALL($2::text[]) AND day < CURRENT_DATE - $1::int) OR day < CURRENT_DATE - 40`,
    [limit("counterKeepDays"), BUDGET_COUNTERS]);
  // The app role cannot delete audit rows directly; this database function
  // does it with hard minimum ages (see migration 004). Batched.
  try {
    const { rows: [r] } = await db.query("SELECT purge_audit_log($1, $2) AS n", [config.limits.auditKeepDays, config.limits.auditKeepFlaggedDays]);
    results.oldAuditRows = r.n;
  } catch (err) {
    console.error("Maintenance task oldAuditRows failed:", err.message);
  }
  // Save today's data and database-time totals and the long-window rate
  // limits (survive a restart), then measure the database.
  try {
    results.quotaSaved = await saveQuotaState();
  } catch (err) {
    console.error("Maintenance task quotaSaved failed:", err.message);
  }
  try {
    results.storage = await checkStorage();
  } catch (err) {
    console.error("Maintenance task storage failed:", err.message);
  }
  return results;
}

// Housekeeping runs on the first request after it is due, not on a timer,
// so an idle free database can scale to zero. Never more than one run at a
// time, and a request never waits for it.
let lastRunAt = 0;
let running = false;
export function runMaintenanceIfDue() {
  if (running || Date.now() - lastRunAt < config.limits.maintenanceMin * 60_000) return;
  running = true;
  lastRunAt = Date.now();
  runMaintenance()
    .then(async () => {
      const { flushAuditSummary } = await import("./audit.js");
      await flushAuditSummary(true);
    })
    .catch(err => console.error("Maintenance failed:", err.message))
    .finally(() => { running = false; });
}
