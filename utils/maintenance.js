// Hourly housekeeping: removes data the site no longer needs (data
// minimisation) and closes anything that has expired.
import { db } from "../db/pool.js";
import { config } from "../config.js";

export async function runMaintenance() {
  const results = {};
  const run = async (name, sql) => {
    try {
      results[name] = (await db.query(sql)).rowCount;
    } catch (err) {
      console.error(`Maintenance task ${name} failed:`, err.message);
    }
  };
  await run("expiredCodes", "DELETE FROM login_otps WHERE expires_at < NOW()");
  await run("expiredTrustedBrowsers", "DELETE FROM trusted_devices WHERE expires_at < NOW()");
  await run("expiredResetLinks", "UPDATE users SET reset_token_hash = NULL, reset_expires = NULL WHERE reset_expires < NOW()");
  await run("expiredRequests", "UPDATE admin_requests SET status = 'expired' WHERE status = 'pending' AND expires_at < NOW()");
  await run("endedSuspensions", "UPDATE users SET status = 'active', suspended_until = NULL WHERE status = 'suspended' AND suspended_until < NOW()");
  // Sign-ups never confirmed within 7 days are removed, so nobody can hold
  // an email address they don't own.
  await run("unconfirmedAccounts", "DELETE FROM users WHERE email_verified = FALSE AND created_at < NOW() - INTERVAL '7 days'");
  // Photos uploaded but never attached to a recipe (a failed save, an
  // abandoned form). The 1-day grace period protects uploads in progress.
  await run("orphanImages", `DELETE FROM images i
     WHERE i.created_at < NOW() - INTERVAL '1 day'
       AND NOT EXISTS (SELECT 1 FROM recipes r WHERE r.main_image = i.name OR i.name = ANY(r.extra_images))`);
  await run("oldEmailCounters", "DELETE FROM daily_counters WHERE day < CURRENT_DATE - 7");
  // The app role cannot delete audit rows directly; this database function
  // does it with hard minimum ages (see migration 004). Batched.
  try {
    const { rows: [r] } = await db.query("SELECT purge_audit_log($1, $2) AS n", [config.limits.auditKeepDays, config.limits.auditKeepFlaggedDays]);
    results.oldAuditRows = r.n;
  } catch (err) {
    console.error("Maintenance task oldAuditRows failed:", err.message);
  }
  return results;
}

export function scheduleMaintenance(intervalMs = 60 * 60 * 1000) {
  runMaintenance();
  return setInterval(runMaintenance, intervalMs).unref();
}
