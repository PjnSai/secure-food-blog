// Hourly housekeeping: removes data the site no longer needs (data
// minimisation) and closes anything that has expired.
import { db } from "../db/pool.js";
import { config } from "../config.js";
import { cacheDelete } from "./imageCache.js";

export async function runMaintenance() {
  const results = {};
  const run = async (name, sql) => {
    try {
      results[name] = (await db.query(sql)).rowCount;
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
  // Sign-ups never confirmed within 7 days are removed, so nobody can hold
  // an email address they don't own.
  await run("unconfirmedAccounts", "DELETE FROM users WHERE email_verified = FALSE AND created_at < NOW() - INTERVAL '7 days'");
  // Photos uploaded but never attached to a recipe (a failed save, an
  // abandoned form). The 1-day grace period protects uploads in progress.
  try {
    const { rows } = await db.query(`DELETE FROM images i
       WHERE i.created_at < NOW() - INTERVAL '1 day'
         AND NOT EXISTS (SELECT 1 FROM recipes r WHERE r.main_image = i.name OR i.name = ANY(r.extra_images))
       RETURNING i.name`);
    results.orphanImages = rows.length;
    cacheDelete(rows.map(r => r.name));
  } catch (err) {
    console.error("Maintenance task orphanImages failed:", err.message);
  }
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
