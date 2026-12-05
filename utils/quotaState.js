// Keeps the free-tier budgets across restarts. The free host stops the app
// after 15 idle minutes and may restart it at any time; without this, every
// restart would hand out a fresh day of data, database time and long-window
// rate-limit allowances.
//
// Loading happens once a day on a request that uses the database anyway
// (never on a cached page), and saving happens in housekeeping and on
// shutdown, so none of this wakes an idle database by itself.
import { db } from "../db/pool.js";
import { RateLimiter } from "./rateLimiter.js";
import { loadOutboundTotal, saveOutboundTotal } from "./outboundBudget.js";
import { awakeLoaded, restoreAwakeMinutes, awakeMinutesToday } from "./dbAwake.js";
import { loadPace } from "./monthlyPace.js";

let limitersRestored = false;

export async function loadQuotaState() {
  await loadOutboundTotal();
  await loadPace(); // this month's use so far, for carry-over (once a day)
  if (!awakeLoaded()) {
    try {
      const { rows } = await db.query(
        "SELECT count FROM daily_counters WHERE day = (NOW() AT TIME ZONE 'UTC')::date AND name = 'awake_min'");
      restoreAwakeMinutes(rows[0]?.count ?? 0);
    } catch {
      // Try again on a later request.
    }
  }
  if (!limitersRestored) {
    limitersRestored = true;
    try {
      const { rows } = await db.query("SELECT id, entries FROM limiter_state WHERE saved_at > NOW() - INTERVAL '1 day'");
      const saved = RateLimiter.saved();
      for (const { id, entries } of rows) saved.get(id)?.restore(entries);
    } catch {
      limitersRestored = false;
    }
  }
}

export async function saveQuotaState() {
  const results = {};
  try { await saveOutboundTotal(); results.outbound = true; } catch { results.outbound = false; }
  try {
    await db.query(
      `INSERT INTO daily_counters (day, name, count) VALUES ((NOW() AT TIME ZONE 'UTC')::date, 'awake_min', $1)
       ON CONFLICT (day, name) DO UPDATE SET count = GREATEST(daily_counters.count, EXCLUDED.count)`,
      [awakeMinutesToday()]);
    results.awake = true;
  } catch { results.awake = false; }
  let limiters = 0;
  for (const [id, limiter] of RateLimiter.saved()) {
    const entries = limiter.snapshot();
    try {
      if (entries.length) {
        await db.query(
          `INSERT INTO limiter_state (id, entries, saved_at) VALUES ($1, $2, NOW())
           ON CONFLICT (id) DO UPDATE SET entries = EXCLUDED.entries, saved_at = NOW()`,
          [id, JSON.stringify(entries)]);
      } else {
        await db.query("DELETE FROM limiter_state WHERE id = $1", [id]);
      }
      limiters += 1;
    } catch {
      // Best effort: the in-memory counters still apply.
    }
  }
  results.limiters = limiters;
  return results;
}

// For tests.
export function forgetLimiterRestore() {
  limitersRestored = false;
}
