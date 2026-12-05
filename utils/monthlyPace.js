// Carry-over for the free plans that are counted per MONTH.
//
// Render's 5 GB of data out and Neon's compute hours and data transfer are
// monthly. Splitting them into equal days wastes every quiet day; letting the
// whole month be spent at once risks a suspended site for weeks. So each day
// gets what the month has earned so far and not used:
//
//   today's allowance = daily share x days so far this period - used before today
//
// capped at carryMaxDays daily shares, so a pile of unused days can't all be
// spent in one bad day. The total can never pass daily share x days in the
// period, which the daily shares are sized to keep under each plan.
//
// Each provider's period starts on its own reset day (renderResetDay,
// neonResetDay), set by an admin to match the provider's dashboard.
// Daily limits (emails, sign-ups, codes) are NOT carried over: their limit
// really is per day.
//
// "Used before today" is summed once a day from daily_counters (the same
// rows the budgets already save) on a request that uses the database anyway.
// Until it has been read (just after a restart), the allowance is the plain
// daily share, which is always safe.
import { db } from "../db/pool.js";
import { limit } from "./settings.js";

const DAY_MS = 24 * 60 * 60_000;

// counter: the daily_counters row; unit: how a counter value converts to the
// budget's unit; daily: the daily share in that unit.
export const MONTHLY_BUDGETS = {
  out:   { counter: "out_kb",    resetSetting: "renderResetDay", daily: () => limit("outMbPerDay") * 1024 },     // KB
  awake: { counter: "awake_min", resetSetting: "neonResetDay",   daily: () => limit("dbAwakeMinutesPerDay") },   // minutes
  photo: { counter: "photo_kb",  resetSetting: "neonResetDay",   daily: () => limit("photoDbMbPerDay") * 1024 }, // KB
};
export const BUDGET_COUNTERS = Object.values(MONTHLY_BUDGETS).map(b => b.counter);

const dayNumber = now => Math.floor(now / DAY_MS);
const isoDay = n => new Date(n * DAY_MS).toISOString().slice(0, 10);

// Pure: the period containing `today` (a UTC day number) for a reset day of
// the month (1-28). Returns the first day and the number of days in it.
export function periodOf(today, resetDay) {
  const date = new Date(today * DAY_MS);
  let y = date.getUTCFullYear();
  let m = date.getUTCMonth();
  if (date.getUTCDate() < resetDay) m -= 1;
  const start = dayNumber(Date.UTC(y, m, resetDay));
  const next = dayNumber(Date.UTC(y, m + 1, resetDay));
  return { start, length: next - start, elapsed: today - start + 1 };
}

// Pure: today's allowance from the daily share, days elapsed (today counts as
// one) and what was used before today in this period.
export function paceAllowance({ daily, elapsed, usedBefore, carryMaxDays }) {
  const earned = daily * elapsed - usedBefore;
  return Math.max(0, Math.min(earned, daily * carryMaxDays));
}

let loadedFor = "";          // "<day>|<render reset>|<neon reset>" of the last successful load
const usedBefore = {};       // budget key -> used this period before today (budget unit)

const loadKey = now => `${dayNumber(now)}|${limit("renderResetDay")}|${limit("neonResetDay")}`;

// Reads each budget's use so far this period. Cheap, once a day (or when an
// admin changes a reset day).
export async function loadPace(now = Date.now()) {
  const key = loadKey(now);
  if (loadedFor === key) return;
  const today = dayNumber(now);
  try {
    for (const [name, budget] of Object.entries(MONTHLY_BUDGETS)) {
      const { start } = periodOf(today, limit(budget.resetSetting));
      const { rows: [row] } = await db.query(
        "SELECT COALESCE(SUM(count), 0)::bigint AS used FROM daily_counters WHERE name = $1 AND day >= $2::date AND day < $3::date",
        [budget.counter, isoDay(start), isoDay(today)],
      );
      usedBefore[name] = Number(row.used);
    }
    loadedFor = key;
  } catch {
    // Not loaded: allowance() falls back to the plain daily share.
  }
}

export const paceLoaded = (now = Date.now()) => loadedFor === loadKey(now);

// Today's allowance for a budget, in its unit (KB or minutes).
export function allowance(name, now = Date.now()) {
  const budget = MONTHLY_BUDGETS[name];
  const daily = budget.daily();
  if (!paceLoaded(now)) return daily;
  const { elapsed } = periodOf(dayNumber(now), limit(budget.resetSetting));
  return paceAllowance({ daily, elapsed, usedBefore: usedBefore[name] ?? 0, carryMaxDays: limit("carryMaxDays") });
}

// For the admin usage panel.
export function paceDetails(name, now = Date.now()) {
  const budget = MONTHLY_BUDGETS[name];
  const daily = budget.daily();
  const resetDay = limit(budget.resetSetting);
  const period = periodOf(dayNumber(now), resetDay);
  return {
    daily,
    today: allowance(name, now),
    usedBefore: paceLoaded(now) ? usedBefore[name] ?? 0 : null,
    periodCap: daily * period.length,
    periodStart: isoDay(period.start),
    nextReset: isoDay(period.start + period.length),
    resetDay,
  };
}

// For tests.
export function resetPace(values = null) {
  loadedFor = "";
  for (const k of Object.keys(usedBefore)) delete usedBefore[k];
  if (values) {
    Object.assign(usedBefore, values);
    loadedFor = loadKey(Date.now());
  }
}
