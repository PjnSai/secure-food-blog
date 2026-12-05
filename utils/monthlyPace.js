// Carry-over for the free plans that are counted per MONTH.
//
// Render's 5 GB of data out and Neon's compute hours and data transfer are
// monthly. Splitting them into equal days wastes every quiet day; letting the
// whole month be spent at once risks a suspended site for weeks. An admin
// chooses how unused allowance is carried (carryMode):
//
//  1 weekly spread (default): within a week, what a day doesn't use moves to
//    the next day; at the end of a week the leftover is shared equally over
//    the first carrySpreadDays days of the next week. Once it is used up,
//    days go back to the plain daily share.
//  2 pot: everything unused so far this period can be drawn on by any later
//    day (daily share x days so far - used before today).
//  3 rest of the month: as weekly spread, but each week's leftover is shared
//    equally over every remaining day until the provider's reset, adding to
//    what earlier weeks are already spreading.
//  0 off: every day gets the daily share.
//
// In every mode one day may use at most carryMaxDays daily shares, and the
// total can never pass daily share x days so far, which the daily shares are
// sized to keep under each plan. Weeks count from the period's start.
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

// Pure: pot mode. Today's allowance from the daily share, days elapsed
// (today counts as one) and what was used before today in this period.
export function paceAllowance({ daily, elapsed, usedBefore, carryMaxDays }) {
  const earned = daily * elapsed - usedBefore;
  return Math.max(0, Math.min(earned, daily * carryMaxDays));
}

// Pure: weekly-spread mode. usedByDay[i] is what day i of the period used
// (today is the last index + 1). Walks the period day by day.
// spreadOver "week": last week's leftover goes to the first spreadDays days
// of the next week. "rest": it is shared over every day left in the period
// (periodLength days), on top of what earlier weeks are spreading.
export function weeklyAllowance({ daily, usedByDay, carryMaxDays, spreadDays = 7, spreadOver = "week", periodLength = 31 }) {
  const cap = daily * carryMaxDays;
  // carry can go below zero: a day that used more than it was given (counts
  // arrive a little late) is paid back by the following days, so the period
  // never ends up over its share.
  let carry = 0;           // moved on from yesterday (same week)
  let spread = 0;          // last week's leftover (or debt) per day, for the first spreadDays days
  let ongoing = 0;         // "rest" mode: leftover per day for every remaining day
  let allowanceToday = daily;
  for (let day = 0; day <= usedByDay.length; day++) {
    const weekDay = day % 7;
    if (day > 0 && weekDay === 0) {   // a new week: share out last week's leftover
      if (spreadOver === "rest") ongoing += carry / Math.max(1, periodLength - day);
      else spread = carry / spreadDays;
      carry = 0;
    }
    const available = daily + carry + ongoing + (weekDay < spreadDays ? spread : 0);
    allowanceToday = Math.max(0, Math.min(available, cap));
    if (day === usedByDay.length) break;
    carry = available - usedByDay[day];
  }
  return allowanceToday;
}

let loadedFor = "";          // "<day>|<render reset>|<neon reset>" of the last successful load
const usedBefore = {};       // budget key -> used this period before today (budget unit)
const usedByDay = {};        // budget key -> [used on day 0, day 1, ...] before today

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
      const { rows } = await db.query(
        "SELECT (day - $2::date) AS i, count FROM daily_counters WHERE name = $1 AND day >= $2::date AND day < $3::date",
        [budget.counter, isoDay(start), isoDay(today)],
      );
      const days = Array(today - start).fill(0);
      for (const r of rows) days[Number(r.i)] = Number(r.count);
      usedByDay[name] = days;
      usedBefore[name] = days.reduce((a, b) => a + b, 0);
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
  const mode = limit("carryMode");
  if (!paceLoaded(now) || mode === 0) return daily;
  const { elapsed } = periodOf(dayNumber(now), limit(budget.resetSetting));
  if (mode === 2) return paceAllowance({ daily, elapsed, usedBefore: usedBefore[name] ?? 0, carryMaxDays: limit("carryMaxDays") });
  const { length } = periodOf(dayNumber(now), limit(budget.resetSetting));
  const days = (usedByDay[name] ?? []).slice(0, elapsed - 1);
  while (days.length < elapsed - 1) days.push(0);
  return weeklyAllowance({
    daily, usedByDay: days, carryMaxDays: limit("carryMaxDays"), spreadDays: limit("carrySpreadDays"),
    spreadOver: mode === 3 ? "rest" : "week", periodLength: length,
  });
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
export function resetPace() {
  loadedFor = "";
  for (const k of Object.keys(usedBefore)) delete usedBefore[k];
  for (const k of Object.keys(usedByDay)) delete usedByDay[k];
}
