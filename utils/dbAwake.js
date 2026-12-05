// Daily budget for the time the database is kept awake.
//
// Neon's free plan allows 100 compute-unit-hours a month. At the smallest
// size (0.25 CU) that is 400 hours, about 12.9 hours a day; when it runs out
// Neon suspends the database until next month. Neon keeps the database awake
// for 5 minutes after the last query, so the time used is decided by WHEN
// queries happen, not how many there are: one query every 4 minutes keeps
// it awake all day.
//
// Every query marks its 5-minute slot of the day AND the next one (the
// database stays up about 5 minutes afterwards), which never under-counts.
// When the day's allowance (dbAwakeMinutesPerDay, 720 = 12 hours on the free
// tier) is used, requests that would wake the database get a calm "back at
// midnight" page; anything that needs no database (cached pages, styles,
// cached photos) still works. Requests in a slot that is already counted are
// never refused, so nobody is cut off half-way through what they're doing.
// signed-out visitors also have their own, smaller share (anonAwakeMinutesPerDay).
//
// The number used today is saved in daily_counters ("awake_min") by
// housekeeping and on shutdown, and read back after a restart.

const SLOT_MIN = 5;
const SLOT_MS = SLOT_MIN * 60_000;
const DAY_MS = 24 * 60 * 60_000;
const SLOTS_PER_DAY = DAY_MS / SLOT_MS;

let day = -1;
const slots = new Set();
let restoredMinutes = 0;   // minutes used before the last restart (from the database)
let loaded = false;
let reported = false;

function rollOver(now) {
  const today = Math.floor(now / DAY_MS);
  if (today === day) return;
  day = today; slots.clear(); restoredMinutes = 0; loaded = false; reported = false;
}

const slotOf = now => Math.floor((now % DAY_MS) / SLOT_MS);

// Called for every database query (db/pool.js).
export function markDbUse(now = Date.now()) {
  rollOver(now);
  const slot = slotOf(now);
  slots.add(slot);
  if (slot + 1 < SLOTS_PER_DAY) slots.add(slot + 1);
}

export const awakeMinutesToday = (now = Date.now()) => {
  rollOver(now);
  return restoredMinutes + slots.size * SLOT_MIN;
};

// True when a request that needs the database must be refused now.
export function dbAwakeRefused(maxMinutes, now = Date.now()) {
  rollOver(now);
  const used = awakeMinutesToday(now);
  // Already awake and counted: let it finish the current few minutes, but no
  // further, or steady traffic (each query marks the next slot too) would
  // never be stopped.
  if (slots.has(slotOf(now))) return used > maxMinutes + SLOT_MIN;
  return used + 2 * SLOT_MIN > maxMinutes;
}

export function firstAwakeRefusal() {
  if (reported) return false;
  reported = true;
  return true;
}

// The saved figure (minutes) for today, merged in once after a restart.
export function restoreAwakeMinutes(minutes, now = Date.now()) {
  rollOver(now);
  if (loaded) return;
  loaded = true;
  restoredMinutes = Math.max(0, Number(minutes) || 0);
}
export const awakeLoaded = (now = Date.now()) => { rollOver(now); return loaded; };

export const secondsToReset = (now = Date.now()) => Math.max(1, Math.ceil((DAY_MS - (now % DAY_MS)) / 1000));

// For tests. { restart: true } behaves like a fresh process.
export function resetDbAwake({ restart = false } = {}) {
  day = -1;
  rollOver(Date.now());
  loaded = !restart;
}
