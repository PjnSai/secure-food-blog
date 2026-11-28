// A daily budget for signed-out visitors' pages that need the database.
//
// Two numbers are counted, both per UTC day, both in memory:
//  - views: pages built from the database for signed-out visitors (pages
//    served from the memory cache are free and not counted);
//  - awake slots: the distinct 5-minute slots of the day in which such a page
//    was built. Neon's free plan allows 100 compute-hours a month and keeps
//    the database awake for about 5 minutes after the last query, so a bot
//    that asks for one uncached page every few minutes keeps it awake all
//    day while using very few views. Counting slots measures the thing that
//    is really limited.
// When either is used up, signed-out visitors get a calm "busy today" page
// until midnight UTC. Signed-in members, sign-in itself and cached pages are
// never affected.
//
// Counters reset when the server restarts (a restart is rare and a free
// instance that sleeps loses them too), which only ever gives a little extra
// room, never less protection than none.

const SLOT_MS = 5 * 60_000;
const DAY_MS = 24 * 60 * 60_000;

let day = -1;
let views = 0;
const slots = new Set();
let reportedToday = false;
// Views per address today. Capped so a flood of addresses cannot grow it
// without limit; when full, new addresses are refused (fail closed).
const MAX_ADDRESSES = 20_000;
const perAddress = new Map();

export function secondsToReset(now = Date.now()) {
  return Math.max(1, Math.ceil((DAY_MS - (now % DAY_MS)) / 1000));
}

function rollOver(now) {
  const today = Math.floor(now / DAY_MS);
  if (today === day) return;
  day = today; views = 0; slots.clear(); reportedToday = false; perAddress.clear();
}

// Asks for one more database-built page. Returns { ok: true } (and counts it),
// or { ok: false, retryAfter, reason, first } when today's budget is used up.
// `first` is true only for the first refusal of the day, so it is reported once.
// With `address` and `maxPerAddress`, one address may only use that many of
// the day's views, so a single visitor cannot use up the whole site's budget.
// A refusal for the address alone has reason "address" and is never reported
// as the site-wide "first" refusal.
export function takeAnonymousView({ maxViews, maxAwakeMinutes, address = null, maxPerAddress = Infinity, now = Date.now() }) {
  rollOver(now);
  if (address !== null) {
    const used = perAddress.get(address);
    const full = used === undefined && perAddress.size >= MAX_ADDRESSES;
    if (full || (used ?? 0) >= maxPerAddress) {
      return { ok: false, reason: "address", first: false, retryAfter: secondsToReset(now) };
    }
  }
  const slot = Math.floor((now % DAY_MS) / SLOT_MS);
  const maxSlots = Math.max(1, Math.floor(maxAwakeMinutes / 5));
  let reason = null;
  if (views >= maxViews) reason = "views";
  else if (!slots.has(slot) && slots.size >= maxSlots) reason = "awake-time";
  if (reason) {
    const first = !reportedToday;
    reportedToday = true;
    return { ok: false, reason, first, retryAfter: secondsToReset(now) };
  }
  views += 1;
  slots.add(slot);
  if (address !== null) perAddress.set(address, (perAddress.get(address) ?? 0) + 1);
  return { ok: true };
}

export function anonymousBudgetStats() {
  return { views, awakeMinutes: slots.size * 5 };
}

export function resetAnonymousBudget() {
  day = -1; views = 0; slots.clear(); reportedToday = false; perAddress.clear();
}
