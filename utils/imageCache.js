// Photo serving budget for a small free database.
//
// Every photo read from PostgreSQL counts against the database's monthly
// network transfer (Neon free: 5 GB). Two things keep that under control:
//  1. A small in-memory cache of recently viewed photos (least recently used
//     out first), so a popular photo is read from the database once, not
//     once per visitor.
//  2. A daily byte budget, for the whole site and for each address. Photos
//     served from the cache don't count. When a budget is used up, a small
//     placeholder is shown until midnight UTC instead of the photo.
// The site-wide total is also kept in the database (daily_counters, in KB),
// so a restart doesn't hand out a fresh budget.
import { db } from "../db/pool.js";
import { limit } from "./settings.js";
import { allowance } from "./monthlyPace.js";

const MB = 1024 * 1024;

// ------------------------------------------------------------ cache

const cache = new Map(); // name -> { type, data }; Map order = least recently used first
let cachedBytes = 0;

export function cacheGet(name) {
  const hit = cache.get(name);
  if (!hit) return null;
  cache.delete(name); // move to the most recently used end
  cache.set(name, hit);
  return hit;
}

export function cachePut(name, type, data) {
  const capacity = limit("photoCacheMb") * MB;
  // A single photo bigger than an eighth of the cache isn't worth evicting others for.
  if (!capacity || data.length > capacity / 8) return;
  if (cache.has(name)) return;
  cache.set(name, { type, data });
  cachedBytes += data.length;
  for (const [key, value] of cache) {
    if (cachedBytes <= capacity) break;
    cache.delete(key);
    cachedBytes -= value.data.length;
  }
}

// Removing a photo from the database must also remove it from the cache.
export function cacheDelete(names) {
  for (const name of names) {
    const hit = cache.get(name);
    if (hit) {
      cache.delete(name);
      cachedBytes -= hit.data.length;
    }
  }
}

export const cacheStats = () => ({ entries: cache.size, bytes: cachedBytes });

// ------------------------------------------------------------ daily budget

const today = () => new Date().toISOString().slice(0, 10);
const MAX_ADDRESSES = 20_000; // memory cap for the per-address table

let day = "";
let siteBytes = 0;            // read from the database today (whole site)
let siteLoaded = false;       // today's total fetched from daily_counters yet?
let perAddress = new Map();   // address bucket -> bytes today
let warned = false;

function rollDay() {
  const now = today();
  if (now !== day) {
    day = now;
    siteBytes = 0;
    siteLoaded = false;
    perAddress = new Map();
    warned = false;
  }
}

async function loadSiteTotal() {
  if (siteLoaded) return;
  siteLoaded = true;
  try {
    const { rows } = await db.query(
      "SELECT count FROM daily_counters WHERE day = (NOW() AT TIME ZONE 'UTC')::date AND name = 'photo_kb'",
    );
    siteBytes = Math.max(siteBytes, (rows[0]?.count ?? 0) * 1024);
  } catch {
    // Unknown: carry on with the in-memory count (the per-address cap still applies).
  }
}

// Returns null when the photo may be read from the database, or the reason
// ("site" or "address") when a budget is used up.
export async function budgetRefusal(address) {
  rollDay();
  await loadSiteTotal();
  if (siteBytes >= allowance("photo") * 1024) return "site";
  // Fail closed when the table is full: someone is cycling through addresses.
  if (!perAddress.has(address) && perAddress.size >= MAX_ADDRESSES) return "address";
  if ((perAddress.get(address) ?? 0) >= limit("photoDbMbPerAddressDay") * MB) return "address";
  return null;
}

// Records bytes just read from the database. Returns true the first time
// the site budget is used up today (so it is reported once, not per request).
export async function recordRead(address, bytes) {
  rollDay();
  perAddress.set(address, (perAddress.get(address) ?? 0) + bytes);
  siteBytes += bytes;
  try {
    const { rows } = await db.query(
      `INSERT INTO daily_counters (day, name, count) VALUES ((NOW() AT TIME ZONE 'UTC')::date, 'photo_kb', $1)
       ON CONFLICT (day, name) DO UPDATE SET count = daily_counters.count + EXCLUDED.count
       RETURNING count`,
      [Math.ceil(bytes / 1024)],
    );
    siteBytes = Math.max(siteBytes, rows[0].count * 1024);
  } catch {
    // Counting is best effort; the in-memory total still applies.
  }
  if (!warned && siteBytes >= allowance("photo") * 1024) {
    warned = true;
    return true;
  }
  return false;
}

export const photoReadStats = () => { rollDay(); return { mbToday: siteBytes / MB }; };

// Seconds until the budgets reset (midnight UTC), for Retry-After.
export function secondsToReset(now = new Date()) {
  const next = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - now.getTime()) / 1000));
}

// A plain grey placeholder (SVG, no script, no external references).
export const PLACEHOLDER_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 300" width="400" height="300" role="img" aria-label="Photo temporarily unavailable"><rect width="400" height="300" fill="#e7e2da"/><text x="200" y="150" font-family="sans-serif" font-size="18" text-anchor="middle" fill="#6b645b">Photo back soon</text></svg>`;

// For tests.
export function resetPhotoBudget() {
  day = "";
  rollDay();
  cache.clear();
  cachedBytes = 0;
}
