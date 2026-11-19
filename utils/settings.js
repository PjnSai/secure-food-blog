// Live settings: the start-up limits from config.js, plus the values an
// administrator has changed on the Settings page (table site_settings).
//
// Reads are synchronous and come from a small in-memory copy that is
// refreshed every minute and right after a change, so a hot request never
// waits on the database. Every value is forced back into its allowed range
// (utils/limitConfig.js), and only the items marked adminEditable (and the
// four on/off switches) are read, so a stray row in the table can't change
// a security setting.
import { db } from "../db/pool.js";
import { config } from "../config.js";
import { ADMIN_EDITABLE, SWITCH_KEYS, clampLimit } from "./limitConfig.js";

let overrides = new Map();

// Current value of a limit.
export function limit(key) {
  const changed = overrides.get(key);
  return changed !== undefined ? changed : config.limits[key];
}

// True unless an administrator has switched this feature off.
export function isOn(name) {
  return overrides.get(name) !== 0;
}

export async function refreshSettings() {
  try {
    const { rows } = await db.query("SELECT key, value FROM site_settings");
    const next = new Map();
    for (const { key, value } of rows) {
      if (SWITCH_KEYS.includes(key)) next.set(key, Number(value) === 0 ? 0 : 1);
      else if (ADMIN_EDITABLE.includes(key)) {
        const safe = clampLimit(key, value);
        if (safe !== null) next.set(key, safe);
      }
    }
    overrides = next;
  } catch (err) {
    // Keep the last known values (a database blip must not change limits).
    console.error("Could not refresh site settings:", err.message);
  }
}

export function startSettingsRefresh() {
  refreshSettings();
  return setInterval(refreshSettings, 60_000).unref();
}

// Saves one setting. Returns the stored value, or null if the key isn't one
// an administrator may change.
export async function saveSetting(key, rawValue, adminId) {
  let value;
  if (SWITCH_KEYS.includes(key)) value = Number(rawValue) === 0 ? 0 : 1;
  else if (ADMIN_EDITABLE.includes(key)) value = clampLimit(key, rawValue);
  else return null;
  if (value === null) return null;
  await db.query(
    `INSERT INTO site_settings (key, value, updated_by, updated_at) VALUES ($1, $2, $3, NOW())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
    [key, value, adminId],
  );
  await refreshSettings();
  return value;
}

// Goes back to the configured default for one setting.
export async function clearSetting(key) {
  if (!SWITCH_KEYS.includes(key) && !ADMIN_EDITABLE.includes(key)) return false;
  await db.query("DELETE FROM site_settings WHERE key = $1", [key]);
  await refreshSettings();
  return true;
}

export const changedKeys = () => new Set(overrides.keys());
