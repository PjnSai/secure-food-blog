// Database size guard. Neon's free plan allows 1 GB per project; once it is
// full, every insert or update that would grow it fails. Rather than let
// that happen half-way through someone's sign-up or recipe, housekeeping
// measures the database and:
//  - at dbWarnPct (80%) emails the admins (once a day);
//  - at dbFullPct (90%) pauses the things that grow it: new sign-ups,
//    recipes, photos and comments. They show the same calm "paused" notices
//    as the admin on/off switches (utils/settings.js isOn), and come back by
//    themselves once housekeeping has freed space or the limit is raised.
// Reading, signing in, editing an account and deleting things still work.
import { db } from "../db/pool.js";
import { limit, setStoragePaused } from "./settings.js";
import { alertAdmins, audit } from "./audit.js";
import { config } from "../config.js";

let state = { mb: 0, pct: 0, full: false, checkedAt: 0 };

export const storageFull = () => state.full;
export const storageState = () => ({ ...state });

// Measures the database (cheap: a catalog lookup) and updates the state.
export async function checkStorage() {
  const { rows: [row] } = await db.query("SELECT pg_database_size(current_database()) AS bytes");
  const mb = Number(row.bytes) / 1024 / 1024;
  const pct = Math.round((mb / limit("dbSizeMb")) * 1000) / 10;
  const full = pct >= limit("dbFullPct");
  if (full && !state.full) {
    await audit(null, "storage.full", { actorId: null, flagged: true, details: { mb: Math.round(mb), pct } });
  }
  if (pct >= limit("dbWarnPct")) {
    alertAdmins("Database nearly full", `The database is ${pct}% full (${Math.round(mb)} MB of ${limit("dbSizeMb")} MB).`
      + (full ? " New sign-ups, recipes, photos and comments are paused until space is freed." : ` At ${limit("dbFullPct")}% new sign-ups, recipes, photos and comments pause.`)
      + `\n\nReview: ${config.baseUrl}/admin`);
  }
  state = { mb, pct, full, checkedAt: Date.now() };
  setStoragePaused(full);
  return storageState();
}

// For tests.
export function setStorageState(next) {
  state = { ...state, ...next };
  setStoragePaused(state.full);
}
