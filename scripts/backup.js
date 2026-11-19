// Saves a compressed backup of the database with pg_dump (install the
// PostgreSQL client tools first). Free database plans keep very little
// history, so run this regularly and keep the file somewhere private.
//
//   BACKUP_DATABASE_URL=postgres://owner:...@host/db npm run backup
//
// The file goes in ./backups (git-ignored). Restore with:
//   pg_restore --no-owner --dbname <new database url> backups/<file>
// A backup is useless without ENCRYPTION_KEY, EMAIL_INDEX_KEY and PEPPER:
// keep those somewhere safe too, separately.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const raw = process.env.BACKUP_DATABASE_URL;
if (!raw) {
  console.error("Set BACKUP_DATABASE_URL to the database owner's connection string.");
  process.exit(1);
}
const url = new URL(raw);
fs.mkdirSync("backups", { recursive: true });
const file = path.join("backups", `foodblog-${new Date().toISOString().replace(/[:.]/g, "-")}.dump`);
// Connection details go in environment variables, not command-line arguments,
// so the password never shows in a process list.
const env = {
  ...process.env,
  PGHOST: url.hostname, PGPORT: url.port || "5432", PGUSER: decodeURIComponent(url.username),
  PGPASSWORD: decodeURIComponent(url.password), PGDATABASE: url.pathname.slice(1),
  PGSSLMODE: /^(localhost|127\.0\.0\.1)$/.test(url.hostname) ? "prefer" : "verify-full",
};
const run = spawnSync("pg_dump", ["--format=custom", "--no-owner", "--file", file], { env, stdio: "inherit" });
if (run.error) { console.error("Could not run pg_dump. Install the PostgreSQL client tools and try again."); process.exit(1); }
if (run.status !== 0) process.exit(run.status ?? 1);
console.log(`Backup written to ${file} (${(fs.statSync(file).size / 1024).toFixed(0)} KB)`);
