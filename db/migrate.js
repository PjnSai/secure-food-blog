// Applies the SQL files in db/migrations/ that haven't been applied yet, in
// name order, each in its own transaction, and records them in the
// schema_migrations table. Every migration is written to be safe to repeat,
// so running this against a database that was built from schema.sql just
// records them.
//
// It needs the database OWNER login (the app's blog_app role cannot change
// tables), given as MIGRATE_DATABASE_URL. Keep that out of the app's own
// environment: only you, on your PC or in a deploy step, should hold it.
//
//   MIGRATE_DATABASE_URL=postgres://owner:...@host/db npm run migrate
//   npm run migrate -- --list      (show what would run, change nothing)
//
// After migrating, re-run db/roles.sql if a migration added a table.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "migrations");

export const migrationFiles = (dir = DIR) =>
  fs.readdirSync(dir).filter(name => /^\d{3}_[a-z0-9_]+\.sql$/.test(name)).sort();

// Pure: which of `files` are not in `applied`, in order.
export const pendingMigrations = (files, applied) => {
  const done = new Set(applied);
  return files.filter(name => !done.has(name));
};

function sslFor(url) {
  const host = new URL(url).hostname;
  if (/^(localhost|127\.0\.0\.1|::1|\[::1\])$/.test(host)) return false;
  const ca = (process.env.DB_SSL_CA ?? "").trim();
  const pem = !ca ? undefined : ca.includes("BEGIN CERTIFICATE") ? ca.replace(/\\n/g, "\n") : Buffer.from(ca, "base64").toString("utf8");
  return { rejectUnauthorized: true, ...(pem && { ca: pem }) };
}

export async function migrate({ url, listOnly = false, log = console.log } = {}) {
  const client = new pg.Client({ connectionString: url, ssl: sslFor(url) });
  await client.connect();
  try {
    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name VARCHAR(100) PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`);
    const { rows } = await client.query("SELECT name FROM schema_migrations");
    const todo = pendingMigrations(migrationFiles(), rows.map(r => r.name));
    if (!todo.length) { log("Nothing to apply: the database is up to date."); return []; }
    if (listOnly) { log(`Would apply:\n  ${todo.join("\n  ")}`); return todo; }
    for (const name of todo) {
      const sql = fs.readFileSync(path.join(DIR, name), "utf8");
      // Some migration files manage their own BEGIN/COMMIT; don't nest a second one.
      const ownTransaction = /^\s*BEGIN\s*;/im.test(sql);
      try {
        if (!ownTransaction) await client.query("BEGIN");
        await client.query(sql);
        await client.query("INSERT INTO schema_migrations (name) VALUES ($1)", [name]);
        if (!ownTransaction) await client.query("COMMIT");
        log(`Applied ${name}`);
      } catch (err) {
        await client.query("ROLLBACK");
        throw new Error(`${name} failed (nothing from it was kept): ${err.message}`);
      }
    }
    return todo;
  } finally {
    await client.end();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const url = process.env.MIGRATE_DATABASE_URL;
  if (!url) {
    console.error("Set MIGRATE_DATABASE_URL to the database OWNER's connection string (not the app's blog_app login).");
    process.exit(1);
  }
  migrate({ url, listOnly: process.argv.includes("--list") }).catch(err => { console.error(err.message); process.exit(1); });
}
