// Unit tests: the migration runner's file selection (no database needed).
import { test } from "node:test";
import assert from "node:assert/strict";
import { migrationFiles, pendingMigrations } from "../../db/migrate.js";

test("MG-01 migration files are found in order and are named NNN_name.sql", () => {
  const files = migrationFiles();
  assert.ok(files.length >= 4);
  assert.deepEqual(files, [...files].sort());
  assert.ok(files.every(f => /^\d{3}_[a-z0-9_]+\.sql$/.test(f)));
  assert.equal(new Set(files.map(f => f.slice(0, 3))).size, files.length, "no two migrations share a number");
});

test("MG-02 only migrations not yet recorded are pending, in order", () => {
  const files = ["001_a.sql", "002_b.sql", "003_c.sql"];
  assert.deepEqual(pendingMigrations(files, []), files);
  assert.deepEqual(pendingMigrations(files, ["001_a.sql"]), ["002_b.sql", "003_c.sql"]);
  assert.deepEqual(pendingMigrations(files, files), []);
});

test("MG-03 every migration is safe to run twice (the runner re-applies them to a database built from schema.sql)", async () => {
  const fs = await import("node:fs");
  for (const name of migrationFiles()) {
    const sql = fs.readFileSync(new URL(`../../db/migrations/${name}`, import.meta.url), "utf8");
    const risky = sql.split("\n").filter(line =>
      /^\s*(CREATE\s+(TABLE|INDEX|UNIQUE INDEX)|ADD\s+COLUMN)\b/i.test(line) && !/IF NOT EXISTS/i.test(line));
    assert.deepEqual(risky, [], `${name} has statements that fail on a second run`);
  }
});
