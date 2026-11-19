import pg from "pg";
import { config } from "../config.js";

// Connection pool. The app connects as the least-privilege blog_app role
// (see db/roles.sql). statement_timeout stops slow queries tying up the
// database (DoS), and max limits concurrent connections.
export const db = new pg.Pool({
  ...config.db,
  max: config.limits.dbPoolMax,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
  statement_timeout: 5_000,
  allowExitOnIdle: true, // idle connections don't keep a finished script (or test run) alive
});

db.on("error", err => console.error("Unexpected database pool error:", err.message));

// Runs fn inside a transaction and always releases the client.
export async function withTransaction(fn) {
  const client = await db.connect();
  try {
    await client.query("BEGIN");
    const result = await fn(client);
    await client.query("COMMIT");
    return result;
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}
