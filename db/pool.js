import pg from "pg";
import { config } from "../config.js";
import { markDbUse } from "../utils/dbAwake.js";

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

// Waking up. A free database that has scaled to zero (Neon) takes a moment
// to start, and the first connection attempts can be refused or time out.
// Those attempts are retried after 1 s and 3 s. Only failures to CONNECT
// are retried: the SQL was never sent, so a write can never run twice.
// Errors after a query was sent (or any SQL error) are never retried.
const CONNECT_ERRORS = new Set(["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "EAI_AGAIN", "ENOTFOUND", "57P03"]);
export function isConnectFailure(err) {
  if (!err || err.sqlSent) return false;
  return CONNECT_ERRORS.has(err.code) || /timeout exceeded when trying to connect|Connection terminated due to connection timeout/i.test(err.message ?? "");
}

export async function withConnectRetry(task, { delays = [1000, 3000], sleep = ms => new Promise(r => setTimeout(r, ms)) } = {}) {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await task();
    } catch (err) {
      if (attempt >= delays.length || !isConnectFailure(err)) throw err;
      await sleep(delays[attempt]);
    }
  }
}

// Every pool query goes through the retry. The connection is taken first
// (retried), then the query runs once on it.
const rawConnect = db.connect.bind(db);
const rawQuery = db.query.bind(db);
// Every connection taken marks the database as awake now (utils/dbAwake.js).
db.connect = (...args) => {
  markDbUse();
  return args.length ? rawConnect(...args) : withConnectRetry(() => rawConnect());
};
db.query = (...args) => {
  if (typeof args.at(-1) !== "function") return retryingQuery(...args);
  markDbUse();
  return rawQuery(...args);
};
async function retryingQuery(...args) {
  const client = await db.connect();
  try {
    return await client.query(...args);
  } catch (err) {
    err.sqlSent = true;
    throw err;
  } finally {
    client.release();
  }
}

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
