// Unit tests: database TLS settings in config.js (run in a child process,
// because config.js reads the environment once when it is first loaded).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";

const BASE = {
  PATH: process.env.PATH, NODE_ENV: "development", DB_USER: "u", DB_HOST: "db.example.test", DB_NAME: "d", DB_PASSWORD: "p", DB_PORT: "5432",
  ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"), EMAIL_INDEX_KEY: crypto.randomBytes(32).toString("hex"),
  PEPPER: crypto.randomBytes(27).toString("base64"), SESSION_SECRET: crypto.randomBytes(27).toString("base64"),
};
const PEM = "-----BEGIN CERTIFICATE-----\nMIIBFAKEFAKEFAKE\n-----END CERTIFICATE-----";

function load(extra) {
  const run = spawnSync(process.execPath, ["-e",
    'import("./config.js").then(m=>console.log(JSON.stringify({ssl:m.config.db.ssl&&{v:m.config.db.ssl.rejectUnauthorized,ca:m.config.db.ssl.ca}}))).catch(e=>{console.log("ERR "+e.message)})'],
  { env: { ...BASE, ...extra }, encoding: "utf8" });
  const out = run.stdout.trim();
  return out.startsWith("ERR ") ? { error: out.slice(4) } : JSON.parse(out);
}

test("DB-01 TLS verification stays on, and a provider's own CA can be added", () => {
  assert.equal(load({ DB_SSL: "require" }).ssl.v, true);
  const withCa = load({ DB_SSL: "require", DB_SSL_CA: PEM });
  assert.equal(withCa.ssl.v, true, "still verified");
  assert.equal(withCa.ssl.ca, PEM);
});

test("DB-02 the CA can be given base64-encoded or with escaped line breaks", () => {
  assert.equal(load({ DB_SSL: "require", DB_SSL_CA: Buffer.from(PEM).toString("base64") }).ssl.ca, PEM);
  assert.equal(load({ DB_SSL: "require", DB_SSL_CA: PEM.replace(/\n/g, "\\n") }).ssl.ca, PEM);
});

test("DB-03 a CA value that is not a certificate is refused at start-up", () => {
  assert.match(load({ DB_SSL: "require", DB_SSL_CA: "garbage" }).error, /DB_SSL_CA/);
});
