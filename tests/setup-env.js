// Loaded before every test file (see "test" script in package.json).
// Uses .env.test if present (needed for the integration tests, which talk
// to a separate test database), otherwise safe dummy values so the unit
// tests can run without any database.
import fs from "node:fs";
import crypto from "node:crypto";

if (fs.existsSync(".env.test")) {
  const { config } = await import("dotenv");
  config({ path: ".env.test" });
}

process.env.NODE_ENV = "test";
process.env.RATE_LIMIT ??= "off";
process.env.PWNED_CHECK ??= "off";
const defaults = {
  DB_USER: "blog_app", DB_PASSWORD: "unused", DB_HOST: "localhost", DB_PORT: "5432", DB_NAME: "foodblog_test",
  ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"),
  EMAIL_INDEX_KEY: crypto.randomBytes(32).toString("hex"),
  PEPPER: crypto.randomBytes(32).toString("base64url"),
  SESSION_SECRET: crypto.randomBytes(32).toString("base64url"),
};
for (const [key, value] of Object.entries(defaults)) process.env[key] ??= value;
