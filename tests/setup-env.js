// Loaded before every test file (see "test" script in package.json).
// Uses .env.test if present (needed for the integration tests, which talk
// to a separate test database), otherwise safe dummy values so the unit
// tests can run without any database.
import fs from "node:fs";
import crypto from "node:crypto";

// Test settings come from TEST_ENV_FILE (a path, e.g. a secrets folder
// outside the project) or from .env.test in the project folder.
const envFile = process.env.TEST_ENV_FILE || (fs.existsSync(".env.test") ? ".env.test" : null);
if (envFile) {
  if (!fs.existsSync(envFile)) throw new Error(`TEST_ENV_FILE points to a file that doesn't exist: ${envFile}`);
  const { config } = await import("dotenv");
  config({ path: envFile, quiet: true });
}

process.env.NODE_ENV = "test";
process.env.RATE_LIMIT ??= "off";
// Tests run with the same strict profile that is deployed (render.yaml), so
// they check the limits real users get. Tests read limit values from the
// configuration instead of hard-coding them. Rate limiting itself is tested
// with limiting ON in tests/unit/limiters.test.js and
// tests/integration/rate-limits.test.js.
process.env.DEPLOY_PROFILE ??= "free-tier";
process.env.PWNED_CHECK ??= "off";
// The signed-out page cache is switched off for the general tests, which read
// pages straight after changing data; it has its own tests that switch it on.
process.env.LIMIT_PAGE_CACHE_SEC ??= "0";
// The browser check (utils/captcha.js) at its weakest allowed strength, so
// the test client can solve it in a few milliseconds. Its tests (CP-*) check
// it at full strength too.
process.env.LIMIT_CAPTCHA_MAX_NUMBER ??= "10000";
const defaults = {
  DB_USER: "blog_app", DB_PASSWORD: "unused", DB_HOST: "localhost", DB_PORT: "5432", DB_NAME: "foodblog_test",
  ENCRYPTION_KEY: crypto.randomBytes(32).toString("hex"),
  EMAIL_INDEX_KEY: crypto.randomBytes(32).toString("hex"),
  PEPPER: crypto.randomBytes(32).toString("base64url"),
  SESSION_SECRET: crypto.randomBytes(32).toString("base64url"),
};
for (const [key, value] of Object.entries(defaults)) process.env[key] ??= value;
