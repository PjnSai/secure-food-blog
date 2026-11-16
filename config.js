// Central configuration. The app refuses to start if a secret is missing or
// too weak (fail closed), so it can never run with an empty key by accident.
import "dotenv/config";

const isProduction = process.env.NODE_ENV === "production";
const isTest = process.env.NODE_ENV === "test";

function required(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name} in environment variables.`);
  return value;
}

function hexKey(name) {
  const key = Buffer.from(required(name), "hex");
  if (key.length !== 32) {
    throw new Error(`${name} must be 32 bytes written as 64 hexadecimal characters.`);
  }
  return key;
}

function longSecret(name, min) {
  const value = required(name);
  if (value.length < min) throw new Error(`${name} must be at least ${min} characters long.`);
  return value;
}

const encryptionKey = hexKey("ENCRYPTION_KEY");
const emailIndexKey = hexKey("EMAIL_INDEX_KEY");
if (encryptionKey.equals(emailIndexKey)) {
  throw new Error("ENCRYPTION_KEY and EMAIL_INDEX_KEY must be different keys.");
}

const mailConfigured = Boolean(process.env.EMAIL_USER && process.env.EMAIL_PASS);
if (isProduction && !mailConfigured) {
  throw new Error("EMAIL_USER and EMAIL_PASS are required in production.");
}

// The breached-password check can only be switched off outside production
// (for offline automated tests). In production it always fails closed.
const pwnedCheck = isProduction ? true : process.env.PWNED_CHECK !== "off";

export const config = {
  isProduction,
  isTest,
  port: Number(process.env.PORT) || 3000,
  baseUrl: (process.env.APP_BASE_URL || "http://localhost:3000").replace(/\/$/, ""),
  trustProxy: process.env.TRUST_PROXY === "1",
  db: {
    user: required("DB_USER"),
    host: required("DB_HOST"),
    database: required("DB_NAME"),
    password: required("DB_PASSWORD"),
    port: Number(required("DB_PORT")),
  },
  sessionSecret: longSecret("SESSION_SECRET", 32),
  pepper: longSecret("PEPPER", 32),
  encryptionKey,
  emailIndexKey,
  mail: {
    configured: mailConfigured,
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
  pwnedCheck,
};
