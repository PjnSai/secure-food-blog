// Central configuration. The app refuses to start if a secret is missing or
// too weak (fail closed), so it can never run with an empty key by mistake.
import "dotenv/config";
import { resolveLimits } from "./utils/limitConfig.js";

const env = process.env;
const isProduction = env.NODE_ENV === "production";
const isTest = env.NODE_ENV === "test";

function required(name) {
  const value = env[name];
  if (!value) throw new Error(`Missing ${name} in environment variables.`);
  return value;
}

function hexKey(name) {
  const key = Buffer.from(required(name), "hex");
  if (key.length !== 32) throw new Error(`${name} must be 32 bytes written as 64 hexadecimal characters.`);
  return key;
}

function longSecret(name, min) {
  const value = required(name);
  if (value.length < min) throw new Error(`${name} must be at least ${min} characters long.`);
  return value;
}

const resolved = resolveLimits(env);

const encryptionKey = hexKey("ENCRYPTION_KEY");
const emailIndexKey = hexKey("EMAIL_INDEX_KEY");
if (encryptionKey.equals(emailIndexKey)) throw new Error("ENCRYPTION_KEY and EMAIL_INDEX_KEY must be different keys.");

// Database: either DATABASE_URL (what most hosts provide) or separate values.
// DB_SSL=require turns on TLS with certificate checking, which a hosted
// production database should always use.
// A database on this machine doesn't need TLS; any other host does in production.
const dbHost = env.DATABASE_URL ? new URL(env.DATABASE_URL).hostname : env.DB_HOST ?? "";
const dbIsLocal = /^(localhost|127\.0\.0\.1|::1|\[::1\])$/.test(dbHost);
const sslMode = env.DB_SSL ?? (isProduction && !dbIsLocal ? "require" : "off");
const ssl = sslMode === "require" ? { rejectUnauthorized: true } : sslMode === "no-verify" ? { rejectUnauthorized: false } : false;
if (isProduction && ssl === false && !dbIsLocal) {
  throw new Error("In production the database connection must use TLS (DB_SSL=require).");
}
const db = env.DATABASE_URL
  ? { connectionString: env.DATABASE_URL, ssl }
  : {
      user: required("DB_USER"),
      host: required("DB_HOST"),
      database: required("DB_NAME"),
      password: required("DB_PASSWORD"),
      port: Number(required("DB_PORT")),
      ssl,
    };

// Email: any SMTP provider. Defaults suit Gmail with an app password.
const smtpUser = env.SMTP_USER || env.EMAIL_USER; // EMAIL_* kept for older .env files
const smtpPass = env.SMTP_PASS || env.EMAIL_PASS;
const mailConfigured = Boolean(smtpUser && smtpPass);
if (isProduction && !mailConfigured) throw new Error("SMTP_USER and SMTP_PASS are required in production.");

const baseUrl = (env.APP_BASE_URL || "http://localhost:3000").replace(/\/$/, "");
if (isProduction && !baseUrl.startsWith("https://")) throw new Error("APP_BASE_URL must use https:// in production.");

export const config = {
  isProduction,
  isTest,
  port: Number(env.PORT) || 3000,
  baseUrl,
  // Number of reverse proxies in front of the app (0 when run directly).
  // Only then are X-Forwarded-* headers trusted for the client IP and HTTPS.
  trustProxy: Number(env.TRUST_PROXY) || 0,
  db,
  sessionSecret: longSecret("SESSION_SECRET", 32),
  pepper: longSecret("PEPPER", 32),
  encryptionKey,
  emailIndexKey,
  mail: {
    configured: mailConfigured,
    host: env.SMTP_HOST || "smtp.gmail.com",
    port: Number(env.SMTP_PORT) || 465,
    user: smtpUser,
    pass: smtpPass,
    from: env.MAIL_FROM || smtpUser,
  },
  // Limits and abuse controls: see utils/limitConfig.js for what each one
  // does and its allowed range. `limits` holds the startup values; the live
  // value (which an admin may have changed) comes from utils/settings.js.
  deployProfile: resolved.profile,
  limits: resolved.values,
  // The breached-password check can only be switched off outside production
  // (for offline automated tests). In production it always fails closed.
  pwnedCheck: isProduction ? true : env.PWNED_CHECK !== "off",
};
