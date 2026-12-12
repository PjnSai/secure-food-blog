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
// Some providers (Aiven, Supabase) sign their database certificate with their
// own authority. DB_SSL_CA takes that authority's certificate (PEM text, with
// real line breaks, "\\n" for line breaks, or base64) so the connection is
// still fully verified instead of switching verification off.
const caText = (env.DB_SSL_CA ?? "").trim();
const dbCa = !caText ? undefined
  : caText.includes("BEGIN CERTIFICATE") ? caText.replace(/\\n/g, "\n")
  : Buffer.from(caText, "base64").toString("utf8");
if (caText && !dbCa.includes("BEGIN CERTIFICATE")) throw new Error("DB_SSL_CA must be a PEM certificate (or the same, base64-encoded).");
const ssl = sslMode === "require" ? { rejectUnauthorized: true, ...(dbCa && { ca: dbCa }) }
  : sslMode === "no-verify" ? { rejectUnauthorized: false } : false;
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
// BREVO_API_KEY sends over HTTPS (port 443) instead of SMTP. Some free hosts
// (Render's free web services, since September 2025) block every SMTP port,
// so on those the API key is the only way mail can leave.
const brevoApiKey = env.BREVO_API_KEY || "";
// Mailjet works the same way (HTTPS API, port 443) and needs both halves of
// its key pair. MAILJET_API_HOST is only for Mailjet accounts on its US
// servers (api.us.mailjet.com).
const mailjetApiKey = env.MAILJET_API_KEY || "";
const mailjetSecretKey = env.MAILJET_SECRET_KEY || "";
if (Boolean(mailjetApiKey) !== Boolean(mailjetSecretKey)) throw new Error("MAILJET_API_KEY and MAILJET_SECRET_KEY must both be set.");
const mailjetConfigured = Boolean(mailjetApiKey && mailjetSecretKey);
const mailjetHost = (env.MAILJET_API_HOST || "api.mailjet.com").trim();
if (!/^[a-z0-9.-]+$/i.test(mailjetHost)) throw new Error("MAILJET_API_HOST must be a host name such as api.us.mailjet.com.");
// Which provider sends the mail. With both configured, MAIL_PROVIDER picks one.
const mailProvider = env.MAIL_PROVIDER
  || (brevoApiKey ? "brevo" : mailjetConfigured ? "mailjet" : "smtp");
if (!["brevo", "mailjet", "smtp"].includes(mailProvider)) throw new Error("MAIL_PROVIDER must be brevo, mailjet or smtp.");
if (mailProvider === "brevo" && !brevoApiKey) throw new Error("MAIL_PROVIDER=brevo needs BREVO_API_KEY.");
if (mailProvider === "mailjet" && !mailjetConfigured) throw new Error("MAIL_PROVIDER=mailjet needs MAILJET_API_KEY and MAILJET_SECRET_KEY.");
const mailConfigured = Boolean((smtpUser && smtpPass) || brevoApiKey || mailjetConfigured);
if (isProduction && !mailConfigured) throw new Error("Email is required in production: set BREVO_API_KEY or MAILJET_API_KEY and MAILJET_SECRET_KEY (both work on hosts that block SMTP), or SMTP_USER and SMTP_PASS.");
if (isProduction && (brevoApiKey || mailjetConfigured) && !env.MAIL_FROM) throw new Error("MAIL_FROM (a sender address verified with your email provider) is required with BREVO_API_KEY or MAILJET_API_KEY.");

// The privacy notice must say who is responsible for the data and how to
// reach them (UK GDPR Article 13), so production won't start without both.
const operatorName = (env.OPERATOR_NAME || "").trim();
const contactEmail = (env.SECURITY_CONTACT || env.MAIL_FROM || smtpUser || "").replace(/^.*<|>.*$/g, "").trim();
if (isProduction && !operatorName) throw new Error("OPERATOR_NAME (the person or organisation running the site, shown in the privacy notice) is required in production.");
if (isProduction && !contactEmail) throw new Error("SECURITY_CONTACT or MAIL_FROM (a contact address shown in the privacy notice) is required in production.");

// Optional Cloudflare Turnstile (free, no card) on sign-up and forgot
// password, on top of the built-in proof-of-work check (utils/captcha.js).
const turnstileSiteKey = (env.TURNSTILE_SITE_KEY || "").trim();
const turnstileSecretKey = (env.TURNSTILE_SECRET_KEY || "").trim();
if (Boolean(turnstileSiteKey) !== Boolean(turnstileSecretKey)) throw new Error("TURNSTILE_SITE_KEY and TURNSTILE_SECRET_KEY must both be set, or neither.");
if (turnstileSiteKey && !/^[0-9A-Za-z_-]{10,100}$/.test(turnstileSiteKey)) throw new Error("TURNSTILE_SITE_KEY doesn't look like a Turnstile site key.");

const baseUrl = (env.APP_BASE_URL || "http://localhost:3000").replace(/\/$/, "");
if (isProduction && !baseUrl.startsWith("https://")) throw new Error("APP_BASE_URL must use https:// in production.");

export const config = {
  isProduction,
  isTest,
  // Search engines are kept out unless ALLOW_INDEXING=1 (see middleware/botControl.js).
  allowIndexing: env.ALLOW_INDEXING === "1",
  operator: operatorName || "the site operator",
  contactEmail,
  port: Number(env.PORT) || 3000,
  baseUrl,
  // Number of reverse proxies in front of the app (0 when run directly).
  // Only then are X-Forwarded-* headers trusted for the client IP and HTTPS.
  trustProxy: Number(env.TRUST_PROXY) || 0,
  // Optional: the secret Cloudflare adds to every request (middleware/originCheck.js).
  originSecret: env.ORIGIN_SECRET ? longSecret("ORIGIN_SECRET", 32) : "",
  db,
  sessionSecret: longSecret("SESSION_SECRET", 32),
  pepper: longSecret("PEPPER", 32),
  encryptionKey,
  emailIndexKey,
  mail: {
    configured: mailConfigured,
    apiKey: brevoApiKey,
    provider: mailProvider,
    mailjetApiKey,
    mailjetSecretKey,
    mailjetHost,
    useApi: mailProvider === "brevo" || mailProvider === "mailjet",
    host: env.SMTP_HOST || "smtp.gmail.com",
    port: Number(env.SMTP_PORT) || 465,
    user: smtpUser,
    pass: smtpPass,
    from: env.MAIL_FROM || smtpUser,
  },
  turnstile: { siteKey: turnstileSiteKey, secretKey: turnstileSecretKey },
  // Limits and abuse controls: see utils/limitConfig.js for what each one
  // does and its allowed range. `limits` holds the startup values; the live
  // value (which an admin may have changed) comes from utils/settings.js.
  deployProfile: resolved.profile,
  limits: resolved.values,
  // The breached-password check can only be switched off outside production
  // (for offline automated tests). In production it always fails closed.
  pwnedCheck: isProduction ? true : env.PWNED_CHECK !== "off",
};
