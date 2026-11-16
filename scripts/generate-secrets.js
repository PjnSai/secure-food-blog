// Prints fresh random secrets for your .env file.
// Usage: node scripts/generate-secrets.js
import crypto from "node:crypto";

const hex = () => crypto.randomBytes(32).toString("hex");
const text = () => crypto.randomBytes(48).toString("base64url");

console.log(`# Paste these into .env (never commit .env). Each value is independent.
ENCRYPTION_KEY=${hex()}
EMAIL_INDEX_KEY=${hex()}
PEPPER=${text()}
SESSION_SECRET=${text()}`);
