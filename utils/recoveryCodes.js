// One-time recovery codes for people who use an authenticator app and lose
// their phone. Ten codes like "K7QM-2XWD" are shown once; only keyed hashes
// are stored, and each code works a single time.
import crypto from "node:crypto";
import { hashCode } from "./passwords.js";

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O or 1/I to avoid typos
export const RECOVERY_CODE_COUNT = 10;

export function generateRecoveryCodes(count = RECOVERY_CODE_COUNT) {
  return Array.from({ length: count }, () => {
    const chars = Array.from(crypto.randomBytes(8), b => ALPHABET[b % ALPHABET.length]).join("");
    return `${chars.slice(0, 4)}-${chars.slice(4)}`;
  });
}

// Accepts the code with or without the dash, in any letter case.
export function normaliseRecoveryCode(input) {
  const clean = String(input ?? "").toUpperCase().replace(/[\s-]/g, "");
  return /^[A-Z0-9]{8}$/.test(clean) ? clean : null;
}

export const hashRecoveryCode = (code, pepper) => hashCode(`recovery:${normaliseRecoveryCode(code)}`, pepper);
