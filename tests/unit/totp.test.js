// Unit tests: hand-written TOTP (RFC 6238) implementation.
import { test } from "node:test";
import assert from "node:assert/strict";
import { base32Encode, base32Decode, hotp, verifyTotp, generateSecret, currentStep } from "../../utils/totp.js";

// RFC 6238 Appendix B test secret ("12345678901234567890", SHA-1).
const RFC_SECRET = base32Encode(Buffer.from("12345678901234567890"));

test("base32 encode/decode round trip", () => {
  const bytes = Buffer.from([0, 1, 2, 250, 251, 255, 7]);
  assert.deepEqual(base32Decode(base32Encode(bytes)), bytes);
  assert.equal(RFC_SECRET, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
});

test("matches the RFC 6238 test vectors (last 6 digits)", () => {
  const vectors = [[59, "287082"], [1111111109, "081804"], [1111111111, "050471"], [1234567890, "005924"], [2000000000, "279037"]];
  for (const [seconds, expected] of vectors) {
    assert.equal(hotp(RFC_SECRET, Math.floor(seconds / 30)), expected, `time ${seconds}`);
  }
});

test("accepts the current code and one step of clock drift either side", () => {
  const secret = generateSecret();
  const now = Date.now();
  const step = currentStep(now);
  assert.equal(verifyTotp(secret, hotp(secret, step), { nowMs: now }), step);
  assert.equal(verifyTotp(secret, hotp(secret, step - 1), { nowMs: now }), step - 1);
  assert.equal(verifyTotp(secret, hotp(secret, step + 1), { nowMs: now }), step + 1);
  assert.equal(verifyTotp(secret, hotp(secret, step - 3), { nowMs: now }), null);
});

test("a code cannot be used twice (replay protection)", () => {
  const secret = generateSecret();
  const now = Date.now();
  const code = hotp(secret, currentStep(now));
  const used = verifyTotp(secret, code, { nowMs: now });
  assert.notEqual(used, null);
  assert.equal(verifyTotp(secret, code, { nowMs: now, lastUsedStep: used }), null);
});

test("rejects malformed codes", () => {
  const secret = generateSecret();
  for (const bad of ["", "12345", "1234567", "abcdef", null, undefined, "12 345"]) {
    assert.equal(verifyTotp(secret, bad), null);
  }
});

test("secrets are 160-bit and unique", () => {
  const a = generateSecret();
  assert.equal(base32Decode(a).length, 20);
  assert.notEqual(a, generateSecret());
});
