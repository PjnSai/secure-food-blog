// Unit tests: password hashing, policy and breached-password check.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { hashPassword, verifyPassword, passwordProblem, isPwned, BCRYPT_COST } from "../../utils/passwords.js";

const pepper = "unit-test-pepper-unit-test-pepper";

test("hash is salted bcrypt and verifies only the right password", async () => {
  const hash = await hashPassword("correct horse battery staple", pepper);
  assert.match(hash, new RegExp(`^\\$2[aby]\\$${BCRYPT_COST}\\$`));
  assert.equal(await verifyPassword("correct horse battery staple", hash, pepper), true);
  assert.equal(await verifyPassword("correct horse battery stapl", hash, pepper), false);
  assert.notEqual(await hashPassword("correct horse battery staple", pepper), hash, "salt makes each hash unique");
});

test("the pepper is required: same password with another pepper fails", async () => {
  const hash = await hashPassword("correct horse battery staple", pepper);
  assert.equal(await verifyPassword("correct horse battery staple", hash, "a-different-pepper-value-123456"), false);
});

test("passwords longer than 72 bytes still use every character (bcrypt limit fixed)", async () => {
  const base = "a".repeat(80);
  const hash = await hashPassword(`${base}X`, pepper);
  assert.equal(await verifyPassword(`${base}Y`, hash, pepper), false);
});

test("password policy", () => {
  assert.match(passwordProblem("short"), /12 characters/);
  assert.match(passwordProblem("x".repeat(129)), /128/);
  assert.match(passwordProblem("aaaaaaaaaaaaaa"), /easy/);
  assert.match(passwordProblem("pujanshahi-recipes-2025", { email: "pujanshahi@example.com" }), /name or email/);
  assert.equal(passwordProblem("purple tomato river cloud"), null);
});

function fakeFetch(body, ok = true) {
  return async url => {
    fakeFetch.lastUrl = url;
    return { ok, status: ok ? 200 : 503, text: async () => body };
  };
}

test("breach check sends only a 5-character hash prefix (k-anonymity)", async () => {
  const sha1 = crypto.createHash("sha1").update("password123").digest("hex").toUpperCase();
  const fetchImpl = fakeFetch(`${sha1.slice(5)}:12345\r\nABCDEF:1`);
  assert.equal(await isPwned("password123", { fetchImpl }), true);
  assert.ok(fakeFetch.lastUrl.endsWith(`/range/${sha1.slice(0, 5)}`));
  assert.ok(!fakeFetch.lastUrl.includes("password123"));
});

test("breach check ignores padding rows and unknown hashes", async () => {
  const sha1 = crypto.createHash("sha1").update("unique phrase").digest("hex").toUpperCase();
  assert.equal(await isPwned("unique phrase", { fetchImpl: fakeFetch(`${sha1.slice(5)}:0`) }), false);
  assert.equal(await isPwned("unique phrase", { fetchImpl: fakeFetch("0000000000:3") }), false);
});

test("breach check fails closed when the service is down", async () => {
  await assert.rejects(isPwned("anything", { fetchImpl: fakeFetch("", false) }), /try again/);
  await assert.rejects(isPwned("anything", { fetchImpl: async () => { throw new Error("offline"); } }), /try again/);
});
