// Unit tests: encryption at rest, blind index, token helpers.
import { test } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  encrypt, decrypt, emailIndex, normaliseEmail, hashToken, randomToken, safeEqual, maskEmail,
  mailboxAddress, mailboxIndex,
} from "../../utils/crypto.js";

const key = crypto.randomBytes(32);

test("AES-GCM round trip returns the original text", () => {
  const value = "Zoë O'Brien <zoe@example.com>";
  assert.equal(decrypt(encrypt(value, key, "users.email"), key, "users.email"), value);
});

test("the same value encrypts differently each time (random IV)", () => {
  assert.notEqual(encrypt("same", key), encrypt("same", key));
});

test("stored ciphertext does not contain the plaintext", () => {
  const stored = encrypt("alice@example.com", key);
  assert.ok(!Buffer.from(stored, "base64").toString("latin1").includes("alice"));
});

test("tampered ciphertext is rejected, not silently decrypted", () => {
  const data = Buffer.from(encrypt("secret", key), "base64");
  data[14] ^= 0x01;
  assert.throws(() => decrypt(data.toString("base64"), key));
});

test("the wrong key cannot decrypt", () => {
  assert.throws(() => decrypt(encrypt("secret", key), crypto.randomBytes(32)));
});

test("ciphertext moved to another column (different context) is rejected", () => {
  const firstName = encrypt("Alice", key, "users.first_name");
  assert.throws(() => decrypt(firstName, key, "users.email"));
});

test("email blind index ignores case and spaces but depends on the key", () => {
  assert.equal(emailIndex(" Alice@Example.COM ", key), emailIndex("alice@example.com", key));
  assert.notEqual(emailIndex("alice@example.com", key), emailIndex("alice@example.com", crypto.randomBytes(32)));
  assert.match(emailIndex("a@b.co", key), /^[0-9a-f]{64}$/);
  assert.equal(normaliseEmail("  X@Y.Z "), "x@y.z");
});

test("tokens are random and only their hash is comparable", () => {
  const a = randomToken();
  assert.match(a, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(a, randomToken());
  assert.equal(hashToken(a), hashToken(a));
  assert.notEqual(hashToken(a), a);
});

test("safeEqual compares correctly", () => {
  assert.equal(safeEqual("abc", "abc"), true);
  assert.equal(safeEqual("abc", "abd"), false);
  assert.equal(safeEqual("abc", "abcd"), false);
});

test("maskEmail hides most of the local part", () => {
  assert.equal(maskEmail("pujan@example.com"), "p****@example.com");
  assert.equal(maskEmail("a@b.com"), "a**@b.com");
});

test("EM-01 addresses that reach the same inbox give the same mailbox value; different inboxes don't", () => {
  const same = [
    ["you+food@example.com", "you@example.com"],
    ["You+A+B@Example.COM", "you@example.com"],
    ["j.o.h.n@gmail.com", "john@gmail.com"],
    ["J.Ohn+blog@googlemail.com", "john@gmail.com"],
  ];
  for (const [a, b] of same) {
    assert.equal(mailboxAddress(a), b, a);
    assert.equal(mailboxIndex(a, key), mailboxIndex(b, key), a);
  }
  // Dots only matter at Gmail; a "+" at the very start isn't a tag.
  assert.notEqual(mailboxIndex("j.ohn@example.com", key), mailboxIndex("john@example.com", key));
  assert.equal(mailboxAddress("+x@example.com"), "+x@example.com");
  assert.notEqual(mailboxIndex("you@example.com", key), mailboxIndex("you@example.org", key));
  // Keyed and separate from the email index: the database alone can't be
  // used to test guesses, and the two values never collide.
  assert.notEqual(mailboxIndex("you@example.com", key), mailboxIndex("you@example.com", crypto.randomBytes(32)));
  assert.notEqual(mailboxIndex("you@example.com", key), emailIndex("you@example.com", key));
});
