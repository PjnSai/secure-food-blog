// The sign-up form checks (utils/signupGuard.js) without a database: the time
// stamp, the hidden trap field and the throwaway-email list. The real form
// and its refusals are tested through the app in tests/integration/signup-guard.test.js.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { config } from "../../config.js";
import {
  signupStamp, checkSignupStamp, stampForForm, trapFilled, isDisposableEmail, disposableDomainCount,
  STAMP_MAX_AGE_MS,
} from "../../utils/signupGuard.js";

const L = config.limits;
const saved = { ...L };
beforeEach(() => { Object.assign(L, saved); });

const NOW = 1_800_000_000_000;
const MIN_MS = () => L.signupMinSeconds * 1000;

test("SU-01 a stamp is accepted only for the session it was made for, once the minimum time has passed and before it expires", () => {
  const stamp = signupStamp("session-a", NOW);
  assert.equal(checkSignupStamp("session-a", stamp, NOW + MIN_MS()), "ok");
  assert.equal(checkSignupStamp("session-a", stamp, NOW + MIN_MS() - 1), "too-fast", "one millisecond early");
  assert.equal(checkSignupStamp("session-a", stamp, NOW), "too-fast", "posted at once");
  assert.equal(checkSignupStamp("session-a", stamp, NOW + STAMP_MAX_AGE_MS), "ok", "still valid at the limit");
  assert.equal(checkSignupStamp("session-a", stamp, NOW + STAMP_MAX_AGE_MS + 1), "expired");
  assert.equal(checkSignupStamp("session-b", stamp, NOW + MIN_MS()), "missing", "another session's stamp is no use");
  assert.equal(checkSignupStamp("session-a", stamp, NOW - 5000), "from-the-future", "a stamp from a later time");
});

test("SU-02 a missing, malformed, altered or made-up stamp is never accepted", () => {
  const stamp = signupStamp("session-a", NOW);
  const [issued, signature] = stamp.split(".");
  const later = NOW + 60_000;
  for (const [what, value] of [
    ["undefined", undefined], ["empty", ""], ["a number", 5], ["an array", [stamp]], ["an object", { stamp }],
    ["no signature", `${issued}.`], ["no time", `.${signature}`], ["two dots", `${stamp}.x`],
    ["the time changed", `${Number(issued) - 120_000}.${signature}`], ["the signature changed", `${issued}.${signature.slice(0, -1)}${signature.endsWith("a") ? "b" : "a"}`],
    ["a short signature", `${issued}.abc`], ["letters for the time", `abcdefghijk.${signature}`], ["very long", "9".repeat(500)],
  ]) {
    assert.equal(checkSignupStamp("session-a", value, later), "missing", what);
  }
  assert.equal(checkSignupStamp("", stamp, later), "missing", "no session at all");
  assert.equal(checkSignupStamp(undefined, stamp, later), "missing");
});

test("SU-03 the minimum time follows the signupMinSeconds limit", () => {
  const stamp = signupStamp("s", NOW);
  L.signupMinSeconds = 10;
  assert.equal(checkSignupStamp("s", stamp, NOW + 9_999), "too-fast");
  assert.equal(checkSignupStamp("s", stamp, NOW + 10_000), "ok");
});

test("SU-04 after a refusal the form keeps a genuine stamp (so waiting works) and replaces anything else", () => {
  const stamp = signupStamp("s", NOW);
  assert.equal(stampForForm("s", stamp, NOW + 500), stamp, "genuine and fresh: kept");
  assert.notEqual(stampForForm("s", stamp, NOW + STAMP_MAX_AGE_MS + 1), stamp, "expired: replaced");
  assert.notEqual(stampForForm("other", stamp, NOW + 500), stamp, "another session's: replaced");
  assert.notEqual(stampForForm("s", "junk", NOW + 500), "junk");
  assert.notEqual(stampForForm("s", undefined, NOW + 500), undefined);
  assert.equal(checkSignupStamp("s", stampForForm("s", "junk", NOW), NOW + MIN_MS()), "ok", "the replacement is a working stamp");
});

test("SU-05 the trap field counts as filled for any non-empty value, whatever its shape", () => {
  assert.equal(trapFilled({}), false);
  assert.equal(trapFilled({ website_url: "" }), false);
  assert.equal(trapFilled({ website_url: "   " }), false, "only spaces: some browsers and tools do that");
  assert.equal(trapFilled(undefined), false);
  assert.equal(trapFilled({ website_url: "http://spam.example" }), true);
  assert.equal(trapFilled({ website_url: "0" }), true);
  assert.equal(trapFilled({ website_url: ["a"] }), true, "an array is not what a person sends");
  assert.equal(trapFilled({ website_url: { a: 1 } }), true);
});

test("SU-06 throwaway email domains are refused, with subdomains and any letter case, and ordinary providers are not", () => {
  for (const email of ["a@mailinator.com", "a@MAILINATOR.COM", "a@x.y.mailinator.com", " a@mailinator.com ", "A.B+tag@Mailinator.Com"]) {
    assert.equal(isDisposableEmail(email), true, email);
  }
  for (const email of ["a@gmail.com", "a@outlook.com", "a@icloud.com", "a@yahoo.co.uk", "a@proton.me", "a@btinternet.com", "a@example.test",
    "a@notmailinator.example", "a@mailinator.com.example.test", "mailinator.com@example.test", "", undefined, "no-at-sign", "a@", "@"]) {
    assert.equal(isDisposableEmail(email), false, String(email));
  }
  assert.equal(isDisposableEmail(`a@${"x".repeat(300)}.com`), false, "an absurdly long host is not looked up");
});

test("SU-07 the bundled list loaded in full and holds no everyday provider", () => {
  assert.ok(disposableDomainCount() > 5000, `${disposableDomainCount()} domains loaded`);
  for (const domain of ["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "icloud.com", "yahoo.com", "proton.me", "protonmail.com", "aol.com", "btinternet.com", "sky.com"]) {
    assert.equal(isDisposableEmail(`someone@${domain}`), false, `${domain} must never be treated as throwaway`);
  }
});
