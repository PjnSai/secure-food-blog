// Unit tests: sender parsing and the HTTPS email API request (no network).
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSender, brevoRequest } from "../../utils/mailer.js";

test("ML-01 sender addresses are split into name and email", () => {
  assert.deepEqual(parseSender("Secure Food Blog <noreply@example.com>"), { name: "Secure Food Blog", email: "noreply@example.com" });
  assert.deepEqual(parseSender('"Food, Blog" <noreply@example.com>'), { name: "Food, Blog", email: "noreply@example.com" });
  assert.deepEqual(parseSender("noreply@example.com"), { email: "noreply@example.com" });
  assert.deepEqual(parseSender("<noreply@example.com>"), { email: "noreply@example.com" });
});

test("ML-02 the API request goes to Brevo over HTTPS, as plain text, with the key in a header only", () => {
  const { url, init } = brevoRequest({ apiKey: "secret-key", from: "Blog <a@example.com>", to: "b@example.com", subject: "Hi", text: "Code 123456" });
  assert.equal(url, "https://api.brevo.com/v3/smtp/email");
  assert.equal(init.method, "POST");
  assert.equal(init.headers["api-key"], "secret-key");
  const body = JSON.parse(init.body);
  assert.deepEqual(body.to, [{ email: "b@example.com" }]);
  assert.equal(body.textContent, "Code 123456");
  assert.equal(body.htmlContent, undefined, "never HTML: nothing a user typed is interpreted in an inbox");
  assert.ok(!init.body.includes("secret-key"), "the key is not in the body");
});
