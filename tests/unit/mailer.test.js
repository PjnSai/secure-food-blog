// Unit tests: sender parsing and the HTTPS email API request (no network).
import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSender, brevoRequest, mailjetRequest, emailProviderNotice } from "../../utils/mailer.js";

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

test("ML-03 the Mailjet request goes over HTTPS, as plain text, with the key pair in a Basic auth header only", () => {
  const { url, init } = mailjetRequest({ apiKey: "pub-key", secretKey: "priv-key", from: "Blog <a@example.com>", to: "b@example.com", subject: "Hi", text: "Code 123456" });
  assert.equal(url, "https://api.mailjet.com/v3.1/send");
  assert.equal(init.method, "POST");
  assert.equal(init.headers.authorization, `Basic ${Buffer.from("pub-key:priv-key").toString("base64")}`);
  const msg = JSON.parse(init.body).Messages[0];
  assert.deepEqual(msg.From, { Email: "a@example.com", Name: "Blog" });
  assert.deepEqual(msg.To, [{ Email: "b@example.com" }]);
  assert.equal(msg.Subject, "Hi");
  assert.equal(msg.TextPart, "Code 123456");
  assert.equal(msg.HTMLPart, undefined, "never HTML: nothing a user typed is interpreted in an inbox");
  assert.ok(!init.body.includes("pub-key") && !init.body.includes("priv-key") && !url.includes("key"), "neither key is in the body or the address");
});

test("ML-04 Mailjet accounts on its US servers can use their own host, and an address with no name still works", () => {
  const { url, init } = mailjetRequest({ apiKey: "a", secretKey: "b", host: "api.us.mailjet.com", from: "a@example.com", to: "b@example.com", subject: "S", text: "T" });
  assert.equal(url, "https://api.us.mailjet.com/v3.1/send");
  assert.deepEqual(JSON.parse(init.body).Messages[0].From, { Email: "a@example.com" });
});

test("ML-05 the privacy notice names the provider that really sends the email", () => {
  assert.equal(emailProviderNotice("mailjet").name, "Mailjet");
  assert.equal(emailProviderNotice("brevo").name, "Brevo");
  assert.equal(emailProviderNotice("smtp").name, "Brevo", "unchanged default for the other settings");
});
