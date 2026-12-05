// Outgoing email. Every message is plain text, so nothing a user typed can
// be interpreted as HTML in someone's inbox.
//
// Development without SMTP settings: messages are printed to the terminal.
// Tests: messages are kept in `outbox` so tests can read codes and links.
// config.js refuses to start in production without SMTP settings.
import nodemailer from "nodemailer";
import { config } from "../config.js";
import { db } from "../db/pool.js";

const transporter = config.mail.configured && !config.mail.useApi
  ? nodemailer.createTransport({
      host: config.mail.host,
      port: config.mail.port,
      secure: config.mail.port === 465,   // TLS from the start on 465
      requireTLS: config.mail.port !== 465, // otherwise insist on STARTTLS
      auth: { user: config.mail.user, pass: config.mail.pass },
      tls: { minVersion: "TLSv1.2" },
    })
  : null;

export const outbox = [];

// "Name <me@example.com>" or "me@example.com" -> { name?, email }.
export function parseSender(from) {
  const match = /^\s*"?([^"<]*?)"?\s*<([^>]+)>\s*$/.exec(from ?? "");
  if (match) return { ...(match[1] && { name: match[1] }), email: match[2].trim() };
  return { email: String(from ?? "").trim() };
}

// Brevo's transactional email API (plain text only, like every message here).
// Pure function so it can be tested without a network.
export function brevoRequest({ apiKey, from, to, subject, text }) {
  return {
    url: "https://api.brevo.com/v3/smtp/email",
    init: {
      method: "POST",
      headers: { "api-key": apiKey, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ sender: parseSender(from), to: [{ email: to }], subject, textContent: text }),
    },
  };
}

// Mailjet's Send API v3.1: the API key and secret go in a Basic auth header.
export function mailjetRequest({ apiKey, secretKey, host = "api.mailjet.com", from, to, subject, text }) {
  const sender = parseSender(from);
  return {
    url: `https://${host}/v3.1/send`,
    init: {
      method: "POST",
      headers: {
        authorization: `Basic ${Buffer.from(`${apiKey}:${secretKey}`).toString("base64")}`,
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        Messages: [{
          From: { Email: sender.email, ...(sender.name && { Name: sender.name }) },
          To: [{ Email: to }],
          Subject: subject,
          TextPart: text,
        }],
      }),
    },
  };
}

async function sendViaApi(to, subject, text) {
  const { url, init } = config.mail.provider === "mailjet"
    ? mailjetRequest({ apiKey: config.mail.mailjetApiKey, secretKey: config.mail.mailjetSecretKey, host: config.mail.mailjetHost, from: config.mail.from, to, subject, text })
    : brevoRequest({ apiKey: config.mail.apiKey, from: config.mail.from, to, subject, text });
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
  if (!res.ok) {
    // Never log the response body or request: they hold the address and the code.
    const err = new Error(`Email API answered ${res.status}`);
    err.code = `api-${res.status}`;
    throw err;
  }
  if (config.mail.provider === "mailjet") {
    // Mailjet can answer 200 with a per-message error; treat that as a failure too.
    const body = await res.json().catch(() => null);
    if (body?.Messages?.[0]?.Status && body.Messages[0].Status !== "success") {
      const err = new Error("Email API refused the message");
      err.code = "api-refused";
      throw err;
    }
  }
}

// The privacy notice names whoever actually delivers the email.
export const emailProviderNotice = provider =>
  provider === "mailjet"
    ? { name: "Mailjet", text: "(email): sends sign-in codes, confirmation links and security notices, so it sees your email address and those messages." }
    : { name: "Brevo", text: "(email, France): sends sign-in codes, confirmation links and security notices, so it sees your email address and those messages." };

// Daily email budget. Free email plans have a hard daily cap (for example
// 300 a day). If bots could use it all up (by signing up with other people's
// addresses, say), nobody could receive a sign-in code. So the app counts
// what it sends per UTC day in the database and stops before the provider's
// cap. Ordinary mail (confirmation links, notices) stops EMAIL_RESERVE below
// the budget; sign-in codes and security mail can use the whole budget.
// If the counter itself can't be read, sending carries on (fail open for
// availability: the provider's own cap is then the limit).
let warnedOn = "";

export async function withinBudget(critical) {
  const budget = config.limits.emailDailyBudget;
  const cap = critical ? budget : budget - config.limits.emailReserve;
  try {
    const { rows } = await db.query(
      `INSERT INTO daily_counters (day, name, count) VALUES ((NOW() AT TIME ZONE 'UTC')::date, 'email', 1)
       ON CONFLICT (day, name) DO UPDATE SET count = daily_counters.count + 1
         WHERE daily_counters.count < $1
       RETURNING count`,
      [cap],
    );
    if (rows.length) return true;
  } catch (err) {
    console.error("Email budget check failed, sending anyway:", err.message);
    return true;
  }
  const today = new Date().toISOString().slice(0, 10);
  if (warnedOn !== today) {
    warnedOn = today;
    const { audit } = await import("./audit.js");
    audit(null, "email.budget_reached", { actorId: null, flagged: true, details: { critical, budget } });
  }
  return false;
}

async function send(to, subject, text, { critical = false } = {}) {
  if (config.isTest) {
    outbox.push({ to, subject, text, at: Date.now() });
    return;
  }
  if (!config.mail.configured) {
    console.log(`\n----- DEV EMAIL (not sent) -----\nTo: ${to}\nSubject: ${subject}\n\n${text}\n--------------------------------\n`);
    return;
  }
  if (!(await withinBudget(critical))) return;
  if (config.mail.useApi) return sendViaApi(to, subject, text);
  await transporter.sendMail({ from: config.mail.from, to, subject, text });
}

// Fire-and-forget: the response must not wait for email, otherwise
// "account exists" and "account doesn't exist" would take different times.
export function sendInBackground(task) {
  Promise.resolve()
    .then(task)
    .catch(async err => {
      console.error("Email failed:", err.message);
      // Flag it so admins notice if email (and so sign-in codes) stops working.
      const { audit } = await import("./audit.js");
      audit(null, "email.failed", { actorId: null, flagged: true, details: { error: err.code ?? "send-failed" } });
    });
}

export const mail = {
  loginCode: (to, name, code) =>
    send(to, "Your sign-in code", `Hello ${name},\n\nYour Secure Food Blog sign-in code is: ${code}\n\nIt expires in ${config.limits.codeLifetimeMin} minutes. If you didn't try to sign in, change your password.`, { critical: true }),

  verifyEmail: (to, name, link) =>
    send(to, "Confirm your email address", `Hello ${name},\n\nConfirm your email to finish creating your Secure Food Blog account:\n${link}\n\nThe link expires in 24 hours. If you didn't sign up, you can ignore this email.`),

  alreadyRegistered: (to, link) =>
    send(to, "Someone tried to sign up with your email", `Someone tried to create a Secure Food Blog account with this email address, but you already have one.\n\nIf it was you, sign in instead. Forgot your password? Reset it here:\n${link}\n\nIf it wasn't you, you don't need to do anything.`),

  passwordReset: (to, name, link) =>
    send(to, "Reset your password", `Hello ${name},\n\nUse this link to choose a new password:\n${link}\n\nThe link expires in 1 hour and works once. If you didn't ask for this, ignore this email; your password hasn't changed.`, { critical: true }),

  accountLocked: (to, name, minutes) =>
    send(to, "Sign-in paused on your account", `Hello ${name},\n\nThere were several failed sign-in attempts on your account, so sign-in is paused for ${minutes} minutes.\n\nIf this wasn't you, consider resetting your password. Nobody has signed in.`),

  twoFactorPaused: (to, name, minutes) =>
    send(to, "Code entry paused on your account", `Hello ${name},\n\nSomeone entered several wrong sign-in codes after typing your correct password, so code entry is paused for ${minutes} minutes.\n\nChange your password now: they know it. Nobody has signed in.`, { critical: true }),

  passwordChanged: (to, name) =>
    send(to, "Your password was changed", `Hello ${name},\n\nYour Secure Food Blog password was just changed and you were signed out everywhere else.\n\nIf this wasn't you, reset your password straight away.`, { critical: true }),

  twoFactorEnabled: (to, name) =>
    send(to, "An authenticator app was added to your account", `Hello ${name},\n\nAn authenticator app was just set up on your Secure Food Blog account. From now on, signing in needs a code from that app.\n\nIf this wasn't you, reset your password straight away and reply to this email so an administrator can remove the app.`, { critical: true }),

  recoveryCodeUsed: (to, name, left) =>
    send(to, "A recovery code was used on your account", `Hello ${name},\n\nSomeone just signed in to your account with one of your recovery codes. You have ${left} left.\n\nIf this was you because you lost your phone, set up your authenticator app again from the Account page.\nIf it wasn't you, reset your password straight away.`, { critical: true }),

  twoFactorReset: (to, name) =>
    send(to, "Your authenticator app was removed", `Hello ${name},\n\nAt your request, an administrator removed the authenticator app from your account. You'll now get sign-in codes by email, and you can set up an app again from the Account page.\n\nIf you didn't ask for this, reset your password straight away and reply to this email.`, { critical: true }),

  accountDeleted: (to, name) =>
    send(to, "Your account has been deleted", `Hello ${name},\n\nYour Secure Food Blog account and everything you posted have been deleted.\n\nIf you didn't expect this, reply to this email.`),

  adminNotice: (to, subject, text) => send(to, `[Admin] ${subject}`, text),
};
