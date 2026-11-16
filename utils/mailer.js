// Outgoing email. Every message is plain text, so nothing a user typed can
// be interpreted as HTML in someone's inbox.
//
// Development without SMTP settings: messages are printed to the terminal.
// Tests: messages are kept in `outbox` so tests can read codes and links.
// config.js refuses to start in production without SMTP settings.
import nodemailer from "nodemailer";
import { config } from "../config.js";

const transporter = config.mail.configured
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

async function send(to, subject, text) {
  if (config.isTest) {
    outbox.push({ to, subject, text, at: Date.now() });
    return;
  }
  if (!transporter) {
    console.log(`\n----- DEV EMAIL (not sent) -----\nTo: ${to}\nSubject: ${subject}\n\n${text}\n--------------------------------\n`);
    return;
  }
  await transporter.sendMail({ from: config.mail.from, to, subject, text });
}

// Fire-and-forget: the response must not wait for email, otherwise
// "account exists" and "account doesn't exist" would take different times.
export function sendInBackground(task) {
  Promise.resolve()
    .then(task)
    .catch(err => console.error("Email failed:", err.message));
}

export const mail = {
  loginCode: (to, name, code) =>
    send(to, "Your sign-in code", `Hello ${name},\n\nYour Secure Food Blog sign-in code is: ${code}\n\nIt expires in 5 minutes. If you didn't try to sign in, change your password.`),

  verifyEmail: (to, name, link) =>
    send(to, "Confirm your email address", `Hello ${name},\n\nConfirm your email to finish creating your Secure Food Blog account:\n${link}\n\nThe link expires in 24 hours. If you didn't sign up, you can ignore this email.`),

  alreadyRegistered: (to, link) =>
    send(to, "Someone tried to sign up with your email", `Someone tried to create a Secure Food Blog account with this email address, but you already have one.\n\nIf it was you, sign in instead. Forgot your password? Reset it here:\n${link}\n\nIf it wasn't you, you don't need to do anything.`),

  passwordReset: (to, name, link) =>
    send(to, "Reset your password", `Hello ${name},\n\nUse this link to choose a new password:\n${link}\n\nThe link expires in 1 hour and works once. If you didn't ask for this, ignore this email; your password hasn't changed.`),

  accountLocked: (to, name, minutes) =>
    send(to, "Sign-in paused on your account", `Hello ${name},\n\nThere were several failed sign-in attempts on your account, so sign-in is paused for ${minutes} minutes.\n\nIf this wasn't you, consider resetting your password. Nobody has signed in.`),

  passwordChanged: (to, name) =>
    send(to, "Your password was changed", `Hello ${name},\n\nYour Secure Food Blog password was just changed and you were signed out everywhere else.\n\nIf this wasn't you, reset your password straight away.`),

  adminNotice: (to, subject, text) => send(to, `[Admin] ${subject}`, text),
};
