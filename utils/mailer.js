// Outgoing email. Every message is plain text, so nothing a user typed can
// ever be interpreted as HTML in someone's inbox.
//
// Local development without email credentials: messages are printed to the
// server console instead, clearly labelled. config.js refuses to start in
// production without real email settings, so this can never happen live.
import nodemailer from "nodemailer";
import { config } from "../config.js";

const transporter = config.mail.configured
  ? nodemailer.createTransport({
      service: "Gmail",
      auth: { user: config.mail.user, pass: config.mail.pass },
    })
  : null;

async function send(to, subject, text) {
  if (!transporter) {
    if (!config.isTest) {
      console.log(`\n----- DEV EMAIL (not sent) -----\nTo: ${to}\nSubject: ${subject}\n\n${text}\n--------------------------------\n`);
    }
    return;
  }
  await transporter.sendMail({ from: config.mail.user, to, subject, text });
}

// Fire-and-forget wrapper: the response must not wait for email, otherwise
// "account exists" and "account does not exist" would take different times.
export function sendInBackground(promiseFactory) {
  Promise.resolve()
    .then(promiseFactory)
    .catch(err => console.error("Email failed:", err.message));
}

export const mail = {
  loginCode: (to, name, code) =>
    send(to, "Your sign-in code", `Hello ${name},\n\nYour Secure Food Blog sign-in code is: ${code}\n\nIt expires in 5 minutes. If you did not try to sign in, change your password.`),

  verifyEmail: (to, name, link) =>
    send(to, "Confirm your email address", `Hello ${name},\n\nConfirm your email to finish creating your Secure Food Blog account:\n${link}\n\nThe link expires in 24 hours. If you didn't sign up, you can ignore this email.`),

  alreadyRegistered: (to, link) =>
    send(to, "Someone tried to sign up with your email", `Someone tried to create a Secure Food Blog account with this email address, but you already have one.\n\nIf it was you, sign in instead. Forgot your password? Reset it here:\n${link}\n\nIf it wasn't you, you don't need to do anything.`),

  passwordReset: (to, name, link) =>
    send(to, "Reset your password", `Hello ${name},\n\nUse this link to choose a new password:\n${link}\n\nThe link expires in 1 hour and works once. If you didn't ask for this, you can ignore this email; your password has not changed.`),

  accountLocked: (to, name, minutes) =>
    send(to, "Sign-in attempts paused on your account", `Hello ${name},\n\nThere were several failed sign-in attempts on your account, so sign-in is paused for ${minutes} minutes.\n\nIf this wasn't you, consider resetting your password. Nobody has signed in.`),

  passwordChanged: (to, name) =>
    send(to, "Your password was changed", `Hello ${name},\n\nYour Secure Food Blog password was just changed and you were signed out everywhere else.\n\nIf this wasn't you, reset your password straight away.`),

  adminNotice: (to, subject, text) => send(to, `[Admin] ${subject}`, text),
};
