// Step-up check: some actions on the Account and admin pages need the
// person's password again, so an unattended signed-in browser (or a stolen
// session) can't be used to change security settings.
//
// Wrong passwords are counted per account. After stepUpMaxWrong wrong
// guesses in 15 minutes (utils/limitConfig.js), these forms refuse every
// attempt (even a correct one) until the window ends, so a stolen session
// can't be used to guess the password. Only wrong guesses count, so normal
// use never hits the limit.
import { config } from "../config.js";
import { verifyPassword } from "./passwords.js";
import { RateLimiter } from "./rateLimiter.js";
import { audit } from "./audit.js";

export const STEP_UP_MAX_WRONG = config.limits.stepUpMaxWrong;
const wrongGuesses = new RateLimiter({ windowMs: 15 * 60_000, max: STEP_UP_MAX_WRONG, id: "step-up-wrong" });

// A correct password followed by a wrong second factor (for example when
// turning two-factor off) is also a wrong guess: count it, so a stolen
// session cannot guess authenticator codes without limit.
export async function countWrongFactor(req) {
  const key = req.user.user_id;
  wrongGuesses.hit(key);
  if (wrongGuesses.isBlocked(key)) await audit(req, "step_up.blocked", { actorId: key, flagged: true });
}

export async function confirmCurrentPassword(req) {
  const key = req.user.user_id;
  if (wrongGuesses.isBlocked(key)) {
    const err = new Error("Too many wrong passwords. Please wait 15 minutes and try again.");
    err.expose = true;
    err.status = 429;
    throw err;
  }
  const password = typeof req.body.currentPassword === "string" ? req.body.currentPassword : "";
  const ok = Boolean(password) && password.length <= 128 && await verifyPassword(password, req.user.password_hash, config.pepper);
  if (!ok) {
    wrongGuesses.hit(key);
    // Logged once: after this, attempts are refused before being counted.
    if (wrongGuesses.isBlocked(key)) await audit(req, "step_up.blocked", { actorId: key, flagged: true });
  }
  return ok;
}
