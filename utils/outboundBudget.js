// Daily budget for the data the site SENDS (pages, styles, scripts, photos).
//
// Render's free (Hobby) workspace includes 5 GB of outbound data a month.
// Without a payment method, going over it suspends the site for the rest of
// the month. Photos served from the memory cache, cached pages and even
// "too many requests" pages all count, so a bot pulling the same photo over
// and over could use up the month in hours. This module counts every byte
// sent and stops at a daily share of the month, so the worst case is a
// paused day, never a suspended month:
//  - whole site: outMbPerDay (150 MB x 31 days = 4.65 GB, under 5 GB);
//  - one address: after outMbPerAddressDay its photos become a small
//    placeholder (pages still work, so several people sharing one address,
//    like a university or phone network, can carry on reading); at twice
//    that, the address is paused for the day;
//  - signed-out visitors may use outSignedOutPct of the day; the
//    rest is kept for people who are signed in.
// Once a budget is used up, a visitor gets one short plain-text notice a
// minute; any other request that minute has its connection closed without a
// reply, so a flood of refused requests costs (almost) no data either.
//
// The site-wide total is saved in daily_counters ("out_kb") on housekeeping,
// on shutdown and after every 20 MB, and read back after a restart, so a
// restart can't hand out a fresh budget.
import { db } from "../db/pool.js";
import { limit } from "./settings.js";
import { ipBucket } from "./rateLimiter.js";
import { audit, alertAdmins } from "./audit.js";
import { allowance } from "./monthlyPace.js";
import { recordVisitorBytes, newMemberBytesToday, isNewAccount, signedOutAddressStopped } from "./visitors.js";

const MB = 1024 * 1024;
const DAY_MS = 24 * 60 * 60_000;
const HEADER_BYTES = 400;          // rough size of the status line and headers of one reply
const FLUSH_EVERY = 20 * MB;       // save the total after this much unsaved data
const MAX_ADDRESSES = 20_000;      // memory cap for the per-address tables (fail closed when full)
const NOTICE_EVERY_MS = 60_000;    // one explanation per address per minute, then silence

let day = -1;
let siteBytes = 0;                 // sent today, whole site (includes the saved total once loaded)
let unsaved = 0;                   // bytes not yet written to daily_counters
let loaded = false;                // today's saved total read yet?
let perAddress = new Map();        // address -> bytes today
let noticeAt = new Map();          // address -> when it was last told
let reported = false;

function rollOver(now) {
  const today = Math.floor(now / DAY_MS);
  if (today === day) return;
  day = today; siteBytes = 0; unsaved = 0; loaded = false; reported = false;
  perAddress = new Map(); noticeAt = new Map();
}

export const secondsToReset = (now = Date.now()) => Math.max(1, Math.ceil((DAY_MS - (now % DAY_MS)) / 1000));

// Adds bytes sent to `address`. Saves the total when enough is unsaved.
export function recordSent(address, bytes, now = Date.now()) {
  rollOver(now);
  siteBytes += bytes;
  unsaved += bytes;
  if (perAddress.has(address) || perAddress.size < MAX_ADDRESSES) {
    perAddress.set(address, (perAddress.get(address) ?? 0) + bytes);
  }
  if (unsaved >= FLUSH_EVERY) saveOutboundTotal().catch(() => {});
}

// Why a request must be refused, or null. `hasSession`: the request carries
// a validly signed session cookie, so the members' share may be open to it.
//
// Stages of the day's allowance (the daily share plus any carried over):
//   outSignedOutPct (40%): signed-out visitors are refused;
//   budgetMembersPct (90%): "admins" - requests with a session go on, and
//     only admins get past the gate after the session loads (index.js);
//   outNewMembersPct (20%) of the day's data goes to all new accounts together;
//     after that new accounts (not established members) are refused;
//   100%: everyone is refused until midnight UTC.
export function outboundRefusal(address, { hasSession = false, isNewMember = false, now = Date.now() } = {}) {
  rollOver(now);
  const site = allowance("out", now) * 1024;
  if (siteBytes >= site) return "site";
  if (siteBytes >= site * limit("budgetMembersPct") / 100) return hasSession ? "admins" : "signed-out";
  if (!hasSession && siteBytes >= site * limit("outSignedOutPct") / 100) return "signed-out";
  // All accounts under a week old share a slice of the day (outNewMembersPct).
  if (isNewMember && newMemberBytesToday(now) >= site * limit("outNewMembersPct") / 100) return "new-members";
  const used = perAddress.get(address);
  if (used === undefined && perAddress.size >= MAX_ADDRESSES) return "address";
  if ((used ?? 0) >= 2 * limit("outMbPerAddressDay") * MB) return "address";
  return null;
}

// True once an address has used its daily share: its photos are then served
// as the small placeholder (photos are most of the data), pages still work.
export function photosOverShare(address, now = Date.now()) {
  rollOver(now);
  return (perAddress.get(address) ?? 0) >= limit("outMbPerAddressDay") * MB;
}

// True the first time today a site-wide budget is reached (so it is reported once).
export function firstSiteRefusal() {
  if (reported) return false;
  reported = true;
  return true;
}

// Should this refused address get the short notice (true) or a closed connection (false)?
export function shouldExplain(address, now = Date.now()) {
  const last = noticeAt.get(address) ?? 0;
  if (now - last < NOTICE_EVERY_MS) return false;
  if (!noticeAt.has(address) && noticeAt.size >= MAX_ADDRESSES) return false;
  noticeAt.set(address, now);
  return true;
}

// Reads today's saved total (once a day, on a request that uses the database anyway).
export async function loadOutboundTotal(now = Date.now()) {
  rollOver(now);
  if (loaded) return;
  loaded = true;
  try {
    const { rows } = await db.query(
      "SELECT count FROM daily_counters WHERE day = (NOW() AT TIME ZONE 'UTC')::date AND name = 'out_kb'");
    siteBytes += (rows[0]?.count ?? 0) * 1024;
  } catch {
    loaded = false; // try again on a later request
  }
}

// Writes the unsaved part of today's total. Called by housekeeping, on
// shutdown and after FLUSH_EVERY bytes.
let saving = null;
export async function saveOutboundTotal() {
  if (saving || unsaved < 1024) return saving;
  const kb = Math.floor(unsaved / 1024);
  unsaved -= kb * 1024;
  saving = db.query(
    `INSERT INTO daily_counters (day, name, count) VALUES ((NOW() AT TIME ZONE 'UTC')::date, 'out_kb', $1)
     ON CONFLICT (day, name) DO UPDATE SET count = daily_counters.count + EXCLUDED.count`, [kb],
  ).catch(err => { unsaved += kb * 1024; throw err; })
    .finally(() => { saving = null; });
  return saving;
}

export const outboundStats = (now = Date.now()) => { rollOver(now); return { mbToday: siteBytes / MB, unsavedMb: unsaved / MB }; };

// True once the day has passed the admins-only stage.
export function outboundMembersStage(now = Date.now()) {
  rollOver(now);
  return siteBytes >= allowance("out", now) * 1024 * limit("budgetMembersPct") / 100;
}

// Emails the admins (once a day) when the day's data passes budgetWarnPct.
let warnedDay = -1;
function warnIfHigh(now) {
  if (warnedDay === day) return;
  const site = allowance("out", now) * 1024;
  if (siteBytes < site * limit("budgetWarnPct") / 100) return;
  warnedDay = day;
  alertAdmins("Data allowance running low today",
    `The site has sent ${Math.round(siteBytes / MB)} MB of today's ${Math.round(site / MB)} MB. Signed-out visitors stop at ${limit("outSignedOutPct")}%, members at ${limit("budgetMembersPct")}%, and admins can carry on until 100%. It resets at midnight UTC.`);
}

const SIGN_IN = /^\/login(?:\/verify|\/resend)?$/;

// Express middleware: counts what every reply sends, and refuses requests
// once a budget is used up. /healthz is always answered (the host needs it).
export function outboundBudget(cookieName) {
  return (req, res, next) => {
    if (req.path === "/healthz") return next();
    const address = ipBucket(req.ip);
    // Count every reply, including refusals and error pages.
    let bytes = HEADER_BYTES;
    const { write, end } = res;
    res.write = function (chunk, encoding, cb) {
      if (chunk) bytes += Buffer.byteLength(chunk, typeof encoding === "string" ? encoding : undefined);
      return write.call(this, chunk, encoding, cb);
    };
    res.end = function (chunk, encoding, cb) {
      if (chunk && typeof chunk !== "function") bytes += Buffer.byteLength(chunk, typeof encoding === "string" ? encoding : undefined);
      return end.call(this, chunk, encoding, cb);
    };
    res.on("finish", () => {
      const sent = req.method === "HEAD" ? HEADER_BYTES : bytes;
      recordSent(address, sent);
      // Also per member (by account) or per signed-out address (utils/visitors.js).
      recordVisitorBytes({
        userId: req.user?.user_id ?? req.visitorMember?.userId ?? null, address, bytes: sent,
        isNew: req.user ? isNewAccount(req.user) : Boolean(req.visitorMember?.isNew),
      });
    });

    if (process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test") return next();
    // Only a session cookie with a valid signature counts (a made-up cookie
    // is no cookie). A valid session that isn't known to be signed in is let
    // through here and checked again once the session is loaded
    // (middleware/visitorLimits.js afterSession).
    const hasSession = req.visitorSid !== undefined
      ? Boolean(req.visitorSid)
      : String(req.get("Cookie") ?? "").includes(`${cookieName}=`);
    warnIfHigh(Date.now());
    // A signed-out address past its hard daily stop gets nothing, sign-in
    // included: everything it is sent counts (utils/visitors.js).
    const reason = !hasSession && signedOutAddressStopped(address)
      ? "address"
      : outboundRefusal(address, { hasSession, isNewMember: Boolean(req.visitorMember?.isNew) });
    // Past the members' stage, requests with a session go on to the
    // admins-only gate (index.js), which lets only admins through.
    if (reason === "admins") { req.budgetStage = "admins"; return next(); }
    // Sign-in always stays open while any share is left, so an admin can get in.
    if (reason === "signed-out" && SIGN_IN.test(req.path)) {
      if (outboundMembersStage()) req.budgetStage = "admins";
      return next();
    }
    // A new account that has been refused can still sign out.
    if (reason === "new-members" && SIGN_IN.test(req.path)) return next();
    if (!reason) return next();
    if (reason === "new-members") {
      alertAdmins("New accounts used their share of today's data",
        "All accounts under a week old together have used their share of today's free data, so new accounts rest until midnight UTC. Established members and admins are not affected. If you did not expect this many new accounts, look at Admin > Members for sign-ups from throwaway addresses and consider pausing sign-ups.");
    }
    if (reason !== "address" && reason !== "new-members" && firstSiteRefusal()) {
      Promise.resolve(audit(req, "bandwidth.budget_reached", { actorId: null, flagged: true, details: { reason } })).catch(() => {});
    }
    if (!shouldExplain(address)) return req.socket.destroy();
    const hours = Math.max(1, Math.round(secondsToReset() / 3600));
    const message = reason === "address"
      ? `This connection has used its share of the site for today. It returns at midnight UTC (about ${hours} h).`
      : reason === "signed-out"
        ? `The site has used most of its free data allowance today, so it is open to signed-in members only until midnight UTC (about ${hours} h).`
        : reason === "new-members"
          ? `New accounts have used their share of the site's free data for today, so they rest until midnight UTC (about ${hours} h). Accounts more than a week old are not affected. Nothing you saved is lost.`
        : `The site has used its free data allowance for today. It returns at midnight UTC (about ${hours} h). Nothing you saved is lost.`;
    return res.status(reason === "address" ? 429 : 503)
      .set({ "Retry-After": String(secondsToReset()), "Cache-Control": "no-store" })
      .type("text/plain").send(`${message}\n`);
  };
}

// For tests. { restart: true } behaves like a fresh process (today's saved
// total not read yet).
export function resetOutboundBudget({ restart = false } = {}) {
  day = -1;
  rollOver(Date.now());
  loaded = !restart;
}
