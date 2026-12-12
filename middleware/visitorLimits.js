// Browsing allowances in the request pipeline (numbers and counting in
// utils/visitors.js):
//  identifyVisitor - first, before anything that counts: is there a validly
//                    signed session cookie, and was that session seen signed in?
//  previewGate     - before the signed-out page cache: counts a signed-out
//                    visitor's public page (cached or not) and shows the
//                    "free preview used" page when the allowance is gone.
//  afterSession    - after the session is loaded: counts members' pages,
//                    remembers who is signed in, and counts the pages of
//                    signed-out visitors that carry a (form) session.
// The small notice near a limit is put into the page by visitorNotice, which
// also works for pages served from the cache (they hold a marker, not text).
import { ipBucket } from "../utils/rateLimiter.js";
import { isOn } from "../utils/settings.js";
import { audit, alertAdmins } from "../utils/audit.js";
import { config } from "../config.js";
import { outboundRefusal } from "../utils/outboundBudget.js";
import {
  signedSessionId, memberForSession, rememberMember, forgetSession, takePreviewPage, takeOtherPage, takeMemberPage, isNewAccount,
} from "../utils/visitors.js";

export const limitsOff = () => process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test";

// The pages that make up the preview: home, browse and search, a recipe, a
// profile. Every other page a signed-out visitor opens (sign-up, password
// reset, about, privacy, terms, a page that doesn't exist) has its own,
// separate count (previewOtherPagesPerHour/Day), so they stay open after the
// preview without being free to loop over. Sign-in itself is never counted;
// the hard daily data stop per address (utils/visitors.js) covers it.
export const PUBLIC_PAGE = /^\/(?:browse|recipes\/[0-9a-f-]{36}|u\/[^/]+)?$/i;
const isPreviewPage = req => (req.method === "GET" || req.method === "HEAD") && PUBLIC_PAGE.test(req.path);

const SIGN_IN_PAGE = /^\/(?:login(?:\/verify|\/resend)?|logout)$/;
const isOtherPage = req => (req.method === "GET" || req.method === "HEAD")
  && !PUBLIC_PAGE.test(req.path) && !SIGN_IN_PAGE.test(req.path);

export const NOTICE_MARKER = "<!--visitor-notice-->";
const escapeHtml = text => String(text).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

// Private, loopback, carrier and link-local ranges: never a real visitor's
// address on the internet.
export function isInternalAddress(ip) {
  const v = String(ip ?? "").replace(/^::ffff:/i, "");
  const m = v.match(/^(\d+)\.(\d+)\.\d+\.\d+$/);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
      || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || a === 0;
  }
  return /^(?:::1?|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:)/i.test(v);
}

// Every limit counted by address depends on TRUST_PROXY being right. If it
// is too low, the app sees the hosting platform's proxy as the visitor, and
// everyone shares one address's allowance (one person could use up the
// whole site's free preview). Admins are told once a day.
export function checkProxySetting(req, { production = config.isProduction, alert = alertAdmins } = {}) {
  if (!production || !req.get("X-Forwarded-For") || !isInternalAddress(req.ip)) return false;
  if (alert("Visitor addresses look wrong (TRUST_PROXY)",
    `A request arrived through a proxy, but the app sees its address as ${req.ip}, an internal address. Every visitor may be sharing one set of limits. Check Admin > Settings > Network and raise TRUST_PROXY by one on the host (it is ${config.trustProxy}).`)) {
    console.warn(`TRUST_PROXY=${config.trustProxy} looks too low: client address ${req.ip} is internal.`);
  }
  return true;
}

export function identifyVisitor(cookieName) {
  return (req, res, next) => {
    checkProxySetting(req);
    req.visitorSid = signedSessionId(req.get("Cookie"), cookieName);
    req.visitorMember = memberForSession(req.visitorSid);
    // Fill the notice marker in every HTML page this request sends.
    const send = res.send.bind(res);
    res.send = body => {
      if (typeof body === "string" && body.includes(NOTICE_MARKER)) {
        const notice = res.locals.visitorNotice;
        body = body.replace(NOTICE_MARKER, notice ? `<p class="visitor-notice" role="status">${escapeHtml(notice)}</p>` : "");
      }
      return send(body);
    };
    next();
  };
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
function whenText(seconds) {
  const minutes = Math.max(1, Math.ceil(seconds / 60));
  const at = new Date(Date.now() + seconds * 1000).toISOString().slice(11, 16);
  return minutes < 90 ? `in about ${plural(minutes, "minute")} (${at} UTC)` : `in about ${plural(Math.round(minutes / 60), "hour")} (${at} UTC)`;
}

// Addresses and accounts already recorded today as having reached a browsing
// limit (one audit row each, however often they come back, so refusals can't
// fill the audit log; capped for memory).
let reportedDay = -1;
const reported = new Set();
function reportOnce(key) {
  const today = Math.floor(Date.now() / 86_400_000);
  if (today !== reportedDay) { reportedDay = today; reported.clear(); }
  if (reported.has(key) || reported.size >= 5000) return false;
  reported.add(key);
  return true;
}

function previewUsedUp(req, res, result) {
  if (result.window === "day" && reportOnce(ipBucket(req.ip))) {
    audit(req, "preview.day_used", { actorId: null, details: { path: req.path } });
  }
  res.set({ "Retry-After": String(result.retryAfter), "Cache-Control": "no-store" });
  return res.status(429).render("preview-limit.ejs", {
    title: "Free preview used",
    when: whenText(result.retryAfter),
    window: result.window,
    signupsOpen: isOn("signupsOpen"),
  });
}

// The lockdown switch (Admin > Settings): with signed-out browsing off, a
// visitor who is not signed in sees only this page, and sign-in, sign-up and
// the legal pages stay open.
// Too many other pages from one signed-out address: a short page that keeps
// sign-in open.
function otherPagesUsedUp(req, res, result) {
  if (result.window === "day" && reportOnce(`other:${ipBucket(req.ip)}`)) {
    audit(req, "preview.other_pages_used", { actorId: null, details: { path: req.path.slice(0, 100) } });
  }
  res.set({ "Retry-After": String(result.retryAfter), "Cache-Control": "no-store" });
  return res.status(429).render("preview-limit.ejs", {
    title: "Too many pages for now",
    when: whenText(result.retryAfter),
    window: "other",
    signupsOpen: false,
  });
}

function previewClosed(req, res) {
  res.set({ "Retry-After": "3600", "Cache-Control": "no-store" });
  return res.status(503).render("preview-limit.ejs", {
    title: "Sign in to browse",
    when: "",
    window: "closed",
    signupsOpen: isOn("signupsOpen"),
  });
}

function previewNotice(res, result) {
  if (!result.near) return;
  const n = result.nearWindow === "day" ? result.dayLeft : result.hourLeft;
  res.locals.visitorNotice = `Free preview: ${plural(n, "page")} left ${result.nearWindow === "day" ? "today" : "this hour"}. Create a free account or sign in to keep browsing.`;
}

// Signed-out visitors without a valid session cookie (people with one are
// counted in afterSession, once it is known whether they are signed in).
export function previewGate(req, res, next) {
  if (!req.visitorSid && isOtherPage(req) && !limitsOff()) {
    const result = takeOtherPage(ipBucket(req.ip));
    if (!result.ok) return otherPagesUsedUp(req, res, result);
    return next();
  }
  if (req.visitorSid || !isPreviewPage(req)) return next();
  if (!isOn("previewOpen")) return previewClosed(req, res);
  if (limitsOff()) return next();
  const result = takePreviewPage(ipBucket(req.ip));
  if (!result.ok) return previewUsedUp(req, res, result);
  req.previewCounted = true;
  previewNotice(res, result);
  return next();
}

const SIGN_IN = /^\/(?:login(?:\/verify|\/resend)?|logout)$/;

export function afterSession(req, res, next) {
  if (req.user) {
    rememberMember(req.sessionID, req.user);
    if (limitsOff() || (req.method !== "GET" && req.method !== "HEAD")) return next();
    const isNew = isNewAccount(req.user);
    const result = takeMemberPage(req.user.user_id, { isAdmin: req.user.role === "admin", isNew });
    if (!result.ok) {
      if (result.window !== "minute" && reportOnce(`${req.user.user_id}:${result.window}`)) {
        audit(req, "member.page_limit", { details: { window: result.window } });
      }
      res.set({ "Retry-After": String(result.retryAfter), "Cache-Control": "no-store" });
      return res.status(429).render("error.ejs", {
        title: result.window === "minute" ? "Slow down a little" : "Browsing limit reached",
        message: result.window === "minute"
          ? "You've opened a lot of pages in the last minute. Please wait a moment and try again."
          : `You've opened a lot of pages ${result.window === "day" ? "today" : "this hour"}, so browsing is paused for your account to keep this free site fair for everyone. It comes back ${whenText(result.retryAfter)}. Nothing you've saved is lost.${isNew ? " Accounts under a week old have smaller allowances." : ""}`,
      });
    }
    if (result.near) {
      const n = result.nearWindow === "day" ? result.dayLeft : result.hourLeft;
      res.locals.visitorNotice = `You can open ${plural(n, "more page")} ${result.nearWindow === "day" ? "today" : "this hour"}.`;
    }
    return next();
  }
  // Not signed in. A session cookie that was seen signed in before (signed
  // out or timed out since) no longer counts as a member's.
  forgetSession(req.visitorSid);
  if (req.visitorSid && !SIGN_IN.test(req.path) && isPreviewPage(req) && !isOn("previewOpen")) return previewClosed(req, res);
  if (limitsOff()) return next();
  // Near the end of the day's data, only signed-in members get in. A request
  // with a valid but signed-out session was let through the data check
  // (it might have been a member's); now it's known it isn't.
  if (req.visitorSid && !SIGN_IN.test(req.path)
      && outboundRefusal(ipBucket(req.ip), { hasSession: false }) === "signed-out") {
    res.set({ "Retry-After": "3600", "Cache-Control": "no-store" });
    return res.status(503).type("text/plain")
      .send("The site has used most of its free data allowance today, so it is open to signed-in members only until midnight UTC.\n");
  }
  if (req.visitorSid && !req.previewCounted && isPreviewPage(req)) {
    const result = takePreviewPage(ipBucket(req.ip));
    if (!result.ok) return previewUsedUp(req, res, result);
    previewNotice(res, result);
  }
  return next();
}
