import express from "express";
import session from "express-session";
import pgSession from "connect-pg-simple";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { config } from "./config.js";
import { db } from "./db/pool.js";
import { securityHeaders } from "./middleware/securityHeaders.js";
import { limits, ipBucket } from "./middleware/rateLimit.js";
import { loadUser, ABSOLUTE_TIMEOUT_MS } from "./middleware/auth.js";
import { exposeCsrfToken, verifyOrigin, verifyCsrfToken } from "./middleware/csrf.js";
import { isStoredImageName, EXTENSIONS } from "./utils/images.js";
import { refreshSettingsIfStale, isOn } from "./utils/settings.js";
import { flash } from "./utils/flash.js";
import { runMaintenanceIfDue } from "./utils/maintenance.js";
import { cacheGet, cachePut, budgetRefusal, recordRead, secondsToReset, PLACEHOLDER_SVG } from "./utils/imageCache.js";
import { audit, alertAdmins } from "./utils/audit.js";
import { TERMS_VERSION } from "./utils/legal.js";
import { MIN_PASSWORD_LENGTH } from "./utils/passwords.js";
import { TEXT_LIMITS } from "./utils/validation.js";
import { blockCrawlers, robotsTxt, anonymousCeiling } from "./middleware/botControl.js";
import { anonymousPageCache } from "./middleware/pageCache.js";
import { identifyVisitor, previewGate, afterSession, limitsOff } from "./middleware/visitorLimits.js";
import { takePhoto, visitorDataUsedUp } from "./utils/visitors.js";
import { outboundBudget, photosOverShare } from "./utils/outboundBudget.js";
import { originCheck } from "./middleware/originCheck.js";
import { dbAwakeRefused, firstAwakeRefusal, awakeMinutesToday, secondsToReset as awakeReset } from "./utils/dbAwake.js";
import { allowance } from "./utils/monthlyPace.js";
import { loadQuotaState, saveQuotaState } from "./utils/quotaState.js";
import { limit } from "./utils/settings.js";
import { emailProviderNotice } from "./utils/mailer.js";
import authRoutes from "./routes/auth.js";
import recipeRoutes from "./routes/recipes.js";
import userRoutes from "./routes/users.js";
import accountRoutes from "./routes/account.js";
import activityRoutes from "./routes/activity.js";
import adminRoutes from "./routes/admin.js";
import cspRoutes from "./routes/csp.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();

// Only trust X-Forwarded-* headers when actually behind a reverse proxy,
// otherwise anyone could fake their IP address to dodge rate limits.
// __Host- cookie prefix (production, HTTPS): see the session setup below.
const cookieName = config.isProduction ? "__Host-foodblog" : "foodblog.sid";
app.set("trust proxy", config.trustProxy || false);
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));
app.disable("x-powered-by");
// Defaults so templates also render on early errors (before the session loads).
Object.assign(app.locals, { user: null, flash: null, csrfToken: "", signupStamp: "", signupsOpen: true, minPassword: MIN_PASSWORD_LENGTH, emailProvider: emailProviderNotice(config.mail.provider), textLimits: TEXT_LIMITS });
app.locals.formatDate = value =>
  value ? new Date(value).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }) : "";
app.locals.formatDateTime = value =>
  value ? new Date(value).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" }) : "";

// Behind Cloudflare (ORIGIN_SECRET set), only requests that came through it
// are served, so nobody can skip it or fake their address.
app.use(originCheck(config.originSecret));

// In production every request must use HTTPS. Plain-HTTP requests are sent
// to the configured https:// address (never one built from the Host
// header, which an attacker controls). The health check is answered first,
// because hosting platforms call it over their internal network.
app.use((req, res, next) => {
  if (!config.isProduction || req.secure || req.path === "/healthz") return next();
  return res.redirect(308, config.baseUrl + req.originalUrl);
});

// Who is visiting: a validly signed session cookie, and whether that session
// was seen signed in (no database; middleware/visitorLimits.js).
app.use(identifyVisitor(cookieName));

// Every byte sent counts against the host's free monthly data allowance
// (Render Hobby: 5 GB; going over suspends the site for the month). This
// counts all of it and pauses the site for the day before that can happen
// (utils/outboundBudget.js).
app.use(outboundBudget(cookieName));

// Free database time (Neon: 100 compute-hours a month). Once today's share
// is used, anything that would wake the database gets a calm page instead;
// cached pages, styles and cached photos still work (utils/dbAwake.js).
const quotaChecksOff = () => process.env.RATE_LIMIT === "off" && process.env.NODE_ENV === "test";
// Stages as for data (utils/outboundBudget.js): past budgetMembersPct of the
// day's database time only admins get past the gate below; at 100% everyone
// gets the "back at midnight" page.
let awakeWarnedOn = "";
function dbAwakeGate(req, res, next) {
  if (quotaChecksOff() || req.path === "/healthz") return next();
  const max = allowance("awake");
  const today = new Date().toISOString().slice(0, 10);
  if (awakeWarnedOn !== today && awakeMinutesToday() >= max * limit("budgetWarnPct") / 100) {
    awakeWarnedOn = today;
    alertAdmins("Database time running low today",
      `The database has been awake ${Math.round(awakeMinutesToday() / 60 * 10) / 10} hours of today's ${Math.round(max / 60 * 10) / 10}. Members stop at ${limit("budgetMembersPct")}%, and admins can carry on until 100%. It resets at midnight UTC.`);
  }
  if (!dbAwakeRefused(max)) {
    if (dbAwakeRefused(max * limit("budgetMembersPct") / 100)) req.budgetStage = "admins";
    return next();
  }
  if (firstAwakeRefusal()) console.warn("Database time for today used up; pausing pages that need it until midnight UTC.");
  const hours = Math.max(1, Math.round(awakeReset() / 3600));
  res.set({ "Retry-After": String(awakeReset()), "Cache-Control": "no-store" });
  return res.status(503).render("error.ejs", {
    title: "Back at midnight",
    message: `This free site has used its database time for today, so it's resting until midnight UTC (about ${hours} ${hours === 1 ? "hour" : "hours"}). Nothing you've saved is lost.`,
  });
}

app.use(securityHeaders);
// Crawlers that name themselves (AI and SEO scrapers, and search engines while
// indexing is off) get a plain 403 before any other work, including the
// database. robots.txt, security.txt and /healthz stay readable.
app.use(blockCrawlers);
// Static files are cheap but not free: a generous separate per-address cap
// (plain 429, no page render) stops one client hammering them.
app.use(limits.assets);
app.get("/robots.txt", robotsTxt);

// Uploaded photos live in the database (table "images"). Only server-made
// names are looked up, and the stored type must be one of the four allowed
// image types, so nothing else can be served from here. Even if a file
// somehow contained HTML or script, the browser is told to treat it as an
// inert, sandboxed resource. Names are random and never reused, so the name
// is a perfect ETag: a browser that already has the image gets a 304 without
// any database query.
//
// Free-tier protection (every photo read from the database counts against
// its monthly transfer): recently viewed photos come from a small memory
// cache; reads from the database have a daily byte budget for the whole
// site and for each address (utils/imageCache.js). Over budget, a small
// placeholder is shown until midnight UTC.
//
// /uploads/t/<name> is the photo's small card thumbnail (about 10 KB), or
// the photo itself for one saved without a thumbnail.
const servePhoto = thumb => async (req, res) => {
  const { name } = req.params;
  const notFound = () => res.status(404).type("text/plain").send("Not found");
  if (!isStoredImageName(name)) return notFound();
  const key = thumb ? `t/${name}` : name;
  const etag = `"${key}"`;
  res.set({
    "Content-Security-Policy": "default-src 'none'; img-src 'self'; sandbox",
    "X-Content-Type-Options": "nosniff",
  });
  const sent = (req.get("If-None-Match") ?? "").split(",").map(v => v.trim().replace(/^W\//, ""));
  if (sent.includes(etag)) return res.set({ ETag: etag, "Cache-Control": "public, max-age=604800" }).status(304).end();

  const send = photo => res.set({ ETag: etag, "Cache-Control": "public, max-age=604800" }).type(photo.type).send(photo.data);
  const address = ipBucket(req.ip);
  // Photos per hour and data per day, per member (by account) or per
  // signed-out address (utils/visitors.js). Admins are not limited here.
  const member = req.visitorMember;
  const visitor = { userId: member?.userId ?? null, address, isNew: Boolean(member?.isNew) };
  // Lockdown (Admin > Settings): photos are for signed-in members only.
  if (!member && !isOn("previewOpen")) {
    res.set({ "Cache-Control": "no-store", "Retry-After": "3600" });
    return res.status(503).type("image/svg+xml").send(PLACEHOLDER_SVG);
  }
  if (!limitsOff() && !member?.isAdmin && !takePhoto(visitor)) {
    res.set({ "Cache-Control": "no-store", "Retry-After": "3600" });
    return res.status(429).type("image/svg+xml").send(PLACEHOLDER_SVG);
  }
  if (!quotaChecksOff() && (photosOverShare(address) || (!member?.isAdmin && visitorDataUsedUp(visitor)))) {
    res.set({ "Cache-Control": "no-store", "Retry-After": String(secondsToReset()) });
    return res.type("image/svg+xml").send(PLACEHOLDER_SVG);
  }
  const cached = cacheGet(key);
  if (cached) return send(cached);

  const refusal = (!quotaChecksOff() && dbAwakeRefused(allowance("awake"))) ? "awake" : await budgetRefusal(address);
  if (refusal) {
    res.set({ "Cache-Control": "no-store", "Retry-After": String(secondsToReset()) });
    return res.type("image/svg+xml").send(PLACEHOLDER_SVG);
  }
  const { rows } = thumb
    ? await db.query(
      "SELECT content_type, data FROM images WHERE thumb_of = $1 OR (name = $1 AND thumb_of IS NULL) ORDER BY (thumb_of IS NULL) LIMIT 1", [name])
    : await db.query("SELECT content_type, data FROM images WHERE name = $1", [name]);
  if (!rows.length || !Object.hasOwn(EXTENSIONS, rows[0].content_type)) return notFound();
  const photo = { type: rows[0].content_type, data: rows[0].data };
  if (await recordRead(address, photo.data.length)) {
    audit(req, "photos.budget_reached", { actorId: null, flagged: true, details: { mbPerDay: config.limits.photoDbMbPerDay } });
  }
  cachePut(key, photo.type, photo.data);
  return send(photo);
};
app.get("/uploads/t/:name", limits.photos, servePhoto(true));
app.get("/uploads/:name", limits.photos, servePhoto(false));

app.use(express.static(path.join(__dirname, "public"), {
  dotfiles: "ignore",
  index: false,
  redirect: false,
  maxAge: config.isProduction ? "1d" : 0,
}));

// Health check for hosting platforms. Reveals nothing but "ok". It runs
// before the rate limiter (platforms call it often from internal
// addresses), so the database check is reused (healthCheckCacheSec):
// flooding /healthz can't turn into a flood of database queries. When no
// real visitor has been seen for 5 minutes it doesn't touch the database at
// all, so the platform's own checks never keep a free database awake.
let lastVisitAt = 0;
const QUIET_MS = 5 * 60_000;
let health = { ok: false, checkedAt: 0, pending: null };
async function databaseIsUp() {
  if (Date.now() - health.checkedAt < config.limits.healthCheckCacheSec * 1000) return health.ok;
  health.pending ??= db.query("SELECT 1").then(() => true, () => false).then(ok => {
    health = { ok, checkedAt: Date.now(), pending: null };
    return ok;
  });
  return health.pending;
}
app.get("/healthz", async (req, res) => {
  res.set("Cache-Control", "no-store").type("text/plain");
  if (Date.now() - lastVisitAt > QUIET_MS) return res.send("ok");
  if (await databaseIsUp()) return res.send("ok");
  return res.status(503).send("unavailable");
});

// security.txt (RFC 9116): tells security researchers how to report a
// vulnerability responsibly. Only served when a contact address is set.
app.get("/.well-known/security.txt", (req, res) => {
  const contact = process.env.SECURITY_CONTACT || config.mail.from;
  if (!contact) return res.status(404).type("text/plain").send("Not found");
  const expires = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
  res.type("text/plain").send(
    `Contact: mailto:${contact.replace(/^.*<|>.*$/g, "")}\nExpires: ${expires}\nPreferred-Languages: en\nCanonical: ${config.baseUrl}/.well-known/security.txt\n`,
  );
});

// Signed-out visitors' public pages come from a memory cache when possible.
// This sits BEFORE the visit tracking, settings refresh and session, so a
// cached page never touches the database or counts as a visit that keeps
// /healthz checking it (middleware/pageCache.js).
// Signed-out visitors' free preview is counted first, so cached pages count too.
app.use(previewGate);
app.use(anonymousPageCache(cookieName));
app.use(dbAwakeGate);

// Housekeeping and settings are driven by real visits, not timers, so an
// idle free database can scale to zero (see utils/settings.js and
// utils/maintenance.js).
app.use(async (req, res, next) => {
  lastVisitAt = Date.now();
  runMaintenanceIfDue();
  await refreshSettingsIfStale();
  await loadQuotaState(); // once a day / after a restart: today's totals and saved rate limits
  // Pages hide their "Sign up" links, and the sign-up page shows a notice
  // instead of the form, while an admin has sign-ups switched off.
  res.locals.signupsOpen = isOn("signupsOpen");
  next();
});

app.use(limits.global);

// CSP violation reports. Placed before the session and CSRF layers on
// purpose: browsers send these without cookies or a CSRF token, so this
// route must not depend on either (see routes/csp.js for how it is kept safe).
app.use(cspRoutes);

// Small body limits: forms here are short text. Uploads use multer limits.
app.use(express.urlencoded({ extended: false, limit: `${config.limits.formKb}kb`, parameterLimit: 300 }));

// __Host- cookie prefix (production, HTTPS): the browser only accepts the
// cookie if it is Secure, has no Domain and Path=/, so a subdomain cannot
// overwrite it.
app.set("sessionCookieName", cookieName);
// Same attributes as the cookie itself; browsers ignore a clear that differs.
app.set("sessionCookieClear", { path: "/", httpOnly: true, secure: config.isProduction, sameSite: "lax" });

const PgStore = pgSession(session);
app.use(session({
  // Expired sessions are removed by housekeeping (utils/maintenance.js), not
  // by the store's own timer, which would wake an idle database.
  store: new PgStore({ pool: db, tableName: "session", createTableIfMissing: false, pruneSessionInterval: false }),
  name: cookieName,
  secret: config.sessionSecret,
  resave: false,
  saveUninitialized: false,   // no session (or cookie) until there is something to store
  cookie: {
    httpOnly: true,           // JavaScript cannot read the cookie (XSS cannot steal it)
    secure: config.isProduction, // HTTPS only in production
    // Lax: not sent with forms/requests posted from other sites (CSRF), but
    // still sent when someone follows a normal link to a recipe, so people
    // aren't shown as signed out when arriving from an email or another site.
    sameSite: "lax",
    maxAge: ABSOLUTE_TIMEOUT_MS,
    path: "/",
  },
}));

app.use(loadUser);
app.use(flash);
app.use(exposeCsrfToken);

// Admins-only stage: once most of the day's data or database time is used,
// only admins can carry on (so they can see what happened and act). Signing
// in and out stay open, so an admin can always get in.
const ALWAYS_OPEN = /^\/(?:login(?:\/verify|\/resend)?|logout)$/;
app.use((req, res, next) => {
  if (req.budgetStage !== "admins" || req.user?.role === "admin" || ALWAYS_OPEN.test(req.path)) return next();
  const seconds = awakeReset();
  const hours = Math.max(1, Math.round(seconds / 3600));
  res.set({ "Retry-After": String(seconds), "Cache-Control": "no-store" });
  return res.status(503).render("error.ejs", {
    title: "Resting until midnight",
    message: `This free site has nearly used its allowance for today, so it's resting until midnight UTC (about ${hours} ${hours === 1 ? "hour" : "hours"}). Nothing you've saved is lost.`,
  });
});

// Members' page allowances, and signed-out visitors who carry a form session
// (middleware/visitorLimits.js).
app.use(afterSession);

// Signed-out page views that need the database have a daily budget
// (middleware/botControl.js). Placed after loadUser so members are never counted.
app.use(anonymousCeiling);

// CSRF layer 2: reject cross-site state-changing requests early, before any
// body parsing or file handling.
app.use(verifyOrigin);

// Multipart (file upload) forms are only accepted on the recipe routes,
// which check the CSRF token themselves after parsing the form. Anything
// else that is multipart is refused, so no route can skip the check by
// accident. Every other POST is checked here.
const MULTIPART_ROUTES = [/^\/recipes$/, /^\/recipes\/[0-9a-f-]{36}\/edit$/];
app.use((req, res, next) => {
  if (req.is("multipart/form-data")) {
    if (req.method === "POST" && MULTIPART_ROUTES.some(re => re.test(req.path))) return next();
    return res.status(415).render("error.ejs", { title: "Not supported", message: "This form type is not accepted here." });
  }
  return verifyCsrfToken(req, res, next);
});

app.use(authRoutes);
app.use(recipeRoutes);
app.use(userRoutes);
app.use("/account", accountRoutes);
app.use(activityRoutes);
app.use("/admin", adminRoutes);

app.get("/about", (req, res) => res.render("about.ejs"));
// Privacy notice. The retention figures come from the live configuration, so
// the page can't drift from what the app really does.
app.get("/privacy", (req, res) => res.render("privacy.ejs", {
  operator: config.operator,
  contact: config.contactEmail,
  version: TERMS_VERSION,
  auditDays: config.limits.auditKeepDays,
  auditFlaggedDays: config.limits.auditKeepFlaggedDays,
  unconfirmedDays: config.limits.unconfirmedDays,
}));
app.get("/terms", (req, res) => res.render("terms.ejs", {
  operator: config.operator, contact: config.contactEmail, version: TERMS_VERSION,
}));

app.use((req, res) => {
  res.status(404).render("error.ejs", { title: "Page not found", message: "We couldn't find that page." });
});

// Errors: details go to the server log, users only see a generic message
// unless the error was created specifically to be shown (err.expose).
export function errorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);
  // A link with broken %-encoding (/recipes/%E0%A4) can't be read: a plain
  // 400, not logged, so a script can't fill the log with these.
  if (err instanceof URIError) {
    return res.status(400).render("error.ejs", { title: "Link not valid", message: "That link isn't valid. Check it and try again." });
  }
  if (err.type === "entity.too.large") {
    return res.status(413).render("error.ejs", { title: "Too large", message: "That form was too large." });
  }
  // Database unreachable, suspended (free quota used up) or out of
  // connections: a calm "back soon" page instead of a generic error.
  if (isDatabaseDown(err)) {
    console.error(`Database unavailable on ${req.method} ${req.path}:`, err.code ?? "", err.message);
    res.set("Retry-After", "60");
    if (req.method !== "GET") {
      // Reloading a form's answer page would send the form again (or show a
      // 404), so nothing reloads by itself here; the browser's Back button
      // keeps what was typed.
      return res.status(503).render("error.ejs", {
        title: "Back soon",
        message: "The site is waking up and couldn't save that just now, so nothing was changed. Go back (your text is still there) and send it again in a minute.",
      });
    }
    return res.status(503).render("error.ejs", {
      title: "Back soon",
      message: "The site is waking up or having a short break. Nothing you've saved is lost.",
      autoRetry: 20,
    });
  }
  if (err.retryAfter) res.set("Retry-After", String(err.retryAfter));
  // Expected refusals (a limit, a lock-out, "busy") were made on purpose and
  // shown to the person; they aren't logged as errors, so a flood of them
  // can't fill the server log. Anything unexpected is logged in full.
  const expected = err.expose && (err.status ?? 400) < 500 || err.retryAfter;
  if (!expected) console.error(`Error on ${req.method} ${req.path}:`, err);
  return res.status(err.expose ? (err.status ?? 400) : 500).render("error.ejs", {
    title: "Something went wrong",
    message: err.expose ? err.message : "Sorry, something went wrong on our side. Please try again.",
  });
}
app.use(errorHandler);

// Connection-level and "server not available" errors from PostgreSQL / pg.
const DB_DOWN_CODES = new Set(["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN",
  "57P01", "57P02", "57P03", "53300", "08000", "08001", "08003", "08004", "08006"]);
export function isDatabaseDown(err) {
  if (!err) return false;
  if (DB_DOWN_CODES.has(err.code)) return true;
  return /Connection terminated|timeout exceeded when trying to connect|exceeded the compute time quota|data transfer quota/i.test(err.message ?? "");
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (config.isProduction && !config.trustProxy) {
    console.warn("Warning: TRUST_PROXY is 0. Behind a hosting platform's proxy, secure cookies and client IPs need TRUST_PROXY=1.");
  }
  const server = app.listen(config.port, () => console.log(`Secure Food Blog running at ${config.baseUrl}`));
  // Start waking the database straight away, alongside the host starting the
  // app, so the first visitor isn't also the one who waits for the database.
  db.query("SELECT 1").then(() => console.log("Database ready."), err => console.error("Database not reachable yet:", err.code ?? err.message));
  server.headersTimeout = config.limits.headersTimeoutSec * 1000; // slow-request (Slowloris) protection
  server.requestTimeout = config.limits.requestTimeoutSec * 1000;

  // Shut down cleanly (finish requests, close database connections) when
  // the host stops or restarts the app.
  const shutdown = signal => {
    console.log(`${signal} received, shutting down.`);
    // Save today's budgets and long-window rate limits first, so the restart
    // (or the free host waking the app later) carries on where it stopped.
    server.close(() => saveQuotaState().catch(() => {}).finally(() => db.end().finally(() => process.exit(0))));
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
  // An unexpected error leaves the app in an unknown state: log it and exit
  // so the host restarts a clean process (fail safe).
  process.on("unhandledRejection", err => { console.error("Unhandled rejection:", err); shutdown("unhandledRejection"); });
  process.on("uncaughtException", err => { console.error("Uncaught exception:", err); shutdown("uncaughtException"); });
}

export default app;
