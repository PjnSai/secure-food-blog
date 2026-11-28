// The free-tier protections against bots that need no database: which
// User-Agents are refused, the daily budget for signed-out page views, and
// the page cache's key and storage rules. Each test feeds the real function
// (or the real middleware with a stand-in request and response) the inputs a
// bot or a visitor would produce, and checks the exact outcome.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { isBlockedCrawler, SCRAPERS, SEARCH_ENGINES } from "../../utils/crawlers.js";
import { takeAnonymousView, resetAnonymousBudget, secondsToReset, anonymousBudgetStats } from "../../utils/anonymousBudget.js";
import { cacheKey, anonymousPageCache, clearPageCache, pageCacheSize } from "../../middleware/pageCache.js";
import { robotsTxt, blockCrawlers } from "../../middleware/botControl.js";
import { config } from "../../config.js";

const savedLimits = { ...config.limits };
const savedIndexing = config.allowIndexing;
beforeEach(() => { resetAnonymousBudget(); clearPageCache(); });
afterEach(() => { Object.assign(config.limits, savedLimits); config.allowIndexing = savedIndexing; });

const BROWSERS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
];
const LINK_PREVIEWS = ["LinkedInBot/1.0 (compatible; Mozilla/5.0)", "Slackbot-LinkExpanding 1.0", "WhatsApp/2.23.20.0", "facebookexternalhit/1.1", "Twitterbot/1.0"];

// ---------------------------------------------------------------- crawlers

test("BC-01 every listed scraper is refused, whatever its letter case or surrounding text", () => {
  for (const name of SCRAPERS) {
    assert.ok(isBlockedCrawler(name), `${name} alone`);
    assert.ok(isBlockedCrawler(`Mozilla/5.0 (compatible; ${name.toUpperCase()}/2.1; +https://example.test/bot)`), `${name} inside a browser-like string`);
  }
});

test("BC-02 real browsers and link-preview fetchers are never refused", () => {
  for (const ua of [...BROWSERS, ...LINK_PREVIEWS, "curl/8.5.0", "IntegrationTest/1.0"]) {
    assert.equal(isBlockedCrawler(ua), false, ua);
    assert.equal(isBlockedCrawler(ua, { allowIndexing: true }), false, ua);
  }
});

test("BC-03 search engines are refused while indexing is off and allowed when it is on; scrapers never are", () => {
  for (const name of SEARCH_ENGINES) {
    assert.equal(isBlockedCrawler(`${name}/2.0`), true, `${name} refused by default`);
    assert.equal(isBlockedCrawler(`${name}/2.0`, { allowIndexing: true }), false, `${name} allowed when indexing is on`);
  }
  assert.equal(isBlockedCrawler("GPTBot/1.1", { allowIndexing: true }), true, "AI scrapers stay refused even when indexing is on");
});

test("BC-04 a missing User-Agent is not refused, and a huge one is cut before matching", () => {
  for (const ua of [undefined, null, ""]) assert.equal(isBlockedCrawler(ua), false);
  const started = performance.now();
  assert.equal(isBlockedCrawler("GPTBot " + "x".repeat(1_000_000)), true, "the name at the start is still seen");
  assert.equal(isBlockedCrawler("x".repeat(400) + " GPTBot"), false, "a name beyond the first 300 characters is not read");
  assert.ok(performance.now() - started < 200, "matching stays fast for a 1 MB header");
});

function fakeRes() {
  return {
    code: 200, headers: {}, body: undefined,
    status(code) { this.code = code; return this; },
    set(name, value) { this.headers[name] = value; return this; },
    type(value) { this.headers["Content-Type"] = value; return this; },
    send(body) { this.body = body; return this; },
  };
}
const reqFor = (path, userAgent) => ({ path, get: name => (name === "User-Agent" ? userAgent : undefined) });

test("BC-05 the crawler middleware answers a plain 403 to a scraper, and lets robots.txt, security.txt and /healthz through", () => {
  let passed = false;
  const res = fakeRes();
  blockCrawlers(reqFor("/browse", "Mozilla/5.0 (compatible; GPTBot/1.1)"), res, () => { passed = true; });
  assert.equal(passed, false);
  assert.equal(res.code, 403);
  assert.equal(res.headers["Content-Type"], "text/plain");
  assert.match(res.body, /not allowed/);
  for (const path of ["/robots.txt", "/healthz", "/.well-known/security.txt"]) {
    let open = false;
    blockCrawlers(reqFor(path, "GPTBot/1.1"), fakeRes(), () => { open = true; });
    assert.ok(open, `${path} stays readable`);
  }
  let normal = false;
  blockCrawlers(reqFor("/browse", BROWSERS[0]), fakeRes(), () => { normal = true; });
  assert.ok(normal, "a browser is not affected");
});

test("BC-06 robots.txt disallows everything by default, and only the private pages when indexing is allowed", () => {
  config.allowIndexing = false;
  let res = fakeRes();
  robotsTxt({}, res);
  assert.equal(res.body, "User-agent: *\nDisallow: /\n");
  config.allowIndexing = true;
  res = fakeRes();
  robotsTxt({}, res);
  assert.match(res.body, /Disallow: \/admin\n/);
  assert.match(res.body, /Disallow: \/login\n/);
  assert.doesNotMatch(res.body, /Disallow: \/\n/, "the public pages are open");
});

// ------------------------------------------------------------------ budget

const DAY = 24 * 60 * 60_000;
const midnight = 20_000 * DAY; // an arbitrary UTC midnight

test("BC-07 the view budget allows exactly maxViews and then refuses, reporting the first refusal once", () => {
  const args = { maxViews: 3, maxAwakeMinutes: 1440, now: midnight + 60_000 };
  for (let i = 0; i < 3; i++) assert.equal(takeAnonymousView(args).ok, true, `view ${i + 1}`);
  const refused = takeAnonymousView(args);
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "views");
  assert.equal(refused.first, true, "first refusal of the day is flagged");
  assert.equal(takeAnonymousView(args).first, false, "later refusals are not re-reported");
  assert.equal(anonymousBudgetStats().views, 3, "refused views are not counted");
});

test("BC-08 the awake-time budget counts distinct 5-minute slots, not views", () => {
  const args = minute => ({ maxViews: 1000, maxAwakeMinutes: 15, now: midnight + minute * 60_000 }); // 3 slots
  assert.equal(takeAnonymousView(args(1)).ok, true, "slot 0");
  assert.equal(takeAnonymousView(args(3)).ok, true, "same slot again is free");
  assert.equal(takeAnonymousView(args(6)).ok, true, "slot 1");
  assert.equal(takeAnonymousView(args(11)).ok, true, "slot 2");
  const refused = takeAnonymousView(args(16));
  assert.equal(refused.ok, false, "a fourth distinct slot is refused");
  assert.equal(refused.reason, "awake-time");
  assert.equal(takeAnonymousView(args(12)).ok, true, "a slot already counted is still allowed");
  assert.equal(anonymousBudgetStats().awakeMinutes, 15);
});

test("BC-09 the budget starts again at midnight UTC", () => {
  const args = now => ({ maxViews: 1, maxAwakeMinutes: 1440, now });
  assert.equal(takeAnonymousView(args(midnight + 1000)).ok, true);
  assert.equal(takeAnonymousView(args(midnight + DAY - 1000)).ok, false, "same day: refused");
  assert.equal(takeAnonymousView(args(midnight + DAY + 1000)).ok, true, "next day: allowed again");
});

test("BC-10 the wait shown to visitors is the real time to midnight UTC, between 1 second and 24 hours", () => {
  assert.equal(secondsToReset(midnight + DAY - 90_000), 90);
  assert.equal(secondsToReset(midnight), 86_400);
  assert.equal(secondsToReset(midnight + DAY - 1), 1, "never zero");
});

// -------------------------------------------------------------------- cache

const UUID = "123e4567-e89b-42d3-a456-426614174000";
const queryReq = (path, query = {}) => ({ path, query });

test("BC-11 the cache key only uses values the routes accept, so a bot can't create endless variants", () => {
  assert.equal(cacheKey(queryReq("/", { x: "1" })), cacheKey(queryReq("/", { y: "2", utm_source: "z" })), "unknown parameters are ignored");
  assert.equal(cacheKey(queryReq("/browse", { tag: "nonsense", page: "1" })), cacheKey(queryReq("/browse")), "an invalid tag is the same page as no tag");
  assert.equal(cacheKey(queryReq("/browse", { page: "999999" })), cacheKey(queryReq("/browse")), "an out-of-range page is page 1, as the route treats it");
  assert.notEqual(cacheKey(queryReq("/browse", { page: "2" })), cacheKey(queryReq("/browse", { page: "3" })));
  assert.equal(cacheKey(queryReq(`/recipes/${UUID.toUpperCase()}`)), cacheKey(queryReq(`/recipes/${UUID}`)), "ids differing only in letter case share an entry");
  assert.equal(cacheKey(queryReq(`/recipes/${UUID}`, { cpage: "last" })), `/recipes/${UUID}?cpage=last`);
});

test("BC-12 searches, other pages and malformed recipe addresses are never cached", () => {
  assert.equal(cacheKey(queryReq("/browse", { q: "egg" })), null);
  assert.equal(cacheKey(queryReq("/browse", { q: ["a", "b"] })), null);
  for (const path of ["/account", "/login", "/admin", "/feed", "/u/someone", "/recipes/new", `/recipes/${UUID}/edit`, "/recipes/not-a-uuid", "/privacy", "/Browse"]) {
    assert.equal(cacheKey(queryReq(path)), null, path);
  }
});

// Runs a request through the cache middleware. `render` stands in for the
// routes: it sends a page the way res.render does (through res.send).
function visit(middleware, { path = "/", method = "GET", cookie, user, status = 200, query = {}, setCookie = false, locals = { user: null } } = {}) {
  const req = { method, path, query, user, headers: cookie ? { cookie } : {}, get: () => "", ip: "203.0.113.5" };
  const res = Object.assign(fakeRes(), {
    statusCode: status, locals, listeners: [],
    on(event, fn) { this.listeners.push(fn); },
    get(name) { return name === "Set-Cookie" && setCookie ? ["sid=1"] : undefined; },
  });
  Object.defineProperty(res, "code", { get() { return this.statusCode; }, set(v) { this.statusCode = v; } });
  let reachedRoutes = false;
  middleware(req, res, () => { reachedRoutes = true; res.send(`<html>page ${path}</html>`); });
  return { req, res, reachedRoutes };
}

test("BC-13 a page is built once, then served from memory until the cache is emptied", () => {
  config.limits.pageCacheSec = 60;
  const middleware = anonymousPageCache("foodblog.sid");
  assert.equal(visit(middleware).reachedRoutes, true, "first visit builds the page");
  const second = visit(middleware);
  assert.equal(second.reachedRoutes, false, "second visit never reaches the routes (or the database)");
  assert.equal(second.res.headers["X-Page-Cache"], "hit");
  assert.equal(second.res.body, "<html>page /</html>");
  clearPageCache();
  assert.equal(visit(middleware).reachedRoutes, true, "after emptying, the page is built again");
});

test("BC-14 only complete cookie-free signed-out 200 pages are stored", () => {
  config.limits.pageCacheSec = 60;
  const middleware = anonymousPageCache("foodblog.sid");
  visit(middleware, { path: "/browse", status: 404 });
  visit(middleware, { path: "/browse", setCookie: true });
  visit(middleware, { path: "/browse", locals: { user: { id: "u1" } } });
  assert.equal(pageCacheSize(), 0, "an error page, a page that sets a cookie and a signed-in page are not stored");
  visit(middleware, { path: "/browse" });
  assert.equal(pageCacheSize(), 1);
});

test("BC-15 a visitor who sends this site's cookie never gets, and never fills, the shared cache", () => {
  config.limits.pageCacheSec = 60;
  const middleware = anonymousPageCache("foodblog.sid");
  const withCookie = visit(middleware, { cookie: "theme=dark; foodblog.sid=s%3Aabc" });
  assert.equal(withCookie.reachedRoutes, true);
  assert.equal(pageCacheSize(), 0, "their page was not stored");
  visit(middleware);
  assert.equal(visit(middleware, { cookie: "foodblog.sid=anything" }).reachedRoutes, true, "a cached page is not shown to them either");
});

test("BC-16 switching the cache off (0 seconds) disables it, and HEAD requests and searches skip it", () => {
  const middleware = anonymousPageCache("foodblog.sid");
  config.limits.pageCacheSec = 0;
  visit(middleware); visit(middleware);
  assert.equal(pageCacheSize(), 0);
  config.limits.pageCacheSec = 60;
  visit(middleware, { method: "HEAD" });
  visit(middleware, { path: "/browse", query: { q: "egg" } });
  assert.equal(pageCacheSize(), 0);
});

test("BC-17 the cache holds at most pageCacheEntries pages and drops the oldest first", () => {
  config.limits.pageCacheSec = 60;
  config.limits.pageCacheEntries = 3;
  const middleware = anonymousPageCache("foodblog.sid");
  for (let page = 1; page <= 5; page++) visit(middleware, { path: "/browse", query: { page: String(page) } });
  assert.equal(pageCacheSize(), 3);
  assert.equal(visit(middleware, { path: "/browse", query: { page: "1" } }).reachedRoutes, true, "page 1 was dropped");
  assert.equal(visit(middleware, { path: "/browse", query: { page: "5" } }).reachedRoutes, false, "page 5 is still held");
});

test("BC-18 only a successful signed-in change empties the cache: a bot's failed or anonymous POST cannot", () => {
  config.limits.pageCacheSec = 60;
  const middleware = anonymousPageCache("foodblog.sid");
  visit(middleware);
  const finish = post => post.res.listeners.forEach(fn => fn());

  finish(visit(middleware, { method: "POST", path: "/login", user: undefined, status: 200 }));
  finish(visit(middleware, { method: "POST", path: "/recipes", user: { user_id: "u1" }, status: 403 }));
  assert.equal(pageCacheSize(), 1, "anonymous POSTs and rejected POSTs leave the cache alone");

  finish(visit(middleware, { method: "POST", path: "/recipes/x/delete", user: { user_id: "u1" }, status: 303 }));
  assert.equal(pageCacheSize(), 0, "a signed-in person's successful change empties it");
});

test("BC-20 one address cannot use the whole site's budget; others are unaffected", () => {
  resetAnonymousBudget();
  const base = { maxViews: 100, maxAwakeMinutes: 1440, maxPerAddress: 3, now: midnight + 60_000 };
  for (let i = 0; i < 3; i++) assert.equal(takeAnonymousView({ ...base, address: "a" }).ok, true);
  const refused = takeAnonymousView({ ...base, address: "a" });
  assert.equal(refused.ok, false);
  assert.equal(refused.reason, "address");
  assert.equal(refused.first, false, "a single address is never reported as the site budget running out");
  assert.equal(takeAnonymousView({ ...base, address: "b" }).ok, true, "another address still gets in");
  assert.equal(anonymousBudgetStats().views, 4, "refused views are not counted against the site");
});

test("BC-21 the per-address table is capped and resets at midnight", () => {
  resetAnonymousBudget();
  const base = { maxViews: 1e9, maxAwakeMinutes: 1440, maxPerAddress: 5, now: midnight + 60_000 };
  for (let i = 0; i < 20_000; i++) takeAnonymousView({ ...base, address: `ip${i}` });
  assert.equal(takeAnonymousView({ ...base, address: "new" }).ok, false, "table full: new addresses are refused (fail closed)");
  assert.equal(takeAnonymousView({ ...base, address: "ip1" }).ok, true, "known addresses keep their allowance");
  assert.equal(takeAnonymousView({ ...base, address: "new", now: midnight + DAY + 1000 }).ok, true, "next day starts clean");
  resetAnonymousBudget();
});
