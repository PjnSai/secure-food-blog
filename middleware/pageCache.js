// Memory cache for the public pages signed-out visitors see (home, browse,
// one recipe). A cached page is served without touching the database, and
// without waking it, so crawlers and repeat visitors can't use up the free
// database's compute hours.
//
// What is cached: only GET requests that carry no cookie from this site, so
// the page is identical for everyone (no name, no flash message, no form
// token). Searches are never cached. The cache key is built from validated
// values only, so a bot can't fill memory with endless ?x=1, ?x=2 variants.
// Only complete 200 pages that set no cookie are stored.
//
// Freshness: entries expire after pageCacheSec, and the whole cache is
// emptied whenever a signed-in person successfully changes something (a
// recipe, a comment, a moderation action), so a hidden or deleted recipe
// stops being served at once. Only signed-in requests can empty it, so
// bots can't use it to defeat the cache.
import { limits } from "./rateLimit.js";
import { limit } from "../utils/settings.js";
import { ALLOWED_TAGS, pageNumber, isUuid } from "../utils/validation.js";

const MAX_PAGE_BYTES = 200 * 1024;
const store = new Map(); // key -> { body, expires }; insertion order = age

export const clearPageCache = () => store.clear();
export const pageCacheSize = () => store.size;

// The page a request is for, reduced to values the routes would also accept.
export function cacheKey(req) {
  const { path, query } = req;
  if (path === "/") return "/";
  if (path === "/browse") {
    if (query.q) return null; // searches have their own limits and are never cached
    const tag = Object.hasOwn(ALLOWED_TAGS, query.tag ?? "") ? query.tag : "";
    return `/browse?tag=${tag}&page=${pageNumber(query.page, limit("maxBrowsePage"))}`;
  }
  const recipe = /^\/recipes\/([0-9a-f-]{36})$/i.exec(path);
  if (recipe && isUuid(recipe[1])) {
    const cpage = query.cpage === "last" ? "last" : pageNumber(query.cpage);
    return `/recipes/${recipe[1].toLowerCase()}?cpage=${cpage}`;
  }
  return null;
}

function put(key, body, ttlMs) {
  store.delete(key);
  store.set(key, { body, expires: Date.now() + ttlMs });
  const maxEntries = limit("pageCacheEntries");
  while (store.size > maxEntries) store.delete(store.keys().next().value);
}

export function anonymousPageCache(cookieName) {
  return (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      res.on("finish", () => { if (req.user && res.statusCode < 400) clearPageCache(); });
      return next();
    }
    const ttlMs = limit("pageCacheSec") * 1000;
    if (req.method !== "GET" || !ttlMs || (req.headers.cookie ?? "").includes(cookieName)) return next();
    const key = cacheKey(req);
    if (!key) return next();

    const hit = store.get(key);
    if (hit && hit.expires > Date.now()) {
      // A cached page is cheap but not free: it still counts against the
      // per-address limit.
      return limits.global(req, res, () => res.set("X-Page-Cache", "hit").type("html").send(hit.body));
    }
    store.delete(key);

    const send = res.send.bind(res);
    res.send = body => {
      res.send = send;
      if (res.statusCode === 200 && typeof body === "string" && body.length < MAX_PAGE_BYTES && !res.get("Set-Cookie") && !res.locals.user) {
        put(key, body, ttlMs);
      }
      return send(body);
    };
    return next();
  };
}
