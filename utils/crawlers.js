// Names that automated visitors put in their User-Agent header.
//
// Two lists, because the right answer differs:
//  - SCRAPERS (AI-training crawlers, SEO crawlers, scraping libraries) are
//    always refused: they bring no readers and every page costs free-tier
//    compute.
//  - SEARCH_ENGINES are refused only while indexing is off (ALLOW_INDEXING
//    is not 1), which matches robots.txt and the X-Robots-Tag header.
// Link-preview fetchers (LinkedIn, Slack, WhatsApp, Facebook's link preview)
// are deliberately NOT listed: one fetch per shared link is harmless, and a
// portfolio link should still show a preview.
//
// Honest limit: a User-Agent is typed by the client, so a hostile bot can
// pretend to be a browser. This only turns away bots that identify
// themselves; the page cache and the daily ceiling (utils/anonymousBudget.js)
// are what protect the free quotas from the rest.

export const SCRAPERS = [
  // AI training / AI search crawlers
  "GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-Web", "anthropic-ai",
  "CCBot", "Bytespider", "PerplexityBot", "Perplexity-User", "Google-Extended", "GoogleOther",
  "Applebot-Extended", "Amazonbot", "meta-externalagent", "FacebookBot", "cohere-ai",
  "Diffbot", "ImagesiftBot", "omgili", "YouBot", "Timpibot", "Kangaroo Bot",
  // SEO and marketing crawlers
  "AhrefsBot", "SemrushBot", "MJ12bot", "DotBot", "BLEXBot", "DataForSeoBot", "PetalBot", "serpstatbot",
  // Scraping tools and bare programming-language HTTP clients
  "Scrapy", "python-requests", "python-urllib", "aiohttp", "Go-http-client", "libwww-perl",
  "Apache-HttpClient", "HTTrack", "WebCopier",
];

export const SEARCH_ENGINES = [
  "Googlebot", "bingbot", "msnbot", "Slurp", "DuckDuckBot", "Baiduspider", "YandexBot",
  "Sogou", "Exabot", "Applebot", "SeznamBot",
];

const escape = name => name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const toPattern = names => new RegExp(names.map(escape).join("|"), "i");
const scraperPattern = toPattern(SCRAPERS);
const searchPattern = toPattern(SEARCH_ENGINES);

// True if this User-Agent belongs to a crawler that should be refused.
// Very long values are cut first so a hostile header can't make the match slow.
export function isBlockedCrawler(userAgent, { allowIndexing = false } = {}) {
  const ua = String(userAgent ?? "").slice(0, 300);
  if (!ua) return false;
  if (scraperPattern.test(ua)) return true;
  return !allowIndexing && searchPattern.test(ua);
}
