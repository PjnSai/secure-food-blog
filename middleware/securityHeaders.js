// HTTP security headers, set by hand so each one can be explained.
import { config } from "../config.js";

const CSP = [
  "default-src 'self'",
  "script-src 'self'",            // no inline scripts, no third-party scripts
  "style-src 'self'",             // no inline styles
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-src https://www.youtube-nocookie.com", // only recipe video embeds
  "object-src 'none'",            // no Flash/plugins
  "base-uri 'none'",              // stops <base> tag hijacking of links
  "form-action 'self'",           // forms can only post back to this site
  "frame-ancestors 'none'",       // nobody may frame this site (clickjacking)
  "report-uri /csp-report",       // browsers report blocked content here (routes/csp.js)
  ...(config.isProduction ? ["upgrade-insecure-requests"] : []),
].join("; ");

export function securityHeaders(req, res, next) {
  res.set({
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",                 // clickjacking, older browsers
    "X-Content-Type-Options": "nosniff",       // no MIME sniffing of uploads
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "X-DNS-Prefetch-Control": "off",
  });
  // Ask search engines not to index or archive pages (unless ALLOW_INDEXING=1).
  if (!config.allowIndexing) res.set("X-Robots-Tag", "noindex, nofollow, noarchive, noimageindex");
  if (config.isProduction) {
    res.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  res.removeHeader("X-Powered-By");
  next();
}

// Pages that show personal data must not be cached by the browser or any
// shared proxy (e.g. on a shared computer, the back button after logout).
export function noStore(req, res, next) {
  res.set("Cache-Control", "no-store");
  next();
}
