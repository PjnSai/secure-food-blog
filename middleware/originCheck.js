// Only requests that came through Cloudflare reach the app (optional).
//
// With Cloudflare in front, its edge adds a secret header to every request
// (a free "Request Header Transform Rule"). Anyone who finds the host's own
// address and talks to it directly would skip Cloudflare's protection and
// could fake the X-Forwarded-For header the rate limits rely on, so requests
// without the header are refused before any other work. The host's health
// check (/healthz) calls the app directly, reveals nothing, and is let
// through. Not set (ORIGIN_SECRET empty) = no check, as without Cloudflare.
import crypto from "node:crypto";

export const ORIGIN_HEADER = "x-origin-secret";

export function originCheck(secret) {
  if (!secret) return (req, res, next) => next();
  const expected = crypto.createHash("sha256").update(secret).digest();
  return (req, res, next) => {
    if (req.path === "/healthz") return next();
    const sent = crypto.createHash("sha256").update(String(req.get(ORIGIN_HEADER) ?? "")).digest();
    if (crypto.timingSafeEqual(sent, expected)) return next();
    return res.status(403).set("Cache-Control", "no-store").type("text/plain").send("Direct access is not allowed.\n");
  };
}
