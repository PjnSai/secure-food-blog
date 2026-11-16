// Image type detection, kept free of dependencies so it is easy to test.

export const EXTENSIONS = { "image/jpeg": "jpg", "image/png": "png", "image/gif": "gif", "image/webp": "webp" };
const FILENAME_RE = /^[0-9a-f-]{36}\.(jpg|png|gif|webp)$/;

// Identify an image by its "magic bytes" (the first bytes of the file), not
// by its name or the type the browser claims, both of which an attacker
// controls. An HTML or script file renamed to .jpg is rejected.
export function detectImageType(buffer) {
  if (buffer.length >= 8 && buffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return "image/png";
  if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) return "image/jpeg";
  if (buffer.length >= 6 && ["GIF87a", "GIF89a"].includes(buffer.subarray(0, 6).toString("latin1"))) return "image/gif";
  if (buffer.length >= 12 && buffer.subarray(0, 4).toString("latin1") === "RIFF" && buffer.subarray(8, 12).toString("latin1") === "WEBP") return "image/webp";
  return null;
}

// Stored files always have a server-generated name: a UUID plus a known
// extension. Anything else (e.g. "../../index.js") is never used as a path.
export const isStoredImageName = name => typeof name === "string" && FILENAME_RE.test(name);
