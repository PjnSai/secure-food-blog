// Secure image uploads.
//
// Files are held in memory (never written to disk) until:
//   the user is signed in -> Origin check passed -> CSRF token valid ->
//   the file's actual bytes are confirmed to be an allowed image.
// Only then are they saved, in the database (table "images"), under a random
// name chosen by the server with an extension that matches the detected
// type. They are served by the /uploads/:name route in index.js.
import multer from "multer";
import crypto from "node:crypto";
import { db } from "../db/pool.js";
import { audit } from "../utils/audit.js";
import { limit } from "../utils/settings.js";
import { detectImageType, imageDimensions, isStoredImageName, stripMetadata, EXTENSIONS } from "../utils/images.js";
import { cacheDelete } from "../utils/imageCache.js";

export { detectImageType, isStoredImageName };

// Hard ceilings. The parser is built for each request with the CURRENT
// limits (utils/settings.js), so it stops reading a file as soon as it is
// over the size limit instead of buffering up to the ceiling first: on a
// 512 MB server that keeps uploads to a few MB of memory.
export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const MAX_EXTRA_IMAGES = 5;
export const MAX_IMAGE_SIDE = 12_000;
export const MAX_IMAGE_PIXELS = 50_000_000;
function buildParser() {
  const extras = Math.min(MAX_EXTRA_IMAGES, limit("maxExtraImages"));
  return multer({
    storage: multer.memoryStorage(),
    limits: {
      fileSize: Math.min(MAX_FILE_BYTES, limit("maxImageKb") * 1024),
      files: 1 + extras,
      fields: 250,
      fieldSize: 20 * 1024,
      parts: 260,
    },
    fileFilter: (req, file, cb) => cb(null, Object.hasOwn(EXTENSIONS, file.mimetype)),
  }).fields([
    { name: "main_image", maxCount: 1 },
    { name: "extra_images", maxCount: extras },
  ]);
}

// Uploads are held in memory until they've been checked (so a rejected
// file never touches the disk). Each form can hold up to 6 x 5 MB, so only
// a few are read at once; the rest are asked to try again shortly. This
// keeps memory use bounded however many people upload at the same time.
let activeUploads = 0;

// Parses the multipart form into req.body / req.files (memory only).
export function parseRecipeForm(req, res, next) {
  if (activeUploads >= limit("maxConcurrentUploads")) {
    audit(req, "upload.busy", {});
    res.set("Retry-After", "30");
    return res.status(503).render("error.ejs", {
      title: "Busy right now",
      message: "Lots of photos are being uploaded at the moment. Please go back and try again in a minute.",
    });
  }
  activeUploads += 1;
  let released = false;
  const release = () => { if (!released) { released = true; activeUploads -= 1; } };
  res.once("finish", release);
  res.once("close", release);
  buildParser()(req, res, err => {
    if (!err) return next();
    const tooBig = err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE";
    const maxMb = Math.round(limit("maxImageKb") / 1024 * 10) / 10;
    audit(req, "upload.rejected", { details: { reason: err.code ?? "parse-error" } });
    return res.status(tooBig ? 413 : 400).render("error.ejs", {
      title: "Upload problem",
      message: tooBig
        ? `Each image must be ${maxMb} MB or smaller.`
        : `Please upload at most ${1 + limit("maxExtraImages")} images (JPG, PNG, GIF or WebP).`,
    });
  });
}

// Checks every uploaded file's real content. Throws a user-safe error.
export function checkUploadedImages(files = {}) {
  if ((files.extra_images?.length ?? 0) > limit("maxExtraImages")) {
    const error = new Error(`A recipe can have at most ${limit("maxExtraImages")} extra photos.`);
    error.expose = true;
    error.uploadRejected = true;
    throw error;
  }
  for (const file of Object.values(files).flat()) {
    if (file.size > limit("maxImageKb") * 1024) {
      const error = new Error(`Each image must be ${Math.round(limit("maxImageKb") / 1024 * 10) / 10} MB or smaller.`);
      error.expose = true;
      error.uploadRejected = true;
      throw error;
    }
    const type = detectImageType(file.buffer);
    if (!type) {
      const error = new Error("One of the files is not a JPG, PNG, GIF or WebP image.");
      error.expose = true;
      error.uploadRejected = true;
      throw error;
    }
    // Refuse "pixel flood" images (tiny file, enormous picture) and files
    // whose size can't be read. Phone photos are well inside these limits.
    const size = imageDimensions(file.buffer, type);
    if (!size || size.width < 1 || size.height < 1 || size.width > MAX_IMAGE_SIDE || size.height > MAX_IMAGE_SIDE
        || size.width * size.height > MAX_IMAGE_PIXELS) {
      const error = new Error(`Photos can be at most ${MAX_IMAGE_SIDE} pixels wide or tall (${MAX_IMAGE_PIXELS / 1_000_000} megapixels).`);
      error.expose = true;
      error.uploadRejected = true;
      throw error;
    }
    file.detectedType = type;
  }
}

// Refuses an upload that would push this account, or the whole site, over
// its photo storage allowance (the site-wide cap protects the small free
// database). Throws a user-safe error. Call after checkUploadedImages().
export async function checkImageQuota(ownerId, files = {}) {
  const incoming = Object.values(files).flat().reduce((sum, file) => sum + file.size, 0);
  if (!incoming) return;
  const { rows: [used] } = await db.query(
    `SELECT COALESCE(SUM(size_bytes) FILTER (WHERE owner_id = $1), 0)::float8 AS mine,
            COALESCE(SUM(size_bytes), 0)::float8 AS total
       FROM images`,
    [ownerId],
  );
  const MB = 1024 * 1024;
  const fail = message => {
    const error = new Error(message);
    error.expose = true;
    throw error;
  };
  if (used.mine + incoming > limit("maxUserImageMb") * MB) {
    fail(`Your photo storage is full (${limit("maxUserImageMb")} MB per account). Delete some photos or recipes you no longer need, then try again.`);
  }
  if (used.total + incoming > limit("maxTotalImageMb") * MB) {
    fail("The site has run out of room for new photos right now. Please try again later.");
  }
}

// Stores one checked file in the database with a random server-chosen name.
// The name is a fresh UUID, so it can never overwrite an existing image
// (and the primary key would refuse it if it somehow did).
export async function saveImage(file, ownerId) {
  const name = `${crypto.randomUUID()}.${EXTENSIONS[file.detectedType]}`;
  const data = stripMetadata(file.buffer, file.detectedType);
  await db.query(
    "INSERT INTO images (name, content_type, data, size_bytes, owner_id) VALUES ($1, $2, $3, $4, $5)",
    [name, file.detectedType, data, data.length, ownerId],
  );
  return name;
}

// Removes stored images by name. Anything that isn't a server-made name is
// ignored. A failure is logged, not thrown: a leftover image is harmless
// (the hourly clean-up removes unused ones) and must not break the page.
export async function deleteImages(names) {
  const valid = [...new Set(names)].filter(isStoredImageName);
  if (!valid.length) return;
  cacheDelete(valid);
  try {
    await db.query("DELETE FROM images WHERE name = ANY($1::text[])", [valid]);
  } catch (err) {
    console.error("Could not delete images:", err.message);
  }
}
