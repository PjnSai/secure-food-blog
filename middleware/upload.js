// Secure image uploads.
//
// Files are held in memory (never written to disk) until:
//   the user is signed in -> Origin check passed -> CSRF token valid ->
//   the file's actual bytes are confirmed to be an allowed image.
// Only then are they saved, under a random name chosen by the server with
// an extension that matches the detected type.
import multer from "multer";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { audit } from "../utils/audit.js";
import { limit } from "../utils/settings.js";
import { detectImageType, imageDimensions, isStoredImageName, stripJpegMetadata, EXTENSIONS } from "../utils/images.js";

export { detectImageType, isStoredImageName };

export const UPLOAD_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "public", "uploads");
// Hard ceilings the parser is built with. The limits actually enforced are
// the (smaller, adjustable) ones from utils/settings.js, checked below.
export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const MAX_EXTRA_IMAGES = 5;
export const MAX_IMAGE_SIDE = 12_000;
export const MAX_IMAGE_PIXELS = 50_000_000;
const parser = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_FILE_BYTES,
    files: 1 + MAX_EXTRA_IMAGES,
    fields: 250,
    fieldSize: 20 * 1024,
    parts: 260,
  },
  fileFilter: (req, file, cb) => cb(null, Object.hasOwn(EXTENSIONS, file.mimetype)),
}).fields([
  { name: "main_image", maxCount: 1 },
  { name: "extra_images", maxCount: MAX_EXTRA_IMAGES },
]);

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
  parser(req, res, err => {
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

// Writes one checked file to disk with a random server-chosen name.
// flag "wx" refuses to overwrite an existing file.
export async function saveImage(file) {
  const name = `${crypto.randomUUID()}.${EXTENSIONS[file.detectedType]}`;
  const data = file.detectedType === "image/jpeg" ? stripJpegMetadata(file.buffer) : file.buffer;
  await fs.writeFile(path.join(UPLOAD_DIR, name), data, { flag: "wx", mode: 0o644 });
  return name;
}

export async function deleteImages(names) {
  for (const name of names) {
    if (!isStoredImageName(name)) continue; // never build a path from anything else
    try {
      await fs.unlink(path.join(UPLOAD_DIR, name));
    } catch {
      /* already gone */
    }
  }
}
