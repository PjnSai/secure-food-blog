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
import { detectImageType, isStoredImageName, stripJpegMetadata, EXTENSIONS } from "../utils/images.js";

export { detectImageType, isStoredImageName };

export const UPLOAD_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "public", "uploads");
export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const MAX_EXTRA_IMAGES = 5;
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

// Parses the multipart form into req.body / req.files (memory only).
export function parseRecipeForm(req, res, next) {
  parser(req, res, err => {
    if (!err) return next();
    const tooBig = err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE";
    audit(req, "upload.rejected", { details: { reason: err.code ?? "parse-error" } });
    return res.status(tooBig ? 413 : 400).render("error.ejs", {
      title: "Upload problem",
      message: tooBig
        ? "Each image must be 5 MB or smaller."
        : `Please upload at most ${1 + MAX_EXTRA_IMAGES} images (JPG, PNG, GIF or WebP).`,
    });
  });
}

// Checks every uploaded file's real content. Throws a user-safe error.
export function checkUploadedImages(files = {}) {
  for (const file of Object.values(files).flat()) {
    const type = detectImageType(file.buffer);
    if (!type) {
      const error = new Error("One of the files is not a JPG, PNG, GIF or WebP image.");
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
