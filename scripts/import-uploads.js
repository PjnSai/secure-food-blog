// One-off: copies photos from public/uploads/ (the old, disk-based storage)
// into the database, so recipes made before photos moved to the database
// keep their pictures.
//
//   npm run import-uploads
//
// Each file is linked to the account that owns the recipe using it. Files no
// recipe uses are skipped. Safe to run twice (existing images are left
// alone). Nothing on disk is deleted: remove public/uploads/* yourself once
// you have checked the recipes still show their photos.
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { db } from "../db/pool.js";
import { detectImageType, isStoredImageName } from "../utils/images.js";

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "public", "uploads");
const count = { imported: 0, existing: 0, unused: 0, invalid: 0 };
let bytes = 0;

try {
  let files = [];
  try {
    files = await fs.readdir(dir);
  } catch {
    console.log("No public/uploads folder: nothing to import.");
  }
  for (const name of files) {
    if (!isStoredImageName(name)) continue; // .gitkeep and anything else
    const data = await fs.readFile(path.join(dir, name));
    const type = detectImageType(data);
    if (!type) { count.invalid += 1; continue; }
    const { rows } = await db.query(
      "SELECT user_id FROM recipes WHERE main_image = $1 OR $1 = ANY(extra_images) LIMIT 1", [name]);
    if (!rows.length) { count.unused += 1; continue; }
    const { rowCount } = await db.query(
      `INSERT INTO images (name, content_type, data, size_bytes, owner_id) VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (name) DO NOTHING`,
      [name, type, data, data.length, rows[0].user_id]);
    if (rowCount) { count.imported += 1; bytes += data.length; } else count.existing += 1;
  }
  console.log(`Imported ${count.imported} photos (${(bytes / 1024 / 1024).toFixed(1)} MB). `
    + `Already in the database: ${count.existing}. Not used by any recipe: ${count.unused}. Not a valid image: ${count.invalid}.`);
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
} finally {
  await db.end();
}
