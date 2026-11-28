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

// Removes EXIF/XMP metadata (APP1 segments) from a JPEG. Phone photos often
// contain the GPS location where they were taken, which would otherwise be
// published with the recipe. Returns the original buffer if it isn't a
// well-formed JPEG, so a bad file can never crash the upload.
export function stripJpegMetadata(buffer) {
  if (buffer.length < 4 || buffer[0] !== 0xff || buffer[1] !== 0xd8) return buffer;
  const parts = [buffer.subarray(0, 2)];
  let i = 2;
  while (i + 4 <= buffer.length) {
    if (buffer[i] !== 0xff) return buffer;
    const marker = buffer[i + 1];
    if (marker === 0xda) { // start of scan: the rest is image data
      parts.push(buffer.subarray(i));
      return Buffer.concat(parts);
    }
    const length = buffer.readUInt16BE(i + 2);
    if (length < 2 || i + 2 + length > buffer.length) return buffer;
    if (!JPEG_DROP.has(marker)) parts.push(buffer.subarray(i, i + 2 + length)); // drop metadata segments
    i += 2 + length;
  }
  return buffer;
}

// JPEG segments removed besides APP1 (EXIF/XMP): APP13 (Photoshop/IPTC:
// captions, names, places) and COM (free-text comments).
const JPEG_DROP = new Set([0xe1, 0xed, 0xfe]);

// PNG: the image is a list of chunks (length, type, data, CRC). Text and
// EXIF chunks (eXIf can hold GPS; tEXt/zTXt/iTXt hold captions, software,
// authors) and the timestamp are removed; everything needed to draw the
// image is kept. Returns the original buffer if the file isn't well formed.
const PNG_DROP = new Set(["eXIf", "tEXt", "zTXt", "iTXt", "tIME"]);
export function stripPngMetadata(buffer) {
  if (detectImageType(buffer) !== "image/png") return buffer;
  const parts = [buffer.subarray(0, 8)];
  let i = 8;
  while (i + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(i);
    const end = i + 12 + length;
    if (end > buffer.length) return buffer;
    const type = buffer.subarray(i + 4, i + 8).toString("latin1");
    if (!PNG_DROP.has(type)) parts.push(buffer.subarray(i, end));
    i = end;
    if (type === "IEND") return Buffer.concat(parts);
  }
  return buffer;
}

// WebP: a RIFF file of chunks (fourCC, little-endian size, data padded to
// an even length). The EXIF and XMP chunks are removed, the matching flags
// in the VP8X header are cleared and the RIFF size is corrected.
export function stripWebpMetadata(buffer) {
  if (detectImageType(buffer) !== "image/webp") return buffer;
  const parts = [];
  let i = 12;
  while (i + 8 <= buffer.length) {
    const fourcc = buffer.subarray(i, i + 4).toString("latin1");
    const size = buffer.readUInt32LE(i + 4);
    const end = i + 8 + size + (size % 2);
    if (end > buffer.length + (size % 2)) return buffer;
    if (fourcc !== "EXIF" && fourcc !== "XMP ") {
      const chunk = Buffer.from(buffer.subarray(i, Math.min(end, buffer.length)));
      if (fourcc === "VP8X" && chunk.length > 8) chunk[8] &= ~0x0c; // clear the EXIF (0x08) and XMP (0x04) flags
      parts.push(chunk);
    }
    i = end;
  }
  const body = Buffer.concat(parts);
  const header = Buffer.from(buffer.subarray(0, 12));
  header.writeUInt32LE(body.length + 4, 4);
  return Buffer.concat([header, body]);
}

// One entry point for every type. GIF has no standard place for location
// data, so it is stored as it is.
export function stripMetadata(buffer, type) {
  if (type === "image/jpeg") return stripJpegMetadata(buffer);
  if (type === "image/png") return stripPngMetadata(buffer);
  if (type === "image/webp") return stripWebpMetadata(buffer);
  return buffer;
}

// Width and height read from the image header, without decoding the image.
// Returns null if the header can't be read. Used to refuse "pixel flood"
// images: a small file that claims to be enormous (e.g. 60000 x 60000) and
// freezes or crashes the browser of everyone who opens the recipe.
export function imageDimensions(buffer, type) {
  try {
    if (type === "image/png" && buffer.length >= 24 && buffer.subarray(12, 16).toString("latin1") === "IHDR") {
      return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) };
    }
    if (type === "image/gif" && buffer.length >= 10) {
      return { width: buffer.readUInt16LE(6), height: buffer.readUInt16LE(8) };
    }
    if (type === "image/webp" && buffer.length >= 30) {
      const chunk = buffer.subarray(12, 16).toString("latin1");
      if (chunk === "VP8 ") return { width: buffer.readUInt16LE(26) & 0x3fff, height: buffer.readUInt16LE(28) & 0x3fff };
      if (chunk === "VP8L") {
        const bits = buffer.readUInt32LE(21);
        return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
      }
      if (chunk === "VP8X") return { width: buffer.readUIntLE(24, 3) + 1, height: buffer.readUIntLE(27, 3) + 1 };
      return null;
    }
    if (type === "image/jpeg") {
      // Walk the JPEG segments to the "start of frame", which holds the size.
      let i = 2;
      while (i + 9 < buffer.length) {
        if (buffer[i] !== 0xff) return null;
        const marker = buffer[i + 1];
        if (marker === 0xff) { i += 1; continue; } // padding
        const isFrame = marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker);
        if (isFrame) return { width: buffer.readUInt16BE(i + 7), height: buffer.readUInt16BE(i + 5) };
        if (marker === 0xda || marker === 0xd9) return null; // image data before any size: malformed
        i += 2 + buffer.readUInt16BE(i + 2);
      }
    }
  } catch {
    // Truncated header: treated as unreadable.
  }
  return null;
}
