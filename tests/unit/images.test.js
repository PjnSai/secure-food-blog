// Unit tests: upload content checks.
import { test } from "node:test";
import assert from "node:assert/strict";
import { detectImageType, isStoredImageName } from "../../utils/images.js";

test("real image signatures are recognised", () => {
  assert.equal(detectImageType(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0])), "image/png");
  assert.equal(detectImageType(Buffer.from([0xff, 0xd8, 0xff, 0xe0])), "image/jpeg");
  assert.equal(detectImageType(Buffer.from("GIF89a....")), "image/gif");
  assert.equal(detectImageType(Buffer.from("RIFF\0\0\0\0WEBPVP8 ")), "image/webp");
});

test("scripts and HTML disguised as images are rejected", () => {
  assert.equal(detectImageType(Buffer.from("<script>alert(1)</script>")), null);
  assert.equal(detectImageType(Buffer.from("<?php system($_GET['c']); ?>")), null);
  assert.equal(detectImageType(Buffer.from("<svg onload=alert(1)>")), null);
  assert.equal(detectImageType(Buffer.alloc(0)), null);
});

test("only server-generated file names are ever used as paths", () => {
  assert.ok(isStoredImageName("3f2504e0-4f89-41d3-9a0c-0305e82c3301.jpg"));
  assert.ok(!isStoredImageName("../../index.js"));
  assert.ok(!isStoredImageName("3f2504e0-4f89-41d3-9a0c-0305e82c3301.html"));
  assert.ok(!isStoredImageName("..\\..\\.env"));
});

test("GPS/EXIF metadata is removed from JPEG photos", async () => {
  const { stripJpegMetadata } = await import("../../utils/images.js");
  const seg = (marker, body) => Buffer.concat([Buffer.from([0xff, marker]), Buffer.from([(body.length + 2) >> 8, (body.length + 2) & 255]), body]);
  const exif = seg(0xe1, Buffer.from("Exif\0\0GPS 52.6309N 1.2974E"));
  const jfif = seg(0xe0, Buffer.from("JFIF\0"));
  const scan = Buffer.from([0xff, 0xda, 0x00, 0x02, 1, 2, 3, 0xff, 0xd9]);
  const photo = Buffer.concat([Buffer.from([0xff, 0xd8]), jfif, exif, scan]);
  const cleaned = stripJpegMetadata(photo);
  assert.ok(!cleaned.includes("GPS"));
  assert.ok(cleaned.includes("JFIF"));
  assert.ok(cleaned.subarray(-scan.length).equals(scan));
  const broken = Buffer.from([0xff, 0xd8, 0x00, 0x01]);
  assert.equal(stripJpegMetadata(broken), broken, "malformed files are left alone, not crashed on");
});

test("image width and height are read from the header without decoding", async () => {
  const { imageDimensions } = await import("../../utils/images.js");
  const png = Buffer.alloc(33);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(png);
  png.write("IHDR", 12, "latin1");
  png.writeUInt32BE(640, 16);
  png.writeUInt32BE(480, 20);
  assert.deepEqual(imageDimensions(png, "image/png"), { width: 640, height: 480 });

  const gif = Buffer.from("GIF89a\x20\x03\x58\x02\0\0", "latin1"); // 800 x 600
  assert.deepEqual(imageDimensions(gif, "image/gif"), { width: 800, height: 600 });

  // JPEG: SOI, an APP0 segment, then SOF0 with height 1080 and width 1920.
  const jpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x04, 0x00, 0x00,
    0xff, 0xc0, 0x00, 0x11, 0x08, 0x04, 0x38, 0x07, 0x80, 0x03, 0, 0, 0, 0, 0, 0]);
  assert.deepEqual(imageDimensions(jpeg, "image/jpeg"), { width: 1920, height: 1080 });

  const webp = Buffer.alloc(30);
  webp.write("RIFF", 0, "latin1"); webp.write("WEBP", 8, "latin1"); webp.write("VP8X", 12, "latin1");
  webp.writeUIntLE(4000 - 1, 24, 3); webp.writeUIntLE(3000 - 1, 27, 3);
  assert.deepEqual(imageDimensions(webp, "image/webp"), { width: 4000, height: 3000 });
});

test("unreadable or truncated image headers return null (and are refused)", async () => {
  const { imageDimensions } = await import("../../utils/images.js");
  assert.equal(imageDimensions(Buffer.from([0x89, 0x50, 0x4e, 0x47]), "image/png"), null);
  assert.equal(imageDimensions(Buffer.from([0xff, 0xd8, 0xff, 0xda, 0, 2, 0, 0, 0, 0, 0]), "image/jpeg"), null);
  assert.equal(imageDimensions(Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00]), "image/jpeg"), null);
  assert.equal(imageDimensions(Buffer.from("RIFF\0\0\0\0WEBPABCD"), "image/webp"), null);
});
