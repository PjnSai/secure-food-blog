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
