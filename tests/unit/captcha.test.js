// The browser check's puzzle (utils/captcha.js) without a database or a
// browser. The real forms are tested in tests/integration/captcha.test.js,
// and the browser's own solver (public/js/check.js) in CP-08.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import { config } from "../../config.js";
import { issuePuzzle, checkPuzzle, solvePuzzle, forgetUsedPuzzles } from "../../utils/captcha.js";

const L = config.limits;
const saved = { ...L };
beforeEach(() => { Object.assign(L, saved); forgetUsedPuzzles(); });
const KEY = "a".repeat(43);
const OTHER = "b".repeat(43);

test("CP-01 a solved puzzle is accepted once, for the form cookie it was made for", () => {
  const answer = solvePuzzle(issuePuzzle(KEY));
  assert.equal(checkPuzzle(OTHER, answer), "forged", "another visitor's cookie");
  assert.equal(checkPuzzle(KEY, answer), "ok");
  assert.equal(checkPuzzle(KEY, answer), "reused", "the same answer a second time");
});

test("CP-02 a wrong number, an altered puzzle, an expired one, or a missing or malformed answer is refused", () => {
  const puzzle = issuePuzzle(KEY);
  const right = solvePuzzle(puzzle);
  const n = Number(right.split("|")[4]);
  assert.equal(checkPuzzle(KEY, `${puzzle}|${n === 0 ? 1 : n - 1}`), "wrong");
  assert.equal(checkPuzzle(KEY, `${puzzle}|${Number(puzzle.split("|")[2]) + 1}`), "wrong", "a number above the puzzle's maximum");
  const [salt, challenge, max, sig] = puzzle.split("|");
  // Making the puzzle easier (smaller maximum) or swapping the challenge breaks the signature.
  assert.equal(checkPuzzle(KEY, [salt, challenge, "10", sig, n].join("|")), "forged");
  const own = crypto.createHash("sha256").update(`${salt}:5`).digest("hex");
  assert.equal(checkPuzzle(KEY, [salt, own, max, sig, 5].join("|")), "forged", "a challenge the sender made up");
  const old = solvePuzzle(issuePuzzle(KEY, Date.now() - L.captchaMinutes * 60_000 - 1000));
  assert.equal(checkPuzzle(KEY, old), "expired");
  assert.equal(checkPuzzle(KEY, ""), "missing");
  assert.equal(checkPuzzle(KEY, undefined), "missing");
  assert.equal(checkPuzzle(KEY, "x|y|z"), "malformed");
  assert.equal(checkPuzzle(KEY, `${"9".repeat(250)}`), "malformed", "oversized");
  assert.equal(checkPuzzle(null, right), "malformed", "no form cookie");
});

test("CP-03 a puzzle uses the configured strength, and the number is spread over the whole range", () => {
  L.captchaMaxNumber = 20_000;
  const numbers = [];
  for (let i = 0; i < 40; i++) {
    const puzzle = issuePuzzle(KEY);
    assert.equal(puzzle.split("|")[2], "20000");
    numbers.push(Number(solvePuzzle(puzzle).split("|")[4]));
  }
  assert.ok(Math.max(...numbers) > 10_000 && Math.min(...numbers) < 10_000, "not always small (so not always quick)");
});

test("CP-08 the browser's solver (public/js/check.js) computes SHA-256 exactly like the server and finds the answer", async () => {
  const src = fs.readFileSync(new URL("../../public/js/check.js", import.meta.url), "utf8").split("for (const form of document")[0];
  const mod = await import(`data:text/javascript,${encodeURIComponent(`${src}\nexport { sha256Ascii, H, solve };`)}`);
  for (const text of ["", "abc", `${Date.now()}.${"0".repeat(24)}:${L.captchaMaxNumber}`]) {
    mod.sha256Ascii(text);
    const hex = [...mod.H].map(w => w.toString(16).padStart(8, "0")).join("");
    assert.equal(hex, crypto.createHash("sha256").update(text).digest("hex"), JSON.stringify(text));
  }
  const puzzle = issuePuzzle(KEY);
  const answer = await new Promise(resolve => mod.solve(puzzle, resolve));
  assert.equal(checkPuzzle(KEY, answer), "ok");
});
