// Unit tests: carry-over maths for the monthly free-plan allowances (no database).
import { test } from "node:test";
import assert from "node:assert/strict";
import { periodOf, paceAllowance } from "../../utils/monthlyPace.js";

const day = (y, m, d) => Math.floor(Date.UTC(y, m - 1, d) / 86_400_000);

test("MP-01 a period starts on the provider's reset day, in this month or the last", () => {
  assert.deepEqual(periodOf(day(2026, 12, 5), 1), { start: day(2026, 12, 1), length: 31, elapsed: 5 });
  assert.deepEqual(periodOf(day(2026, 12, 5), 20), { start: day(2026, 11, 20), length: 30, elapsed: 16 });
  assert.deepEqual(periodOf(day(2026, 1, 3), 20), { start: day(2025, 12, 20), length: 31, elapsed: 15 }, "across a year end");
  assert.deepEqual(periodOf(day(2026, 2, 28), 28), { start: day(2026, 2, 28), length: 28, elapsed: 1 }, "the reset day itself starts a new period");
  assert.deepEqual(periodOf(day(2026, 3, 27), 28), { start: day(2026, 2, 28), length: 28, elapsed: 28 });
});

test("MP-02 unused days carry over, overuse is paid back, and one day never gets more than the ceiling", () => {
  assert.equal(paceAllowance({ daily: 150, elapsed: 1, usedBefore: 0, carryMaxDays: 3 }), 150, "day one: one share");
  assert.equal(paceAllowance({ daily: 150, elapsed: 2, usedBefore: 50, carryMaxDays: 3 }), 250, "100 unused yesterday carries over");
  assert.equal(paceAllowance({ daily: 150, elapsed: 10, usedBefore: 100, carryMaxDays: 3 }), 450, "capped at 3 shares");
  assert.equal(paceAllowance({ daily: 150, elapsed: 3, usedBefore: 400, carryMaxDays: 3 }), 50, "a heavy earlier day leaves less today");
  assert.equal(paceAllowance({ daily: 150, elapsed: 3, usedBefore: 600, carryMaxDays: 3 }), 0, "never negative");
});

test("MP-03 whatever the pattern of use, a period never passes its daily share times its length", () => {
  for (const pattern of [() => 0, () => 1e9, (d) => (d % 7 === 0 ? 1e9 : 10)]) {
    let used = 0;
    for (let elapsed = 1; elapsed <= 31; elapsed++) {
      const today = paceAllowance({ daily: 150, elapsed, usedBefore: used, carryMaxDays: 3 });
      used += Math.min(today, pattern(elapsed));
    }
    assert.ok(used <= 150 * 31, `${used} <= ${150 * 31}`);
  }
});
