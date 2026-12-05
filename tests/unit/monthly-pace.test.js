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

test("MP-04 weekly spread: a day's leftover moves to the next day, last week's leftover is shared equally over the next week, then days return to the plain share", async () => {
  const { weeklyAllowance } = await import("../../utils/monthlyPace.js");
  const w = (usedByDay, extra = {}) => weeklyAllowance({ daily: 150, usedByDay, carryMaxDays: 3, spreadDays: 7, ...extra });
  assert.equal(w([]), 150, "day one: one share");
  assert.equal(w([50]), 250, "yesterday's 100 unused moves to today");
  assert.equal(w([50, 250]), 150, "once it is used, back to one share");
  assert.equal(w([0, 0, 0, 0]), 450, "never more than 3 shares in one day");
  assert.equal(w([0, 0, 0, 0, 0]), 450, "the rest stays carried, not lost");
  // Week 1 used 600 of 1,050: 450 is shared over week 2 (about 64 a day).
  const week1 = [100, 100, 100, 100, 100, 50, 50];
  assert.equal(Math.round(w(week1)), 214, "week 2, day 1: 150 + 450/7");
  const fullWeek2 = week1.concat([214, 214, 214, 214, 214, 214, 214].map(x => x + 0.3));
  assert.equal(Math.round(w(fullWeek2)), 150, "week 3 after week 2 used everything: back to the plain share");
  assert.equal(Math.round(w(week1, { spreadDays: 3 })), 300, "spread over 3 days instead: 150 + 150");
  assert.equal(w([400]), 0, "a day that overshot is paid back the next day");
});

test("MP-05 whatever the pattern, weekly spread never lets a period pass its daily share times its length", async () => {
  const { weeklyAllowance } = await import("../../utils/monthlyPace.js");
  for (const pattern of [() => 0, () => 1e9, d => (d % 7 === 0 ? 1e9 : 10), d => (d % 3 ? 5 : 1e9)]) {
    for (const spreadDays of [1, 3, 7]) {
      const used = [];
      for (let day = 0; day < 31; day++) {
        const today = weeklyAllowance({ daily: 150, usedByDay: used, carryMaxDays: 3, spreadDays });
        used.push(Math.min(today, pattern(day)));
      }
      const total = used.reduce((a, b) => a + b, 0);
      assert.ok(total <= 150 * 31 + 1e-9, `${total} <= ${150 * 31} (spread ${spreadDays})`);
    }
  }
});

test("MP-06 rest-of-month spread: each week's leftover is shared over every remaining day, and later weeks add to it", async () => {
  const { weeklyAllowance } = await import("../../utils/monthlyPace.js");
  const r = usedByDay => weeklyAllowance({ daily: 150, usedByDay, carryMaxDays: 3, spreadOver: "rest", periodLength: 31 });
  const week1 = [100, 100, 100, 100, 100, 50, 50]; // 450 left
  assert.equal(r(week1), 150 + 450 / 24, "day 8: 450 over the 24 days left");
  const week2 = week1.concat(Array(7).fill(150 + 450 / 24 - 300 / 7)); // week 2 leaves 300
  assert.ok(Math.abs(r(week2) - (150 + 450 / 24 + 300 / 17)) < 1e-6, "day 15: week 2's 300 over the 17 days left, added on");
  const later = week1.concat(Array(10).fill(150 + 450 / 24));
  assert.ok(Math.abs(r(later) - (150 + 450 / 24)) < 1e-6, "mid-week the spread amount stays the same");
});

test("MP-07 rest-of-month spread never lets a period pass its daily share times its length", async () => {
  const { weeklyAllowance } = await import("../../utils/monthlyPace.js");
  for (const length of [28, 30, 31]) {
    for (const pattern of [() => 0, () => 1e9, d => (d % 7 === 6 ? 1e9 : 10), d => (d % 3 ? 5 : 1e9)]) {
      const used = [];
      for (let day = 0; day < length; day++) {
        const today = weeklyAllowance({ daily: 150, usedByDay: used, carryMaxDays: 3, spreadOver: "rest", periodLength: length });
        used.push(Math.min(today, pattern(day)));
      }
      const total = used.reduce((a, b) => a + b, 0);
      assert.ok(total <= 150 * length + 1e-6, `${total} <= ${150 * length}`);
    }
  }
});
