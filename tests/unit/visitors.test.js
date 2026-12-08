// Browsing allowances (utils/visitors.js) without a database.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { config } from "../../config.js";
import {
  signedSessionId, rememberMember, forgetSession, memberForSession, takePreviewPage, takeMemberPage,
  takePhoto, takeSearch, recordVisitorBytes, visitorDataUsedUp, resetVisitors, previewPagesHour,
  isNewAccount, newMemberBytesToday,
} from "../../utils/visitors.js";

const L = config.limits;
const saved = { ...L };
beforeEach(() => { resetVisitors(); Object.assign(L, saved); });

const SECRET = "a-test-secret-that-is-long-enough-123456";
const sign = id => `s%3A${encodeURIComponent(`${id}.${crypto.createHmac("sha256", SECRET).update(id).digest("base64").replace(/=+$/, "")}`)}`;

test("VU-01 only a session cookie signed with the session secret is accepted", () => {
  assert.equal(signedSessionId(`other=1; foodblog.sid=${sign("abc123")}`, "foodblog.sid", SECRET), "abc123");
  assert.equal(signedSessionId(`foodblog.sid=${sign("abc123")}`, "foodblog.sid", "a-different-secret-xxxxxxxxxxxxxxxxx"), null, "wrong secret");
  assert.equal(signedSessionId("foodblog.sid=s%3Aabc123.forged", "foodblog.sid", SECRET), null, "made-up signature");
  assert.equal(signedSessionId(`foodblog.sid=${sign("abc123").replace("abc123", "abc124")}`, "foodblog.sid", SECRET), null, "id changed after signing");
  assert.equal(signedSessionId("foodblog.sid=abc123", "foodblog.sid", SECRET), null, "unsigned");
  assert.equal(signedSessionId(`xfoodblog.sid=${sign("abc123")}`, "foodblog.sid", SECRET), null, "a cookie whose name only contains ours");
  assert.equal(signedSessionId("foodblog.sid=%E0%A4%A", "foodblog.sid", SECRET), null, "broken encoding doesn't throw");
  assert.equal(signedSessionId(`foodblog.sid=${"a".repeat(9000)}`, "foodblog.sid", SECRET), null, "oversized header");
  assert.equal(signedSessionId(undefined, "foodblog.sid", SECRET), null);
});

test("VU-02 a session counts as a member's only while it was seen signed in and not idle since; signing out forgets it", () => {
  const now = Date.now();
  rememberMember("s1", { user_id: "u1", role: "member" }, now);
  assert.deepEqual({ ...memberForSession("s1", now + 1000) }, { userId: "u1", isAdmin: false, isNew: false, until: now + L.idleMinutesMember * 60_000 });
  assert.equal(memberForSession("s1", now + L.idleMinutesMember * 60_000 + 1), null, "idle too long");
  rememberMember("s2", { user_id: "u2", role: "admin" }, now);
  assert.equal(memberForSession("s2", now + L.idleMinutesAdmin * 60_000 + 1), null, "admins use the shorter idle time");
  rememberMember("s3", { user_id: "u3", role: "member" }, now);
  forgetSession("s3");
  assert.equal(memberForSession("s3", now), null);
  assert.equal(memberForSession(null), null);
});

test("VU-03 the preview: hour limit first, refusals not counted, then the day limit", () => {
  for (let i = 0; i < L.previewPagesPerHour; i++) assert.equal(takePreviewPage("a").ok, true);
  const refused = takePreviewPage("a");
  assert.equal(refused.ok, false);
  assert.equal(refused.window, "hour");
  assert.ok(refused.retryAfter > 0 && refused.retryAfter <= 3600);
  assert.equal(previewPagesHour.used("a"), L.previewPagesPerHour, "the refusal was not counted");
  assert.equal(takePreviewPage("b").ok, true, "another address is unaffected");
  let total = L.previewPagesPerHour;
  while (total < L.previewPagesPerDay) { previewPagesHour.hits.delete("a"); assert.equal(takePreviewPage("a").ok, true); total += 1; }
  previewPagesHour.hits.delete("a");
  const day = takePreviewPage("a");
  assert.equal(day.ok, false);
  assert.equal(day.window, "day");
  assert.ok(day.retryAfter > 3600 && day.retryAfter <= 24 * 3600);
});

test("VU-04 the 'pages left' notice starts at usageNoticePct of the hour or the day", () => {
  const first = Math.ceil(L.previewPagesPerHour * L.usageNoticePct / 100);
  for (let i = 1; i <= L.previewPagesPerHour; i++) {
    const r = takePreviewPage("n");
    assert.equal(r.near, i >= first, `page ${i}`);
    assert.equal(r.hourLeft, L.previewPagesPerHour - i);
  }
});

test("VU-05 members: per minute for everyone; hourly and daily only for non-admins", () => {
  L.memberPagesPerMin = 20; L.memberPagesPerHour = 60;
  for (let i = 0; i < 20; i++) assert.equal(takeMemberPage("m").ok, true);
  const minute = takeMemberPage("m");
  assert.equal(minute.ok, false);
  assert.equal(minute.window, "minute");
  L.memberPagesPerMin = 1000;
  resetVisitors();
  for (let i = 0; i < 60; i++) takeMemberPage("m");
  assert.equal(takeMemberPage("m").window, "hour");
  for (let i = 0; i < 200; i++) assert.equal(takeMemberPage("admin", { isAdmin: true }).ok, true, "admins aren't held by the hour or day");
  L.memberPagesPerMin = 20;
  resetVisitors();
  for (let i = 0; i < 20; i++) takeMemberPage("admin", { isAdmin: true });
  assert.equal(takeMemberPage("admin", { isAdmin: true }).ok, false, "but the per-minute limit still applies to admins");
});

test("VU-06 photos and searches are counted per account for members and per address otherwise", () => {
  for (let i = 0; i < L.previewPhotosPerHour; i++) assert.equal(takePhoto({ address: "a" }), true);
  assert.equal(takePhoto({ address: "a" }), false);
  assert.equal(takePhoto({ userId: "u", address: "a" }), true, "a member on the same address has their own count");
  for (let i = 0; i < L.previewSearchesPerHour; i++) assert.equal(takeSearch({ address: "a" }).ok, true);
  assert.equal(takeSearch({ address: "a" }).ok, false);
  for (let i = 0; i < L.memberSearchesPerHour; i++) assert.equal(takeSearch({ userId: "u", address: "a" }).ok, true);
  assert.equal(takeSearch({ userId: "u", address: "a" }).ok, false);
});

test("VU-07 data per day: members by account, signed-out visitors by address, each against its own share; a new day starts at zero", () => {
  const MB = 1024 * 1024;
  const now = Date.UTC(2026, 11, 5, 12);
  recordVisitorBytes({ address: "a", bytes: L.previewMbPerDay * MB - 1, now });
  assert.equal(visitorDataUsedUp({ address: "a", now }), false);
  recordVisitorBytes({ address: "a", bytes: 1, now });
  assert.equal(visitorDataUsedUp({ address: "a", now }), true);
  assert.equal(visitorDataUsedUp({ userId: "u", address: "a", now }), false, "a member on that address is counted separately");
  recordVisitorBytes({ userId: "u", address: "a", bytes: L.memberMbPerDay * MB, now });
  assert.equal(visitorDataUsedUp({ userId: "u", address: "a", now }), true);
  assert.equal(visitorDataUsedUp({ address: "a", now: now + 24 * 3600_000 }), false, "next day");
});

test("VU-08 internal addresses (a sign that TRUST_PROXY is too low) are recognised; public ones are not", async () => {
  const { isInternalAddress } = await import("../../middleware/visitorLimits.js");
  for (const ip of ["10.1.2.3", "::ffff:172.20.1.1", "192.168.0.9", "100.70.1.1", "127.0.0.1", "169.254.1.1", "::1", "fd12:3456::1", "fe80::1"]) {
    assert.equal(isInternalAddress(ip), true, ip);
  }
  for (const ip of ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2a00:1450::1", "81.2.69.160"]) {
    assert.equal(isInternalAddress(ip), false, ip);
  }
});

test("VU-09 in production, a proxied request whose address looks internal tells the admins TRUST_PROXY is probably too low", async () => {
  const { checkProxySetting } = await import("../../middleware/visitorLimits.js");
  const sent = [];
  const alert = (subject, text) => { sent.push({ subject, text }); return sent.length === 1; };
  const req = (ip, xff) => ({ ip, get: name => (name === "X-Forwarded-For" ? xff : undefined) });
  assert.equal(checkProxySetting(req("10.0.0.5", "81.2.69.160, 10.0.0.5"), { production: true, alert }), true);
  assert.match(sent[0].subject, /TRUST_PROXY/);
  assert.match(sent[0].text, /10\.0\.0\.5/);
  assert.equal(checkProxySetting(req("81.2.69.160", "81.2.69.160"), { production: true, alert }), false, "a public address is fine");
  assert.equal(checkProxySetting(req("10.0.0.5", undefined), { production: true, alert }), false, "no proxy in the way (e.g. the host's health check)");
  assert.equal(checkProxySetting(req("127.0.0.1", "1.2.3.4"), { production: false, alert }), false, "never on localhost development");
});

const DAY = 24 * 60 * 60 * 1000;

test("VU-10 an account is new for its first newAccountDays days; admins and accounts with no date never are", () => {
  const now = Date.now();
  const born = days => ({ role: "member", created_at: new Date(now - days * DAY) });
  assert.equal(isNewAccount(born(0), now), true);
  assert.equal(isNewAccount(born(L.newAccountDays - 0.01), now), true, "just inside");
  assert.equal(isNewAccount(born(L.newAccountDays), now), false, "exactly the limit: established");
  assert.equal(isNewAccount(born(L.newAccountDays + 1), now), false);
  assert.equal(isNewAccount({ role: "admin", created_at: new Date(now) }, now), false, "an admin made today is not new");
  assert.equal(isNewAccount({ role: "member" }, now), false, "no date: treated as established, never locked out by a missing field");
  assert.equal(isNewAccount(null, now), false);
  L.newAccountDays = 1;
  assert.equal(isNewAccount(born(2), now), false, "follows the newAccountDays limit");
  assert.equal(isNewAccount(born(0.5), now), true);
  rememberMember("sn", { user_id: "n1", role: "member", created_at: new Date(now) }, now);
  assert.equal(memberForSession("sn", now).isNew, true, "remembered with the session");
});

test("VU-11 a new account gets newAccountPct of the page, photo and search allowances, an established one the full amount", () => {
  L.memberPagesPerHour = 120; L.memberPhotosPerHour = 400; L.memberSearchesPerHour = 20; L.newAccountPct = 50;
  const count = take => { let n = 0; while (take()) n += 1; return n; };
  // Pages: the per-minute limit is the same for everyone, so lift it for the count.
  L.memberPagesPerMin = 300; L.memberPagesPerDay = 10_000;
  assert.equal(count(() => takeMemberPage("new", { isNew: true }).ok), 60, "new: half of 120");
  assert.equal(count(() => takeMemberPage("old").ok), 120, "established: all 120");
  assert.equal(count(() => takePhoto({ userId: "new", isNew: true })), 200, "photos: half of 400");
  assert.equal(count(() => takePhoto({ userId: "old" })), 400);
  assert.equal(count(() => takeSearch({ userId: "new", isNew: true }).ok), 10, "searches: half of 20");
  assert.equal(count(() => takeSearch({ userId: "old" }).ok), 20);
  resetVisitors();
  L.memberSearchesPerHour = 10; L.newAccountPct = 25; // 10 * 25% = 2.5, rounded down
  assert.equal(count(() => takeSearch({ userId: "tiny", isNew: true }).ok), 2);
  L.newAccountPct = 100;
  resetVisitors();
  assert.equal(count(() => takeSearch({ userId: "same", isNew: true }).ok), 10, "at 100% new accounts are no different");
});

test("VU-12 a new account's daily data is newAccountPct of a member's, and all new accounts' data is added up on its own", () => {
  L.memberMbPerDay = 4; L.newAccountPct = 50;
  const MB = 1024 * 1024;
  recordVisitorBytes({ userId: "new", address: "a", bytes: 1.9 * MB, isNew: true });
  recordVisitorBytes({ userId: "old", address: "a", bytes: 1.9 * MB });
  assert.equal(visitorDataUsedUp({ userId: "new", address: "a", isNew: true }), false, "1.9 MB of a 2 MB share");
  assert.equal(visitorDataUsedUp({ userId: "old", address: "a" }), false);
  recordVisitorBytes({ userId: "new", address: "a", bytes: 0.2 * MB, isNew: true });
  recordVisitorBytes({ userId: "old", address: "a", bytes: 0.2 * MB });
  assert.equal(visitorDataUsedUp({ userId: "new", address: "a", isNew: true }), true, "2.1 MB is over a new account's 2 MB");
  assert.equal(visitorDataUsedUp({ userId: "old", address: "a" }), false, "2.1 MB is fine for an established member (4 MB)");
  recordVisitorBytes({ userId: null, address: "s", bytes: 5 * MB });
  assert.equal(Math.round(newMemberBytesToday() / MB * 10) / 10, 2.1, "only new accounts' data is in the shared count");
  const tomorrow = Date.now() + 24 * 60 * 60 * 1000;
  assert.equal(newMemberBytesToday(tomorrow), 0, "it starts again each day");
});
