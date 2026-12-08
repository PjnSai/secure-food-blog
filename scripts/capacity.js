// Rough capacity estimate: how many people the app can serve on the free
// tiers (Render web service + Neon Postgres + Mailjet email) with the limits
// currently in force.
//
//   npm run capacity                          (free-tier profile)
//   DEPLOY_PROFILE=standard npm run capacity
//   CAP_HASH_MS=900 CAP_DB_MB=512 npm run capacity
//
// Measured on 4 Dec 2026 (one full CPU core): a page costs 3-5 ms of CPU and a
// password hash about 210 ms. Render's free instance has 0.1 CPU, so the
// defaults below are those figures x10.
//
// It is a back-of-envelope model, not a load test. Every assumption is
// printed, and the ones that depend on your deployment (CAP_*) can be
// overridden. Measure real figures (hash time on the host, database size)
// and replace the defaults.
import { resolveLimits } from "../utils/limitConfig.js";

const { profile, values: L } = resolveLimits(process.env);
const num = (name, fallback) => (Number.isFinite(Number(process.env[name])) && process.env[name] ? Number(process.env[name]) : fallback);

// ---- Provider figures (checked against the providers' pages; they change).
const A = {
  dbMb: num("CAP_DB_MB", 1024),            // Neon free: 1 GB per project (raised from 0.5 GB in Oct 2026). Use CAP_DB_MB=512 for Supabase or an older Neon project
  dbUsable: 0.8,                           // keep 20% headroom for indexes, bloat, sessions and audit log
  ramMb: num("CAP_RAM_MB", 512),           // Render free instance
  baseRamMb: num("CAP_BASE_RAM_MB", 150),  // Node + Express + pool at rest
  cuHours: num("CAP_CU_HOURS", 100),       // Neon free: 100 compute-unit-hours a month
  cu: num("CAP_CU", 0.25),                 // smallest compute size
  spinDownMin: 15,                         // Render free: sleeps after 15 min without requests
  visitMin: num("CAP_VISIT_MIN", 5),       // average length of one visit
  hashMb: 32,                              // scrypt N=2^15, r=8 (utils/passwords.js)
  hashMs: num("CAP_HASH_MS", 2100),        // time of ONE hash on the host (210 ms measured on a full core, x10 for 0.1 CPU)
  pageCpuMs: num("CAP_PAGE_CPU_MS", 45),   // CPU time of one page on the host (3-5 ms on a full core, x10)
  secondsPerPage: num("CAP_SECONDS_PER_PAGE", 20), // a person browsing opens a page about every 20 s
  outboundMbMonth: num("CAP_OUT_MB", 5 * 1024), // Render Hobby: 5 GB outbound a month
  firstVisitMb: num("CAP_FIRST_VISIT_MB", 1),   // new visitor: ~5 pages at ~30 KB, 21 KB CSS/JS, ~36 card thumbnails at ~10 KB, ~4 recipe photos at ~90 KB
  repeatVisitMb: num("CAP_REPEAT_VISIT_MB", 0.3), // returning visitor: browser keeps photos 7 days, CSS/JS 1 day
  photoKb: num("CAP_PHOTO_KB", 85),        // a photo after the browser shrinks it (1000 px, under 90 KB)
};
// ---- Per-person footprint in the database (bytes).
const TYPICAL = { recipes: 3, comments: 20, follows: 10 };
// Worst case: every per-account cap full, every recipe and comment at its
// largest allowed size (24,000 and 1,000 bytes of text, plus row overhead).
const WORST = { recipes: L.maxRecipesPerUser, comments: L.maxCommentsPerUser, follows: L.maxFollowing, recipeBytes: 24_000 * 1.3, commentBytes: 1_000 * 1.3 };
const BYTES = { user: 2500, recipe: 3500, comment: 450, follow: 120, session: 800, auditPerDay: 4 * 350 };
const dbPerPerson = ({ recipes, comments, follows, recipeBytes = BYTES.recipe, commentBytes = BYTES.comment }) =>
  BYTES.user + recipes * recipeBytes + comments * commentBytes + follows * BYTES.follow + BYTES.session
  + BYTES.auditPerDay * L.auditKeepDays * 0.3; // audit rows exist only while kept; most people create few
const mb = b => b / 1024 / 1024;

const out = [];
const row = (label, typical, worst, note = "") => out.push([label, String(typical), String(worst), note]);
const fmt = n => (Number.isFinite(n) ? Math.floor(n).toLocaleString("en-GB") : "n/a");

// 1. Database storage -> registered accounts. Photos live in the same
// database, so the site-wide photo cap is set aside first.
const usableTotal = A.dbMb * A.dbUsable;
const usable = Math.max(0, usableTotal - L.maxTotalImageMb);
row("Registered accounts (database size)", fmt(usable / mb(dbPerPerson(TYPICAL))), fmt(usable / mb(dbPerPerson(WORST))),
  `${usable.toFixed(0)} MB usable for rows (${usableTotal.toFixed(0)} MB minus ${L.maxTotalImageMb} MB set aside for photos); typical ${mb(dbPerPerson(TYPICAL)).toFixed(2)} MB each, worst ${mb(dbPerPerson(WORST)).toFixed(1)} MB`);

// 2. Email -> sign-ups a day and daily sign-ins that need an emailed code
const ordinary = L.emailDailyBudget - L.emailReserve;
row("New sign-ups per day (email budget)", fmt(ordinary), fmt(Math.min(ordinary, L.rateSignupSiteHour * 24)),
  `${ordinary} ordinary emails/day after the ${L.emailReserve} kept back for sign-in codes and security mail`);
row("Daily active people (email codes)", fmt(L.emailDailyBudget / 0.5), fmt(L.emailDailyBudget / 2),
  "typical: half sign in by email code, the rest use a trusted browser or an app; worst: 2 codes each");

// 3. Neon compute hours -> visits a day. The 60 s settings refresh keeps the
// database awake while the app is awake, so database hours ~ app-awake hours.
const hoursPerDay = Math.min(A.cuHours / A.cu / 31, L.dbAwakeMinutesPerDay / 60); // the app pauses at dbAwakeMinutesPerDay
const awakeFraction = hoursPerDay / 24;
const tHours = (A.spinDownMin + A.visitMin) / 60;
const spread = Math.max(0, -Math.log(1 - Math.min(awakeFraction, 0.999)) / tHours) * 24;
row("Visits per day (Neon compute hours)", fmt(spread * 3), fmt(spread),
  `app/database may be awake ~${hoursPerDay.toFixed(1)} h/day; typical assumes traffic bunched into a few hours, worst spread evenly all day`);
const visitsPerPerson = 1.5;
row("Daily active people (compute hours)", fmt(spread * 3 / visitsPerPerson), fmt(spread / visitsPerPerson),
  `${visitsPerPerson} visits per active person per day`);

// 3b. Render outbound data -> visits a day. Every byte sent counts,
// including photos served from memory, so photos decide this.
const outDay = Math.min(L.outMbPerDay, A.outboundMbMonth / 31);
row("Visits per day (Render 5 GB data a month)", fmt(outDay / A.repeatVisitMb), fmt(outDay / A.firstVisitMb),
  `${L.outMbPerDay} MB a day (x31 < 5 GB); typical = returning visitors (~${A.repeatVisitMb} MB), worst = all new (~${A.firstVisitMb} MB, mostly photos)`);

// 3c. CPU -> people using the site at the same moment
const pagesPerSec = 1000 / A.pageCpuMs;
row("People browsing at the same moment (CPU)", fmt(pagesPerSec * A.secondsPerPage * 0.5), fmt(pagesPerSec * A.secondsPerPage),
  `~${pagesPerSec.toFixed(0)} pages a second at 0.1 CPU, one page per person every ${A.secondsPerPage} s; typical keeps the CPU half free so pages stay quick`);
row("Database connections at once", String(L.dbPoolMax), String(L.dbPoolMax), "queries take a few ms, so 5 serve the CPU's whole page rate; more requests wait briefly in the pool");

// 3d. Browsing allowances (utils/visitors.js): how many people can use
// their WHOLE allowance in one day before the day's data runs out.
const signedOutShare = outDay * L.outSignedOutPct / 100;
row("Signed-out addresses using their whole preview a day", fmt(signedOutShare / Math.min(L.previewMbPerDay, A.firstVisitMb * 2)), fmt(signedOutShare / L.previewMbPerDay),
  `signed-out share ${signedOutShare.toFixed(0)} MB (${L.outSignedOutPct}%); preview ${L.previewPagesPerHour} pages an hour, ${L.previewPagesPerDay} a day, at most ${L.previewMbPerDay} MB`);
const membersShare = outDay * L.budgetMembersPct / 100;
row("Members using their whole data allowance a day", fmt(membersShare / (A.repeatVisitMb * 4)), fmt(membersShare / L.memberMbPerDay),
  `${membersShare.toFixed(0)} MB before the admins-only stage; typical member ~${(A.repeatVisitMb * 4).toFixed(1)} MB a day, worst ${L.memberMbPerDay} MB (then photo placeholders)`);
row("Members clicking as fast as allowed, at once (CPU)", fmt(pagesPerSec / (L.memberPagesPerMin / 60)), fmt(pagesPerSec / (L.memberPagesPerMin / 60)),
  `${L.memberPagesPerMin} pages a minute each is the most one account can ask for; real people open far fewer (see the CPU row above)`);

// 4. Memory -> bursts
const hashPeak = L.hashConcurrency * A.hashMb;
const uploadPeak = L.maxConcurrentUploads * (1 + L.maxExtraImages) * (L.maxImageKb / 1024);
const pageCachePeak = L.pageCacheEntries * 0.012; // ~12 KB a cached page
const ramPeak = A.baseRamMb + hashPeak + uploadPeak + L.photoCacheMb + pageCachePeak;
row("Peak memory", `${ramPeak.toFixed(0)} MB of ${A.ramMb} MB`, ramPeak < A.ramMb ? "fits" : "TOO HIGH",
  `base ${A.baseRamMb} + hashing ${hashPeak} + uploads ${uploadPeak.toFixed(0)} (all slots full) + photo cache ${L.photoCacheMb} + page cache ${pageCachePeak.toFixed(0)}`);

// 5. Sign-in throughput (scrypt is the CPU bottleneck)
const hashesPerMin = (60_000 / A.hashMs) * L.hashConcurrency;
row("Sign-ins/sign-ups per minute (hashing)", fmt(hashesPerMin), fmt(hashesPerMin / 2),
  `${A.hashMs} ms per hash x ${L.hashConcurrency} at once; extra requests queue (max ${L.hashQueueMax}) then get 503`);
row("Sign-in attempts a single address can make", `${L.rateLoginPer15Min} / 15 min`, `${L.rateLoginPer15Min * 4} / hour`, "per address, on top of the per-account lock");

// 6. Photos are stored in the database (table "images"), so they share its
// size, and every view of a photo that is not cached also counts against the
// provider's monthly data-transfer allowance (Neon free: 5 GB; browsers keep
// photos for 7 days, which keeps this low).
const typicalPersonMb = TYPICAL.recipes * 2 * A.photoKb / 1024; // a main photo and one extra per recipe
row("Photo storage (people with typical photos)", fmt(L.maxTotalImageMb / typicalPersonMb), fmt(L.maxTotalImageMb / L.maxUserImageMb),
  `${L.maxTotalImageMb} MB site cap (${L.maxUserImageMb} MB per account); typical ${typicalPersonMb.toFixed(1)} MB each at ${A.photoKb} KB a photo; worst = accounts that fill their allowance`
  + (L.maxTotalImageMb > usableTotal ? `; TOO HIGH: more than the ${usableTotal.toFixed(0)} MB usable` : ""));

const width = out.reduce((w, r) => r.map((c, i) => Math.max(w[i] ?? 0, c.length)), []);
console.log(`\nProfile: ${profile}\n`);
console.log(["Measure", "Typical", "Worst case"].map((h, i) => h.padEnd(width[i])).join("  ") + "  Notes");
for (const r of out) console.log(r.slice(0, 3).map((c, i) => c.padEnd(width[i])).join("  ") + "  " + r[3]);
const bottleneckDaily = Math.min(L.emailDailyBudget / 0.5, spread * 3 / visitsPerPerson, outDay / A.repeatVisitMb / visitsPerPerson);
console.log(`\nSummary (${profile}): about ${fmt(bottleneckDaily)} active people a day in a typical pattern, `
  + `${fmt(Math.min(L.emailDailyBudget / 2, spread / visitsPerPerson, outDay / A.firstVisitMb / visitsPerPerson))} if everything goes wrong at once; `
  + `up to ~${fmt(usable / mb(dbPerPerson(TYPICAL)))} registered accounts before the database fills.`);
console.log("These are estimates. Measure hash time and database size on your host and re-run with CAP_* values.\n");
