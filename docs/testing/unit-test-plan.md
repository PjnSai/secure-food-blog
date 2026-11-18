# System unit test plan

Unit tests check individual functions without a database or web server.
Run with `npm run test:unit`. Automated results below are from 18 Nov 2026 (145 of 145 tests passed). The tests were validated by deliberately breaking the code they protect: see [test-validation.md](test-validation.md).

| ID | Unit | Test | Expected | File | Result |
|---|---|---|---|---|---|
| UT-01 | AES-GCM | Encrypt then decrypt | Original text returned | `crypto.test.js` || Pass (17 Nov 2026) |
| UT-02 | AES-GCM | Encrypt the same value twice | Different ciphertexts (random IV) | `crypto.test.js` || Pass (17 Nov 2026) |
| UT-03 | AES-GCM | Change one byte / wrong key / wrong column | Decryption throws | `crypto.test.js` || Pass (17 Nov 2026) |
| UT-04 | Blind index | Email in different case/spacing; different key | Same index; different index | `crypto.test.js` || Pass (17 Nov 2026) |
| UT-05 | Tokens | Random token and its hash | 43-char token, hash differs from token | `crypto.test.js` || Pass (17 Nov 2026) |
| UT-06 | Masking | `maskEmail("pujan@example.com")` | `p****@example.com` | `crypto.test.js` || Pass (17 Nov 2026) |
| UT-07 | TOTP | RFC 6238 Appendix B vectors | Exact codes match | `totp.test.js` || Pass (17 Nov 2026) |
| UT-08 | TOTP | Codes at -1, 0, +1, -3 steps | First three accepted, last refused | `totp.test.js` || Pass (17 Nov 2026) |
| UT-09 | TOTP | Same code twice | Second refused (replay) | `totp.test.js` || Pass (17 Nov 2026) |
| UT-10 | TOTP | Malformed codes | Refused | `totp.test.js` || Pass (17 Nov 2026) |
| UT-11 | Passwords | Hash and verify | scrypt format; right password true, wrong false; salt makes each hash different | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-12 | Passwords | Wrong pepper | Fails | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-13 | Passwords | Two 81-char passwords differing in the last character | Not interchangeable (every character counts) | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-14 | Password policy (NIST/NCSC) | Too short, too long, site name, own name/email/handle; three random words, lower case only, emoji | First five refused; last three accepted (no composition rules) | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-15 | Breach check | Known breached password | Only 5 hash characters sent; detected | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-16 | Breach check | Service down | Error (fails closed) | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-17 | CSRF | Correct, missing, wrong, array token | Pass, 403, 403, 403 | `csrf.test.js` || Pass (17 Nov 2026) |
| UT-18 | CSRF | Same-site, other-site, `null` Origin, cross-site fetch | Pass, 403, 403, 403 | `csrf.test.js` || Pass (17 Nov 2026) |
| UT-19 | Headers | Security headers middleware | Framing denied; CSP without unsafe-inline | `security-headers.test.js` || Pass (17 Nov 2026) |
| UT-20 | Rate limiter | Limit, separate keys, window reset, full table | Blocks after limit; resets; fails closed | `rate-limiter.test.js` || Pass (17 Nov 2026) |
| UT-21 | Images | PNG/JPEG/GIF/WebP signatures; script/PHP/SVG | Detected; rejected | `images.test.js` || Pass (17 Nov 2026) |
| UT-22 | Images | `../../index.js` as a stored name | Rejected | `images.test.js` || Pass (17 Nov 2026) |
| UT-23 | Validation | YouTube URL formats | Only the 11-char id returned | `validation.test.js` || Pass (17 Nov 2026) |
| UT-24 | Validation | `javascript:`, `http:`, look-alike domains, injected quotes | Refused | `validation.test.js` || Pass (17 Nov 2026) |
| UT-25 | Validation | Recipe limits, tag allow-list, non-string input | Refused | `validation.test.js` || Pass (17 Nov 2026) |
| UT-26 | Validation | Text with `&` and `<` | Stored unchanged (escaped only on output) | `validation.test.js` || Pass (17 Nov 2026) |
| UT-27 | Validation | Email header injection, names, UUIDs, handles, paging | Correct accept/refuse | `validation.test.js` || Pass (17 Nov 2026) |
| UT-28 | Passwords | Old-settings hash; malformed or foreign hashes | Flagged for upgrade; never verify (no crash) | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-29 | One-time codes | Keyed hash of a code; wrong code; wrong key | Matches only the right code with the right key | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-30 | Images | JPEG with GPS metadata; malformed JPEG | GPS removed, image data kept; malformed file left unchanged | `images.test.js` || Pass (17 Nov 2026) |
| UT-31 | Passwords | Same password typed with composed vs decomposed accents | Both verify (NFC normalisation) | `passwords.test.js` || Pass (17 Nov 2026) |
| UT-32 | Rate limiter | Six attempts with a limit of 2; check without counting | Only the first refusal is marked for logging; checking doesn't use up attempts | `rate-limiter.test.js` || Pass (18 Nov 2026) |
| UT-33 | Rate limiter | IPv4, IPv4-in-IPv6 and several IPv6 addresses; two addresses in one /64 through the middleware | IPv6 grouped by /64 (one shared limit), other networks separate | `rate-limiter.test.js` || Pass (18 Nov 2026) |
| UT-34 | Images | Width and height of PNG, GIF, JPEG and WebP headers; truncated headers | Correct sizes; unreadable headers give no size (and are refused) | `images.test.js` || Pass (18 Nov 2026) |
