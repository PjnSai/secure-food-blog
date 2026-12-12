// Browser check for the sign-up, sign-in and forgot-password forms
// (server side: utils/captcha.js). The form's data-pow attribute holds a
// puzzle "salt|challenge|max|signature": find the number n (0..max) for which
// SHA-256("salt:n") equals the challenge. It starts as soon as the page loads,
// so it's usually done before the person has finished typing. If they press
// the button first, the form waits for the answer and then sends itself.

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const W = new Uint32Array(64);
const H = new Uint32Array(8);

// SHA-256 of a short ASCII string (under 56 characters: one block), into H.
function sha256Ascii(text) {
  W.fill(0);
  const length = text.length;
  for (let i = 0; i < length; i++) W[i >> 2] |= text.charCodeAt(i) << (24 - (i % 4) * 8);
  W[length >> 2] |= 0x80 << (24 - (length % 4) * 8);
  W[15] = length * 8;
  for (let i = 16; i < 64; i++) {
    const a = W[i - 15], b = W[i - 2];
    const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
    const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a;
  let e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] = a + 0x6a09e667; H[1] = b + 0xbb67ae85; H[2] = c + 0x3c6ef372; H[3] = d + 0xa54ff53a;
  H[4] = e + 0x510e527f; H[5] = f + 0x9b05688c; H[6] = g + 0x1f83d9ab; H[7] = h + 0x5be0cd19;
}

function solve(puzzle, done) {
  const [salt, challenge, maxText] = puzzle.split("|");
  const max = Number(maxText);
  const target = new Uint32Array(8);
  for (let i = 0; i < 8; i++) target[i] = parseInt(challenge.slice(i * 8, i * 8 + 8), 16);
  let n = 0;
  const step = () => {
    // Work in short bursts so the page stays responsive.
    const stop = Math.min(max, n + 20000);
    for (; n <= stop; n++) {
      sha256Ascii(`${salt}:${n}`);
      if (H[0] === target[0] && H[1] === target[1] && H[2] === target[2] && H[3] === target[3]
          && H[4] === target[4] && H[5] === target[5] && H[6] === target[6] && H[7] === target[7]) {
        return done(`${puzzle}|${n}`);
      }
    }
    if (n > max) return done(null);
    return setTimeout(step, 0);
  };
  step();
}

for (const form of document.querySelectorAll("form[data-pow]")) {
  const puzzle = form.dataset.pow;
  const field = form.querySelector('input[name="_pow"]');
  const status = form.querySelector(".check-status");
  if (!puzzle || !field) continue;
  let answer = null;
  let waiting = false;
  solve(puzzle, result => {
    answer = result;
    field.value = result ?? "";
    if (waiting) {
      if (status) status.textContent = "";
      form.submit();
    }
  });
  form.addEventListener("submit", event => {
    if (event.defaultPrevented || answer) return;
    event.preventDefault();
    waiting = true;
    if (status) status.textContent = "Finishing a quick security check...";
  });
}
