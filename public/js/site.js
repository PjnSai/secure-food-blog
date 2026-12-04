// Site-wide behaviour. Loaded as an external file because the Content
// Security Policy blocks inline scripts and inline event handlers.

// Mobile menu toggle.
const toggle = document.querySelector(".menu-toggle");
const nav = document.getElementById("site-nav");
if (toggle && nav) {
  toggle.addEventListener("click", () => {
    const open = nav.classList.toggle("open");
    toggle.setAttribute("aria-expanded", String(open));
  });
}

// Ask before destructive actions: <form data-confirm="Delete this recipe?">
document.addEventListener("submit", event => {
  const message = event.target.dataset?.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

// Password strength meter (guidance only; the server enforces the rules).
for (const input of document.querySelectorAll("input[data-strength]")) {
  const meter = document.getElementById(input.dataset.strength);
  const label = document.getElementById(`${input.dataset.strength}-label`);
  if (!meter) continue;
  input.addEventListener("input", () => {
    const value = input.value;
    let level = 0;
    const words = value.trim().split(/\s+/).filter(w => w.length >= 3).length;
    if (value.length >= 1) level = 1;
    const min = Number(input.getAttribute("minlength")) || 8;
    if (value.length >= min) level = 2;
    if (value.length >= 16 || (value.length >= 12 && words >= 2)) level = 3;
    if (value.length >= 20 || (value.length >= 16 && words >= 3)) level = 4;
    meter.dataset.level = String(level);
    if (label) {
      label.textContent = ["", `Too short (${Number(input.getAttribute("minlength")) || 8} characters minimum)`, "OK - longer is stronger", "Good", "Strong"][level];
    }
  });
}

// "Show" button on every password field (NIST/NCSC: let people check what
// they typed instead of guessing, which reduces lock-outs).
for (const input of document.querySelectorAll('input[type="password"]')) {
  const wrap = document.createElement("div");
  wrap.className = "password-wrap";
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  const button = document.createElement("button");
  button.type = "button";
  button.className = "password-toggle";
  button.textContent = "Show";
  button.setAttribute("aria-label", "Show password");
  button.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    button.textContent = show ? "Hide" : "Show";
    button.setAttribute("aria-label", show ? "Hide password" : "Show password");
  });
  wrap.appendChild(button);
}

// Recipe videos load only when asked for. The id is checked again here (the
// server stores only 11-character YouTube ids), and the player is built with
// DOM calls, never by inserting HTML.
for (const box of document.querySelectorAll("[data-video]")) {
  const id = box.dataset.video;
  const button = box.querySelector("[data-play-video]");
  if (!button || !/^[A-Za-z0-9_-]{11}$/.test(id)) continue;
  button.addEventListener("click", () => {
    const frame = document.createElement("iframe");
    frame.src = `https://www.youtube-nocookie.com/embed/${id}?autoplay=1`;
    frame.title = "Recipe video";
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin allow-presentation");
    frame.setAttribute("referrerpolicy", "strict-origin-when-cross-origin");
    frame.setAttribute("allow", "autoplay; encrypted-media; picture-in-picture");
    frame.allowFullscreen = true;
    box.replaceChildren(frame);
  });
}

// Print button (recovery codes).
for (const button of document.querySelectorAll("[data-print]")) {
  button.addEventListener("click", () => window.print());
}

// After a recipe is saved or the person signs out, remove any saved
// recipe drafts from this browser.
if (document.body.dataset.clearDrafts !== undefined) {
  try {
    for (const key of Object.keys(localStorage)) if (key.startsWith("recipe-draft:")) localStorage.removeItem(key);
  } catch { /* storage unavailable */ }
}
