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
    if (value.length >= 1) level = 1;
    if (value.length >= 12) level = 2;
    if (value.length >= 16) level = 3;
    if (value.length >= 20 || (value.length >= 14 && /\s/.test(value.trim()))) level = 4;
    meter.dataset.level = String(level);
    if (label) {
      label.textContent = ["", "Too short (12 characters minimum)", "OK", "Good", "Strong"][level];
    }
  });
}
