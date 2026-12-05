// Recipe form helpers. Everything here is a convenience: the server checks
// all fields and every image again.
const ALLOWED = ["image/jpeg", "image/png", "image/gif", "image/webp"];
const box = document.getElementById("usage-box");
const KB = 1024;
// The server's limits, read from the page (with safe defaults).
const PHOTO_MAX = (Number(box?.dataset.photoMaxKb) || 90) * KB;
const THUMB_MAX = (Number(box?.dataset.thumbMaxKb) || 12) * KB;
const MAX_SIDE = 1000;
const THUMB_SIDE = 360;

// ---------------------------------------------------------------- rows

function addRow(list) {
  const row = list.querySelector(".list-row").cloneNode(true);
  const field = row.querySelector("input, textarea");
  field.value = "";
  list.appendChild(row);
  field.focus();
  return field;
}

document.addEventListener("click", event => {
  const add = event.target.closest("[data-add-row]");
  if (add) {
    addRow(document.getElementById(add.dataset.addRow));
    return;
  }
  const remove = event.target.closest("[data-remove-row]");
  if (remove) {
    const list = remove.closest(".dynamic-list");
    if (list.querySelectorAll(".list-row").length > 1) remove.closest(".list-row").remove();
    else list.querySelector("input, textarea").value = "";
    saveDraft();
  }
});

// ---------------------------------------------------------------- photos
// Photos are shrunk in the browser before upload: at most 1000 px and just
// under the server's limit (90 KB on the free tier), as JPEG, so 2 MB of
// photo space holds about 20 photos. A small thumbnail (about 10 KB) is
// made for recipe cards. This also converts iPhone HEIC photos where the
// browser can read them, and drops location metadata. The server checks
// every file again.

async function toJpeg(bitmap, side, maxBytes, startFactor = 1) {
  const scale = Math.min(1, side / Math.max(bitmap.width, bitmap.height));
  const canvas = document.createElement("canvas");
  const ctx = canvas.getContext("2d");
  let blob = null;
  for (const factor of [startFactor, 0.8, 0.65, 0.5, 0.4]) {
    canvas.width = Math.max(1, Math.round(bitmap.width * scale * factor));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale * factor));
    ctx.fillStyle = "#fff"; // transparent PNGs get a white background
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    for (const quality of [0.82, 0.7, 0.58, 0.46]) {
      blob = await new Promise(resolve => canvas.toBlob(resolve, "image/jpeg", quality));
      if (blob && blob.size <= maxBytes) return blob;
    }
  }
  return blob && blob.size <= maxBytes ? blob : null;
}

// Returns { photo, thumb } (thumb may be null).
async function prepare(file) {
  const base = file.name.replace(/\.[^.]+$/, "");
  try {
    const bitmap = await createImageBitmap(file);
    const thumbBlob = await toJpeg(bitmap, THUMB_SIDE, THUMB_MAX - 512);
    const thumb = thumbBlob ? new File([thumbBlob], `${base}-small.jpg`, { type: "image/jpeg" }) : null;
    if (file.type === "image/gif") return { photo: file, thumb }; // keep animations as they are
    const blob = await toJpeg(bitmap, MAX_SIDE, PHOTO_MAX - 2 * KB);
    return { photo: blob ? new File([blob], `${base}.jpg`, { type: "image/jpeg" }) : file, thumb };
  } catch {
    return { photo: file, thumb: null }; // the browser can't read it; the checks below explain why
  }
}

// Bytes of new photos (with thumbnails) chosen in each input.
const chosen = { main_image: 0, extra_images: 0 };

const fmt = bytes => (bytes < 1024 * 1024 ? `${Math.round(bytes / 1024)} KB` : `${Math.round(bytes / 1024 / 1024 * 100) / 100} MB`);
const enc = new TextEncoder();

// "After saving" line under the allowance box: what this recipe will use
// and what will be left. Warns (and stops the form) if the photos won't fit.
function updateUsage() {
  if (!box || !form) return;
  const used = Number(box.dataset.photoUsed);
  const max = Number(box.dataset.photoMax);
  let freeing = 0;
  if (chosen.main_image) freeing += Number(box.dataset.mainBytes) || 0;
  for (const tick of form.querySelectorAll('input[name="delete_images"]:checked')) freeing += Number(tick.dataset.bytes) || 0;
  const adding = chosen.main_image + chosen.extra_images;
  const text = ["title", "description"].map(n => form.elements[n]?.value ?? "")
    .concat([...form.querySelectorAll('[name="ingredients"], [name="steps"]')].map(f => f.value))
    .reduce((n, v) => n + enc.encode(v.trim()).length, 0);
  const after = used - freeing + adding;
  const line = box.querySelector("[data-usage-live]");
  const textMax = Number(box.dataset.textMax);
  line.hidden = false;
  line.textContent = `This change: new photos ${fmt(adding)}${freeing ? `, frees ${fmt(freeing)}` : ""}; text ${fmt(text)} of ${fmt(textMax)}. `
    + `After saving, photo space: ${fmt(Math.max(0, after))} of ${fmt(max)} (${fmt(Math.max(0, max - after))} left).`;
  const over = after > max;
  const main = document.getElementById("main_image");
  if (over) line.textContent += " That's more than your photo space: remove photos here or delete something else first.";
  line.classList.toggle("alert", over || text > textMax);
  line.classList.toggle("alert-error", over || text > textMax);
  main?.setCustomValidity(over ? "Not enough photo space for these photos." : "");
}

for (const input of document.querySelectorAll("input[type=file][data-max-files]")) {
  input.addEventListener("change", async () => {
    const max = Number(input.dataset.maxFiles);
    const status = document.getElementById(`${input.id}-status`);
    input.setCustomValidity("");
    if (status) status.textContent = input.files.length ? "Preparing photos..." : "";

    const prepared = await Promise.all([...input.files].map(prepare));
    const files = prepared.map(p => p.photo);
    const thumbs = prepared.map(p => p.thumb);
    const thumbInput = document.getElementById(input.dataset.thumbs);
    if (typeof DataTransfer === "function") {
      const transfer = new DataTransfer();
      files.forEach(f => transfer.items.add(f));
      input.files = transfer.files;
      if (thumbInput) {
        // Thumbnails are only sent when every photo has one (they pair by order).
        const small = new DataTransfer();
        if (thumbs.every(Boolean)) thumbs.forEach(t => small.items.add(t));
        thumbInput.files = small.files;
      }
    }

    let problem = "";
    if (files.length > max) problem = `Choose at most ${max} photo(s).`;
    else if (files.some(f => !ALLOWED.includes(f.type))) problem = "Photos must be JPG, PNG, GIF or WebP.";
    else if (files.some(f => f.size > PHOTO_MAX)) problem = `Each photo must be ${fmt(PHOTO_MAX)} or smaller (GIFs aren't shrunk; use a JPG or PNG).`;
    input.setCustomValidity(problem);
    if (problem) input.reportValidity();
    chosen[input.name] = problem ? 0 : files.reduce((n, f) => n + f.size, 0) + (thumbs.every(Boolean) ? thumbs.reduce((n, t) => n + t.size, 0) : 0);
    if (status) status.textContent = problem || (files.length ? files.map(f => fmt(f.size)).join(", ") + " ready." : "");
    updateUsage();
  });
}

// ---------------------------------------------------------------- drafts
// The text of the form is saved in this browser as you type, so nothing is
// lost if the page is closed or you're signed out for inactivity. Photos
// aren't saved. The draft is removed once the recipe is saved, or when you
// sign out.

const form = document.getElementById("recipeForm");
const draftKey = form ? `recipe-draft:${form.getAttribute("action")}` : null;
const FIELDS = ["title", "description", "prep_time", "cook_time", "servings", "video"];

function readForm() {
  const data = {};
  for (const name of FIELDS) data[name] = form.elements[name]?.value ?? "";
  data.ingredients = [...form.querySelectorAll('[name="ingredients"]')].map(f => f.value);
  data.steps = [...form.querySelectorAll('[name="steps"]')].map(f => f.value);
  data.tags = [...form.querySelectorAll('[name="tags"]:checked')].map(f => f.value);
  data.allow_comments = form.elements.allow_comments?.checked ?? true;
  return data;
}

function fillList(listId, name, values) {
  const list = document.getElementById(listId);
  const rows = list.querySelectorAll(".list-row");
  rows.forEach((row, i) => { if (i > 0) row.remove(); });
  const first = list.querySelector(`[name="${name}"]`);
  first.value = values[0] ?? "";
  for (const value of values.slice(1)) addRow(list).value = value;
}

function restore(data) {
  for (const name of FIELDS) if (form.elements[name]) form.elements[name].value = data[name] ?? "";
  if (data.ingredients?.length) fillList("ingredient-list", "ingredients", data.ingredients);
  if (data.steps?.length) fillList("step-list", "steps", data.steps);
  for (const box of form.querySelectorAll('[name="tags"]')) box.checked = data.tags?.includes(box.value) ?? false;
  if (form.elements.allow_comments) form.elements.allow_comments.checked = data.allow_comments !== false;
}

function saveDraft() {
  if (!form) return;
  try {
    localStorage.setItem(draftKey, JSON.stringify({ savedAt: Date.now(), data: readForm() }));
  } catch { /* storage full or disabled: drafts are optional */ }
}

if (form) {
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem(draftKey) ?? "null"); } catch { saved = null; }
  const banner = document.getElementById("draft-banner");
  const differs = saved && JSON.stringify(saved.data) !== JSON.stringify(readForm());
  if (banner && differs) {
    banner.hidden = false;
    banner.querySelector("[data-draft-time]").textContent = new Date(saved.savedAt).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
    banner.querySelector("[data-draft-restore]").addEventListener("click", () => {
      restore(saved.data);
      banner.hidden = true;
    });
    banner.querySelector("[data-draft-discard]").addEventListener("click", () => {
      try { localStorage.removeItem(draftKey); } catch { /* ignore */ }
      banner.hidden = true;
    });
  }
  let timer;
  form.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(saveDraft, 500);
  });
}

// Keep the "after saving" line up to date as the text or photos change.
if (form && box) {
  form.addEventListener("input", updateUsage);
  form.addEventListener("change", updateUsage);
  updateUsage();
}
