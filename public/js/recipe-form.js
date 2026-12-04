// Recipe form helpers. Everything here is a convenience: the server checks
// all fields and every image again.
const ALLOWED = ["image/jpeg", "image/png", "image/gif", "image/webp"];
const MAX_BYTES = 5 * 1024 * 1024;
const MAX_SIDE = 1600;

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
// Large phone photos are shrunk in the browser before upload (max 1600px,
// JPEG, lower quality or size if needed to get under TARGET_BYTES). Photos are
// stored in a small database and every view counts against the free host's
// monthly data allowance, so they are kept to about 400 KB (the server
// refuses anything over its own limit, 600 KB on the free tier). This also
// converts iPhone HEIC photos where the browser can read them, and drops
// location metadata.
const TARGET_BYTES = 400 * 1024;

async function shrink(file) {
  if (file.type === "image/gif") return file; // keep animations as they are
  const small = file.size <= TARGET_BYTES && ALLOWED.includes(file.type);
  try {
    const bitmap = await createImageBitmap(file);
    const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
    if (small && scale === 1) return file;
    const canvas = document.createElement("canvas");
    const ctx = canvas.getContext("2d");
    // Try full size at good quality first; if the result is still too big,
    // lower the quality, then the size.
    let blob = null;
    for (const factor of [1, 0.75, 0.55]) {
      canvas.width = Math.round(bitmap.width * scale * factor);
      canvas.height = Math.round(bitmap.height * scale * factor);
      ctx.fillStyle = "#fff"; // transparent PNGs get a white background
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
      for (const quality of [0.85, 0.7, 0.55]) {
        blob = await new Promise(resolve => canvas.toBlob(resolve, "image/jpeg", quality));
        if (!blob || blob.size <= TARGET_BYTES) break;
      }
      if (!blob || blob.size <= TARGET_BYTES) break;
    }
    if (!blob) return file;
    const name = file.name.replace(/\.[^.]+$/, "") + ".jpg";
    return new File([blob], name, { type: "image/jpeg" });
  } catch {
    return file; // the browser can't read it; the checks below explain why
  }
}

for (const input of document.querySelectorAll("input[type=file][data-max-files]")) {
  input.addEventListener("change", async () => {
    const max = Number(input.dataset.maxFiles);
    const status = document.getElementById(`${input.id}-status`);
    input.setCustomValidity("");
    if (status) status.textContent = input.files.length ? "Preparing photos..." : "";

    const files = await Promise.all([...input.files].map(shrink));
    if (typeof DataTransfer === "function") {
      const transfer = new DataTransfer();
      files.forEach(f => transfer.items.add(f));
      input.files = transfer.files;
    }

    let problem = "";
    if (files.length > max) problem = `Choose at most ${max} photo(s).`;
    else if (files.some(f => !ALLOWED.includes(f.type))) problem = "Photos must be JPG, PNG, GIF or WebP.";
    else if (files.some(f => f.size > MAX_BYTES)) problem = "Each photo must be 5 MB or smaller.";
    input.setCustomValidity(problem);
    if (problem) input.reportValidity();
    if (status) status.textContent = problem || (files.length ? `${files.length} photo(s) ready.` : "");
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
