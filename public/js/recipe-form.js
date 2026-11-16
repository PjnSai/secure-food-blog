// Add / remove ingredient and step rows, and give quick feedback on image
// choice. The server re-checks everything, including the image bytes.
const ALLOWED = ["image/jpeg", "image/png", "image/gif", "image/webp"];
const MAX_BYTES = 5 * 1024 * 1024;

function addRow(list) {
  const template = list.querySelector(".list-row");
  const row = template.cloneNode(true);
  const field = row.querySelector("input, textarea");
  field.value = "";
  list.appendChild(row);
  field.focus();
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
  }
});

for (const input of document.querySelectorAll("input[type=file][data-max-files]")) {
  input.addEventListener("change", () => {
    const max = Number(input.dataset.maxFiles);
    const files = [...input.files];
    let problem = "";
    if (files.length > max) problem = `Choose at most ${max} photo(s).`;
    else if (files.some(f => !ALLOWED.includes(f.type))) problem = "Photos must be JPG, PNG, GIF or WebP.";
    else if (files.some(f => f.size > MAX_BYTES)) problem = "Each photo must be 5 MB or smaller.";
    input.setCustomValidity(problem);
    input.reportValidity();
  });
}
