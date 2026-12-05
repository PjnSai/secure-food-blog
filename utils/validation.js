// Server-side input validation (allow-lists and length limits).
// Validation decides what data is ACCEPTED. It is not the XSS defence:
// text is stored as typed and escaped by EJS when it is displayed.

export class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.expose = true; // safe to show to the user
  }
}

const fail = message => { throw new ValidationError(message); };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const isUuid = value => typeof value === "string" && UUID_RE.test(value);

export const HANDLE_RE = /^[a-z0-9]{3,32}$/;
export const isHandle = value => typeof value === "string" && HANDLE_RE.test(value);

const EMAIL_RE = /^[^\s@<>()"',;:]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/i;
// Letters from any language, spaces, apostrophes and hyphens.
const NAME_RE = /^[\p{L}][\p{L}\p{M}' -]{0,49}$/u;

export const ALLOWED_TAGS = Object.freeze({
  vegan: "Vegan",
  vegetarian: "Vegetarian",
  "gluten-free": "Gluten-free",
  "dairy-free": "Dairy-free",
  breakfast: "Breakfast",
  lunch: "Lunch",
  dinner: "Dinner",
  dessert: "Dessert",
  quick: "Under 30 minutes",
});

// Invisible characters that can disguise text: control characters (other
// than tab and line breaks) and the Unicode bidirectional overrides and
// isolates (U+202A-202E, U+2066-2069), which can make "gpj.exe" display as
// "exe.jpg" or reverse a comment's meaning, plus U+200B and U+FEFF. Joiners
// (U+200C/U+200D, needed by emoji and some scripts) and the ordinary
// left/right marks are kept. This isn't the XSS defence (escaping on output
// is); it stops spoofing.
// eslint-disable-next-line no-control-regex
const HIDDEN_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F​‪-‮⁦-⁩﻿]/g;
export const stripHidden = value => value.replace(HIDDEN_CHARS, "");
const asString = value => (typeof value === "string" ? stripHidden(value) : "");
const toList = value => (Array.isArray(value) ? value : value === undefined ? [] : [value]);

export function validateEmail(email) {
  const value = asString(email).trim();
  if (value.length > 254 || !EMAIL_RE.test(value)) fail("Enter a valid email address.");
  return value;
}

export function validateName(name, label) {
  const value = asString(name).trim().replace(/\s+/g, " ");
  if (!NAME_RE.test(value)) fail(`Enter your ${label} using letters, spaces, hyphens or apostrophes.`);
  return value;
}

function boundedInt(value, label, min, max) {
  const text = asString(value).trim();
  const number = Number(text);
  if (!/^\d+$/.test(text) || number < min || number > max) {
    fail(`${label} must be a whole number between ${min} and ${max}.`);
  }
  return number;
}

function textList(values, label, maxItems, maxLength) {
  const items = toList(values).map(asString).map(v => v.trim()).filter(Boolean);
  if (items.length < 1) fail(`Add at least one ${label}.`);
  if (items.length > maxItems) fail(`You can add up to ${maxItems} ${label}s.`);
  if (items.some(item => item.length > maxLength)) fail(`Each ${label} must be ${maxLength} characters or fewer.`);
  return items;
}

// Accepts the common YouTube link formats and returns only the 11-character
// video id. Only the id is stored, and the page builds the embed URL
// itself, so no user-supplied URL is ever placed in the page.
export function extractYouTubeId(input) {
  const value = asString(input).trim();
  if (!value) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    fail("Enter a full YouTube link, or leave the video field empty.");
  }
  const host = url.hostname.toLowerCase().replace(/^www\.|^m\./, "");
  let id = null;
  if (url.protocol !== "https:") id = null;
  else if (host === "youtu.be") id = url.pathname.slice(1);
  else if (host === "youtube.com" || host === "youtube-nocookie.com") {
    if (url.pathname === "/watch") id = url.searchParams.get("v");
    else {
      const match = url.pathname.match(/^\/(?:embed|shorts|live)\/([^/]+)/);
      id = match ? match[1] : null;
    }
  }
  if (!id || !/^[A-Za-z0-9_-]{11}$/.test(id)) fail("Only YouTube video links (https) are supported.");
  return id;
}

// Text sizes. Characters are what people see; bytes are what the database
// stores (an emoji is up to 4 bytes), so each piece of text also has a byte
// cap. Together they keep a full account small enough for 200 full accounts
// to fit the free 1 GB database (docs/limits.md, Per-account storage).
export const TEXT_LIMITS = {
  title: 120,
  description: 1000,
  ingredients: 40,
  ingredientChars: 150,
  steps: 25,
  stepChars: 600,
  recipeBytes: 24_000,   // all of a recipe's text together
  commentChars: 500,
  commentBytes: 1000,
};
export const textBytes = value => Buffer.byteLength(String(value ?? ""), "utf8");
export const recipeTextBytes = r =>
  textBytes(r.title) + textBytes(r.description) + [...(r.ingredients ?? []), ...(r.steps ?? [])].reduce((n, v) => n + textBytes(v), 0);

export function validateRecipe(body) {
  const L = TEXT_LIMITS;
  const title = asString(body.title).trim();
  if (title.length < 3 || title.length > L.title) fail(`The title must be between 3 and ${L.title} characters.`);
  const description = asString(body.description).trim();
  if (description.length < 10 || description.length > L.description) {
    fail(`The description must be between 10 and ${L.description} characters.`);
  }
  const tags = [...new Set(toList(body.tags).map(asString))];
  if (tags.some(tag => !Object.hasOwn(ALLOWED_TAGS, tag))) fail("Choose tags from the list.");

  const ingredients = textList(body.ingredients, "ingredient", L.ingredients, L.ingredientChars);
  const steps = textList(body.steps, "step", L.steps, L.stepChars);
  const bytes = recipeTextBytes({ title, description, ingredients, steps });
  if (bytes > L.recipeBytes) {
    fail(`This recipe's text is ${Math.ceil(bytes / 1024)} KB; the most is ${Math.floor(L.recipeBytes / 1024)} KB (emoji and some symbols count as several characters). Shorten it a little.`);
  }
  return {
    title,
    description,
    ingredients,
    steps,
    prepTime: boundedInt(body.prep_time, "Preparation time", 0, 10000),
    cookTime: boundedInt(body.cook_time, "Cooking time", 0, 10000),
    servings: boundedInt(body.servings, "Servings", 1, 100),
    tags,
    videoId: extractYouTubeId(body.video),
    allowComments: body.allow_comments === "on",
  };
}

export function validateComment(text) {
  const value = asString(text).trim();
  const L = TEXT_LIMITS;
  if (value.length < 1 || value.length > L.commentChars) fail(`Comments must be between 1 and ${L.commentChars} characters.`);
  if (textBytes(value) > L.commentBytes) fail("That comment is too long once emoji are counted. Shorten it a little.");
  return value;
}

export function validateReason(text, label = "reason") {
  const value = asString(text).trim();
  if (value.length < 5 || value.length > 500) fail(`Give a ${label} of 5 to 500 characters.`);
  return value;
}

export function searchTerm(query) {
  return asString(query).trim().slice(0, 100);
}

export function pageNumber(query, max = 1000) {
  const n = Number.parseInt(asString(query), 10);
  return Number.isInteger(n) && n >= 1 && n <= max ? n : 1;
}

// Escape % and _ so a search for "50%" is literal, not a wildcard.
export const escapeLike = value => value.replace(/[\\%_]/g, char => `\\${char}`);
