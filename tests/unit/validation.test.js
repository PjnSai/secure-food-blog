// Unit tests: server-side validation (allow-lists and limits).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  extractYouTubeId, validateRecipe, validateEmail, validateName, isUuid, isHandle, escapeLike,
  searchTerm, pageNumber, validateComment,
} from "../../utils/validation.js";

const good = {
  title: "Simple paella", description: "A weeknight paella with chicken.",
  ingredients: ["300 g rice", "1 onion"], steps: ["Fry the onion.", "Add the rice."],
  prep_time: "10", cook_time: "30", servings: "4", tags: ["dinner"], video: "", allow_comments: "on",
};

test("YouTube links: only the 11-character id is kept", () => {
  for (const url of [
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://youtube.com/watch?v=dQw4w9WgXcQ&t=30s",
    "https://youtu.be/dQw4w9WgXcQ",
    "https://m.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://www.youtube.com/shorts/dQw4w9WgXcQ",
    "https://www.youtube.com/embed/dQw4w9WgXcQ",
  ]) assert.equal(extractYouTubeId(url), "dQw4w9WgXcQ", url);
  assert.equal(extractYouTubeId(""), null);
});

test("YouTube links: dangerous or foreign URLs are refused", () => {
  for (const url of [
    "javascript:alert(1)",
    "http://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://evil.com/watch?v=dQw4w9WgXcQ",
    "https://youtube.com.evil.com/watch?v=dQw4w9WgXcQ",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ\"><script>",
    "data:text/html,<script>alert(1)</script>",
  ]) assert.throws(() => extractYouTubeId(url), url);
});

test("valid recipe is accepted and normalised", () => {
  const r = validateRecipe(good);
  assert.equal(r.prepTime, 10);
  assert.deepEqual(r.tags, ["dinner"]);
  assert.equal(r.allowComments, true);
  assert.equal(r.videoId, null);
});

test("a single ingredient sent as a string is accepted", () => {
  assert.deepEqual(validateRecipe({ ...good, ingredients: "1 egg" }).ingredients, ["1 egg"]);
});

test("recipe text is NOT altered (escaping happens on output)", () => {
  const r = validateRecipe({ ...good, title: "Mac & Cheese <Grandma's>" });
  assert.equal(r.title, "Mac & Cheese <Grandma's>");
});

test("recipe limits and allow-lists are enforced", () => {
  assert.throws(() => validateRecipe({ ...good, title: "" }));
  assert.throws(() => validateRecipe({ ...good, title: "x".repeat(201) }));
  assert.throws(() => validateRecipe({ ...good, ingredients: [] }));
  assert.throws(() => validateRecipe({ ...good, ingredients: Array(61).fill("a") }));
  assert.throws(() => validateRecipe({ ...good, servings: "0" }));
  assert.throws(() => validateRecipe({ ...good, servings: "1; DROP TABLE recipes" }));
  assert.throws(() => validateRecipe({ ...good, prep_time: "-5" }));
  assert.throws(() => validateRecipe({ ...good, tags: ["<script>"] }));
  assert.throws(() => validateRecipe({ ...good, title: { $gt: "" } }));
});

test("email and name validation", () => {
  assert.equal(validateEmail(" a.b+c@example.co.uk "), "a.b+c@example.co.uk");
  assert.throws(() => validateEmail("not-an-email"));
  assert.throws(() => validateEmail("a@b.com\r\nBcc: x@y.com"));
  assert.equal(validateName("  Anne-Marie  ", "first name"), "Anne-Marie");
  assert.equal(validateName("Zoë", "first name"), "Zoë");
  assert.throws(() => validateName("<script>", "first name"));
});

test("ids, handles, search terms and paging", () => {
  assert.ok(isUuid("3f2504e0-4f89-41d3-9a0c-0305e82c3301"));
  assert.ok(!isUuid("1 OR 1=1"));
  assert.ok(!isUuid("1"));
  assert.ok(isHandle("cookab12cd34"));
  assert.ok(!isHandle("../admin"));
  assert.equal(escapeLike("50%_off\\"), "50\\%\\_off\\\\");
  assert.equal(searchTerm("x".repeat(500)).length, 100);
  assert.equal(pageNumber("3"), 3);
  assert.equal(pageNumber("-1"), 1);
  assert.equal(pageNumber("abc"), 1);
  assert.equal(pageNumber("99999"), 1);
});

test("comments are length limited", () => {
  assert.equal(validateComment("  Lovely!  "), "Lovely!");
  assert.throws(() => validateComment("   "));
  assert.throws(() => validateComment("x".repeat(1001)));
});
