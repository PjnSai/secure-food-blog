// What an account is using of its allowances, for the messages shown after
// every change and for the forms (so people see a limit coming, and know
// what deleting something frees).
import { db } from "../db/pool.js";
import { limit } from "./settings.js";
import { recipeTextBytes } from "./validation.js";

const MB = 1024 * 1024;

export const formatBytes = bytes => {
  const b = Math.max(0, Number(bytes) || 0);
  if (b < 1024) return `${b} bytes`;
  if (b < MB) return `${Math.round(b / 1024)} KB`;
  return `${Math.round((b / MB) * 100) / 100} MB`;
};

// Totals and today's/this hour's counts for one account.
export async function accountUsage(userId) {
  const { rows: [u] } = await db.query(`SELECT
      (SELECT COALESCE(SUM(size_bytes), 0) FROM images WHERE owner_id = $1)::bigint AS photo_bytes,
      (SELECT COUNT(*) FROM recipes WHERE user_id = $1)::int AS recipes,
      (SELECT COUNT(*) FROM recipes WHERE user_id = $1 AND created_at > NOW() - INTERVAL '24 hours')::int AS recipes_today,
      (SELECT COUNT(*) FROM recipes WHERE user_id = $1 AND created_at > NOW() - INTERVAL '1 hour')::int AS recipes_hour,
      (SELECT COUNT(*) FROM comments WHERE user_id = $1)::int AS comments,
      (SELECT COUNT(*) FROM comments WHERE user_id = $1 AND created_at > NOW() - INTERVAL '24 hours')::int AS comments_today,
      (SELECT COUNT(*) FROM comments WHERE user_id = $1 AND created_at > NOW() - INTERVAL '1 hour')::int AS comments_hour`,
  [userId]);
  return {
    photoBytes: Number(u.photo_bytes),
    photoMaxBytes: limit("maxUserImageMb") * MB,
    recipes: u.recipes, recipesMax: limit("maxRecipesPerUser"),
    recipesToday: u.recipes_today, recipesTodayMax: limit("dailyRecipes"),
    recipesHour: u.recipes_hour, recipesHourMax: limit("hourlyRecipes"),
    comments: u.comments, commentsMax: limit("maxCommentsPerUser"),
    commentsToday: u.comments_today, commentsTodayMax: limit("dailyComments"),
    commentsHour: u.comments_hour, commentsHourMax: limit("hourlyComments"),
  };
}

// The space one recipe takes: its photos (with thumbnails) and its text.
export async function recipeFootprint(recipe) {
  const names = [recipe.main_image, ...(recipe.extra_images ?? [])].filter(Boolean);
  const { rows: [p] } = await db.query(
    `SELECT COALESCE(SUM(size_bytes), 0)::bigint AS bytes FROM images
     WHERE name = ANY($1::text[]) OR thumb_of = ANY($1::text[])`, [names]);
  const photoBytes = Number(p.bytes);
  const textBytes = recipeTextBytes(recipe);
  return { photoBytes, textBytes, photos: names.length, total: photoBytes + textBytes };
}

// Bytes of these photos and their thumbnails (what deleting them frees).
export async function photosBytes(names) {
  if (!names.length) return 0;
  const { rows: [p] } = await db.query(
    `SELECT COALESCE(SUM(size_bytes), 0)::bigint AS bytes FROM images
     WHERE name = ANY($1::text[]) OR thumb_of = ANY($1::text[])`, [names]);
  return Number(p.bytes);
}

// "Photo space: 1.4 MB of 2 MB used (0.6 MB left). Recipes: 12 of 20."
export function usageLine(u, { comments = false } = {}) {
  const left = u.photoMaxBytes - u.photoBytes;
  const parts = [
    `Photo space: ${formatBytes(u.photoBytes)} of ${formatBytes(u.photoMaxBytes)} used (${formatBytes(left)} left).`,
    `Recipes: ${u.recipes} of ${u.recipesMax}.`,
  ];
  if (comments) parts.push(`Comments: ${u.comments} of ${u.commentsMax} (${u.commentsToday} of ${u.commentsTodayMax} today).`);
  const near = [];
  if (u.photoBytes >= u.photoMaxBytes * 0.8) near.push("photo space");
  if (u.recipes >= u.recipesMax * 0.8) near.push("recipes");
  if (comments && u.comments >= u.commentsMax * 0.8) near.push("comments");
  if (near.length) parts.push(`Nearly full: ${near.join(", ")}. Delete things you no longer need to make room.`);
  return parts.join(" ");
}
