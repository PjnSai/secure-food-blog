// Per-account counters that aren't rows in the database (edits, photo saves,
// recipe saves). Shared by the routes that count them and the My activity
// page that shows them. Windows of 15 minutes or more are saved across
// restarts (utils/quotaState.js), keyed by their id.
import { RateLimiter } from "./rateLimiter.js";
import { limit } from "./settings.js";

const HOUR = 60 * 60_000;
const DAY = 24 * HOUR;

export const editsPerDay = new RateLimiter({ windowMs: DAY, max: () => limit("dailyRecipeEdits"), id: "recipe-edits-day" });
export const editsPerHour = new RateLimiter({ windowMs: HOUR, max: () => limit("hourlyRecipeEdits"), id: "recipe-edits-hour" });
// Recipe saves that carry photos (the hourly limit is limits.upload).
export const photoSavesPerDay = new RateLimiter({ windowMs: DAY, max: () => limit("dailyPhotoSaves"), id: "photo-saves-day" });
// Saving recipes to your list (bookmarks).
export const savesPerHour = new RateLimiter({ windowMs: HOUR, max: () => limit("hourlySaves"), id: "saves-hour" });
export const savesPerDay = new RateLimiter({ windowMs: DAY, max: () => limit("dailySaves"), id: "saves-day" });
