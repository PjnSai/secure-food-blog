// My activity: one page where a member sees what they are using of every
// allowance, manages what takes up space (recipes, comments, saved recipes,
// follows, blocks) and reads their recent activity.
import express from "express";
import { db } from "../db/pool.js";
import { requireAuth } from "../middleware/auth.js";
import { limits } from "../middleware/rateLimit.js";
import { noStore } from "../middleware/securityHeaders.js";
import { limit } from "../utils/settings.js";
import { accountUsage, formatBytes } from "../utils/usage.js";
import { recipeTextBytes, pageNumber, isUuid } from "../utils/validation.js";
import { editsPerDay, editsPerHour, photoSavesPerDay, savesPerHour, savesPerDay } from "../utils/accountLimiters.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";

const router = express.Router();
router.use("/activity", requireAuth, noStore);

const LIST_PAGE = 25;          // rows per page in each list
const ACTIVITY_PAGE = 30;      // activity events per page
const BULK_MAX = 50;           // comments deleted in one go

// What each event in the activity list says. Anything not listed isn't shown.
const EVENTS = {
  "recipe.created": "Published a recipe",
  "recipe.updated": "Edited a recipe",
  "recipe.deleted": "Deleted a recipe",
  "comment.created": "Commented on a recipe",
  "comment.deleted": "Deleted a comment",
  "login.success": "Signed in",
  logout: "Signed out",
  "password.changed": "Changed your password",
  "password.reset_completed": "Reset your password",
  "2fa.totp_enabled": "Turned on an authenticator app",
  "2fa.totp_disabled": "Turned off the authenticator app",
  "2fa.recovery_codes_replaced": "Made new recovery codes",
  "2fa.recovery_code_used": "Signed in with a recovery code",
  "trusted_browser.added": "Trusted a browser",
  "trusted_browser.removed": "Stopped trusting a browser",
  "trusted_browser.removed_all": "Stopped trusting all browsers",
  "session.revoked_others": "Signed out everywhere else",
  "account.deletion_requested": "Asked for the account to be deleted",
  "account.deletion_cancelled": "Cancelled the account deletion",
};
const RECIPE_TARGET = new Set(["recipe.created", "recipe.updated", "comment.created"]);

// Bars and counts for the Usage section.
async function usageRows(userId) {
  const u = await accountUsage(userId);
  const { rows: [c] } = await db.query(`SELECT
      (SELECT COUNT(*) FROM saved_recipes WHERE user_id = $1)::int AS saved,
      (SELECT COUNT(*) FROM follows WHERE follower_id = $1)::int AS following,
      (SELECT COUNT(*) FROM blocks WHERE blocker_id = $1)::int AS blocked`, [userId]);
  const row = (label, used, max, show = v => String(v)) => ({
    label, used: show(used), max: show(max), pct: max > 0 ? Math.min(100, Math.round((used / max) * 100)) : 100,
  });
  return {
    kept: [
      row("Recipes", u.recipes, u.recipesMax),
      row("Photo space (photos and thumbnails)", u.photoBytes, u.photoMaxBytes, formatBytes),
      row("Comments", u.comments, u.commentsMax),
      row("Saved recipes", c.saved, limit("maxSavedRecipes")),
      row("Following", c.following, limit("maxFollowing")),
      row("Blocked", c.blocked, limit("maxBlocked")),
    ],
    timed: [
      row("New recipes this hour", u.recipesHour, u.recipesHourMax),
      row("New recipes today", u.recipesToday, u.recipesTodayMax),
      row("Recipe edits this hour", editsPerHour.used(userId), limit("hourlyRecipeEdits")),
      row("Recipe edits today", editsPerDay.used(userId), limit("dailyRecipeEdits")),
      row("Saves with new photos today", photoSavesPerDay.used(userId), limit("dailyPhotoSaves")),
      row("Comments this hour", u.commentsHour, u.commentsHourMax),
      row("Comments today", u.commentsToday, u.commentsTodayMax),
      row("Recipes saved this hour", savesPerHour.used(userId), limit("hourlySaves")),
      row("Recipes saved today", savesPerDay.used(userId), limit("dailySaves")),
    ],
  };
}

router.get("/activity", async (req, res) => {
  const userId = req.user.user_id;
  const maxPage = limit("maxBrowsePage");
  const rp = pageNumber(req.query.rpage, maxPage);
  const cp = pageNumber(req.query.cpage, maxPage);
  const sp = pageNumber(req.query.spage, maxPage);
  const ap = pageNumber(req.query.apage, maxPage);

  // Recipes, biggest first, with what each one takes (photos + text).
  const { rows: recipes } = await db.query(
    `SELECT r.recipe_id, r.title, r.description, r.ingredients, r.steps, r.created_at,
            1 + COALESCE(array_length(r.extra_images, 1), 0) AS photos,
            COALESCE((SELECT SUM(i.size_bytes) FROM images i
                      WHERE i.name = r.main_image OR i.name = ANY(r.extra_images)
                         OR i.thumb_of = r.main_image OR i.thumb_of = ANY(r.extra_images)), 0)::bigint AS photo_bytes
       FROM recipes r WHERE r.user_id = $1
      ORDER BY photo_bytes DESC, r.created_at DESC LIMIT $2 OFFSET $3`,
    [userId, LIST_PAGE + 1, (rp - 1) * LIST_PAGE]);
  for (const r of recipes) {
    r.textBytes = recipeTextBytes(r);
    r.total = Number(r.photo_bytes) + r.textBytes;
  }

  // Comments, oldest first (the usual ones to clear out).
  const { rows: comments } = await db.query(
    `SELECT c.comment_id, c.body, c.created_at, c.recipe_id, r.title
       FROM comments c JOIN recipes r ON r.recipe_id = c.recipe_id
      WHERE c.user_id = $1 ORDER BY c.created_at ASC, c.comment_id LIMIT $2 OFFSET $3`,
    [userId, LIST_PAGE + 1, (cp - 1) * LIST_PAGE]);

  // Saved recipes still visible to this person (hidden recipes and people
  // either side has blocked are left out).
  const { rows: saved } = await db.query(
    `SELECT s.recipe_id, s.created_at, r.title, u.handle
       FROM saved_recipes s JOIN recipes r ON r.recipe_id = s.recipe_id JOIN users u ON u.user_id = r.user_id
      WHERE s.user_id = $1 AND r.is_hidden = FALSE AND u.status = 'active'
        AND NOT EXISTS (SELECT 1 FROM blocks b WHERE (b.blocker_id = r.user_id AND b.blocked_id = $1) OR (b.blocker_id = $1 AND b.blocked_id = r.user_id))
      ORDER BY s.created_at DESC LIMIT $2 OFFSET $3`,
    [userId, LIST_PAGE + 1, (sp - 1) * LIST_PAGE]);

  const { rows: following } = await db.query(
    `SELECT u.handle FROM follows f JOIN users u ON u.user_id = f.followee_id
      WHERE f.follower_id = $1 ORDER BY u.handle LIMIT 200`, [userId]);
  const { rows: blocked } = await db.query(
    `SELECT u.handle FROM blocks b JOIN users u ON u.user_id = b.blocked_id
      WHERE b.blocker_id = $1 ORDER BY u.handle LIMIT 200`, [userId]);

  // The last 30 days of this person's own events (newest first).
  const { rows: events } = await db.query(
    `SELECT a.action, a.target_id, a.details, a.created_at, r.title AS recipe_title
       FROM audit_log a LEFT JOIN recipes r ON r.recipe_id = a.target_id AND a.action = ANY($4::text[])
      WHERE a.actor_id = $1 AND a.created_at > NOW() - INTERVAL '30 days' AND a.action = ANY($5::text[])
      ORDER BY a.created_at DESC, a.log_id DESC LIMIT $2 OFFSET $3`,
    [userId, ACTIVITY_PAGE + 1, (ap - 1) * ACTIVITY_PAGE, [...RECIPE_TARGET], Object.keys(EVENTS)]);

  const page = (rows, size) => ({ rows: rows.slice(0, size), hasNext: rows.length > size });
  res.render("activity.ejs", {
    usage: await usageRows(userId),
    recipes: { ...page(recipes, LIST_PAGE), page: rp },
    comments: { ...page(comments, LIST_PAGE), page: cp },
    saved: { ...page(saved, LIST_PAGE), page: sp },
    following, blocked,
    events: { ...page(events, ACTIVITY_PAGE), page: ap },
    EVENTS, RECIPE_TARGET, formatBytes, bulkMax: BULK_MAX,
    activityKeep: limit("activityRowsPerUser"),
  });
});

// Deletes several of your own comments at once (ticked on My activity).
router.post("/activity/comments/delete", limits.write, async (req, res) => {
  const ids = [].concat(req.body.ids ?? []).filter(isUuid).slice(0, BULK_MAX);
  if (!ids.length) {
    setFlash(req, "warning", "Tick the comments you want to delete first.");
    return res.redirect(303, "/activity#comments");
  }
  const { rowCount } = await db.query(
    "DELETE FROM comments WHERE user_id = $1 AND comment_id = ANY($2::uuid[])", [req.user.user_id, ids]);
  if (rowCount) await audit(req, "comment.deleted", { details: { count: rowCount } });
  const u = await accountUsage(req.user.user_id);
  setFlash(req, "success", `Deleted ${rowCount} comment${rowCount === 1 ? "" : "s"}. Comments: ${u.comments} of ${u.commentsMax} kept.`);
  return res.redirect(303, "/activity#comments");
});

export default router;
