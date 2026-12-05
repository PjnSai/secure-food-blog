// Public profiles, following, blocking and the personal feed.
import express from "express";
import { db } from "../db/pool.js";
import { requireAuth, backToActivity } from "../middleware/auth.js";
import { limits } from "../middleware/rateLimit.js";
import { findByHandle, displayName } from "../db/users.js";
import { isHandle, pageNumber } from "../utils/validation.js";
import { limit } from "../utils/settings.js";
import { audit } from "../utils/audit.js";
import { setFlash } from "../utils/flash.js";

const router = express.Router();

const notFound = res => res.status(404).render("error.ejs", {
  title: "Not found", message: "We couldn't find that cook.",
});

router.param("handle", (req, res, next, value) => (isHandle(value) ? next() : notFound(res)));

async function relationship(viewerId, ownerId) {
  if (!viewerId || viewerId === ownerId) return { following: false, blockedByMe: false, blockedMe: false };
  const { rows } = await db.query(
    `SELECT
       EXISTS (SELECT 1 FROM follows WHERE follower_id = $1 AND followee_id = $2) AS following,
       EXISTS (SELECT 1 FROM blocks  WHERE blocker_id  = $1 AND blocked_id  = $2) AS "blockedByMe",
       EXISTS (SELECT 1 FROM blocks  WHERE blocker_id  = $2 AND blocked_id  = $1) AS "blockedMe"`,
    [viewerId, ownerId],
  );
  return rows[0];
}

router.get("/u/:handle", async (req, res) => {
  const owner = await findByHandle(req.params.handle);
  const viewerId = req.user?.user_id ?? null;
  const isAdmin = req.user?.role === "admin";
  if (!owner || (owner.status !== "active" && !isAdmin && owner.user_id !== viewerId)) return notFound(res);

  const rel = await relationship(viewerId, owner.user_id);
  // Someone you've blocked can't see your profile. They get the same page as
  // for a missing account, so they can't tell they've been blocked.
  if (rel.blockedMe && !isAdmin) return notFound(res);

  const isSelf = viewerId === owner.user_id;
  const page = pageNumber(req.query.page, limit("maxBrowsePage"));
  const pageSize = limit("recipesPerPage");
  const { rows: recipes } = rel.blockedByMe
    ? { rows: [] }
    : await db.query(
        `SELECT recipe_id, title, description, main_image, prep_time, cook_time, is_hidden
         FROM recipes WHERE user_id = $1 AND ($2 OR is_hidden = FALSE)
         ORDER BY created_at DESC LIMIT $3 OFFSET $4`,
        [owner.user_id, isSelf, pageSize + 1, (page - 1) * pageSize],
      );
  const { rows: counts } = await db.query(
    `SELECT (SELECT COUNT(*) FROM follows WHERE followee_id = $1)::int AS followers,
            (SELECT COUNT(*) FROM follows WHERE follower_id = $1)::int AS following`,
    [owner.user_id],
  );

  res.render("profile.ejs", {
    profile: {
      id: owner.user_id,
      handle: owner.handle,
      name: displayName(owner),
      joined: owner.created_at,
      status: owner.status,
      ...counts[0],
    },
    recipes: recipes.slice(0, pageSize).map(r => ({ ...r, handle: owner.handle })),
    hasNext: recipes.length > pageSize,
    page,
    rel,
    isSelf,
  });
});

async function targetUser(req, res) {
  const target = await findByHandle(req.params.handle);
  if (!target || target.status !== "active") {
    notFound(res);
    return null;
  }
  if (target.user_id === req.user.user_id) {
    setFlash(req, "warning", "You can't do that to your own account.");
    res.redirect(303, `/u/${target.handle}`);
    return null;
  }
  return target;
}

router.post("/u/:handle/follow", requireAuth, limits.write, async (req, res) => {
  const target = await targetUser(req, res);
  if (!target) return;
  const { rows: [{ n: followingCount }] } = await db.query("SELECT COUNT(*)::int AS n FROM follows WHERE follower_id = $1", [req.user.user_id]);
  if (followingCount >= limit("maxFollowing")) {
    setFlash(req, "warning", `You can follow up to ${limit("maxFollowing")} cooks. Unfollow someone first.`);
    return res.redirect(303, `/u/${target.handle}`);
  }
  // No follow if either person has blocked the other.
  const { rowCount } = await db.query(
    `INSERT INTO follows (follower_id, followee_id)
     SELECT $1, $2 WHERE NOT EXISTS (
       SELECT 1 FROM blocks WHERE (blocker_id = $1 AND blocked_id = $2) OR (blocker_id = $2 AND blocked_id = $1))
     ON CONFLICT DO NOTHING`,
    [req.user.user_id, target.user_id],
  );
  setFlash(req, "success", `${rowCount ? "You're now following this cook." : "Nothing changed."} Following: ${followingCount + (rowCount ? 1 : 0)} of ${limit("maxFollowing")}.`);
  res.redirect(303, `/u/${target.handle}`);
});

router.post("/u/:handle/unfollow", requireAuth, limits.write, async (req, res) => {
  const target = await targetUser(req, res);
  if (!target) return;
  await db.query("DELETE FROM follows WHERE follower_id = $1 AND followee_id = $2", [req.user.user_id, target.user_id]);
  const { rows: [{ n }] } = await db.query("SELECT COUNT(*)::int AS n FROM follows WHERE follower_id = $1", [req.user.user_id]);
  setFlash(req, "success", `Unfollowed. Following: ${n} of ${limit("maxFollowing")}.`);
  res.redirect(303, backToActivity(req) ?? `/u/${target.handle}`);
});

router.post("/u/:handle/block", requireAuth, limits.write, async (req, res) => {
  const target = await targetUser(req, res);
  if (!target) return;
  const { rows: [{ n: blockedCount }] } = await db.query("SELECT COUNT(*)::int AS n FROM blocks WHERE blocker_id = $1", [req.user.user_id]);
  if (blockedCount >= limit("maxBlocked")) {
    setFlash(req, "warning", `You can block up to ${limit("maxBlocked")} accounts. Unblock someone first, or report accounts that break the rules.`);
    return res.redirect(303, `/u/${target.handle}`);
  }
  await db.query(
    "INSERT INTO blocks (blocker_id, blocked_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
    [req.user.user_id, target.user_id],
  );
  // Blocking also removes any follow in either direction.
  await db.query(
    "DELETE FROM follows WHERE (follower_id = $1 AND followee_id = $2) OR (follower_id = $2 AND followee_id = $1)",
    [req.user.user_id, target.user_id],
  );
  await audit(req, "user.blocked", { targetId: target.user_id });
  setFlash(req, "success", "Blocked. They can no longer see your profile, recipes or comment on your recipes.");
  res.redirect(303, `/u/${target.handle}`);
});

router.post("/u/:handle/unblock", requireAuth, limits.write, async (req, res) => {
  const target = await targetUser(req, res);
  if (!target) return;
  await db.query("DELETE FROM blocks WHERE blocker_id = $1 AND blocked_id = $2", [req.user.user_id, target.user_id]);
  setFlash(req, "success", "Unblocked.");
  res.redirect(303, backToActivity(req) ?? `/u/${target.handle}`);
});

router.get("/feed", requireAuth, async (req, res) => {
  const page = pageNumber(req.query.page, limit("maxBrowsePage"));
  const pageSize = limit("recipesPerPage");
  const { rows } = await db.query(
    `SELECT r.recipe_id, r.title, r.description, r.main_image, r.prep_time, r.cook_time, u.handle
     FROM follows f
     JOIN recipes r ON r.user_id = f.followee_id
     JOIN users u ON u.user_id = r.user_id
     WHERE f.follower_id = $1 AND r.is_hidden = FALSE AND u.status = 'active'
     ORDER BY r.created_at DESC LIMIT $2 OFFSET $3`,
    [req.user.user_id, pageSize + 1, (page - 1) * pageSize],
  );
  res.render("feed.ejs", { recipes: rows.slice(0, pageSize), hasNext: rows.length > pageSize, page });
});

export default router;
