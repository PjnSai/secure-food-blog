-- Saved recipes, and the "My activity" page.
--
-- saved_recipes: a member's bookmarks. A save goes with its recipe or account
-- (ON DELETE CASCADE); housekeeping removes saves of recipes an admin has hidden
-- for 30 days. Each account keeps at most maxSavedRecipes.
--
-- prune_member_activity(): "My activity" reads a member's own recipe and
-- comment events from audit_log. To keep 200 full accounts inside the free
-- database, each account keeps only its newest keep_rows of those everyday
-- events. Security events (sign-ins, password, two-factor, admin actions) and
-- anything flagged are never touched here; they follow purge_audit_log's
-- floors. The function runs with the owner's rights, refuses to keep fewer
-- than 100 rows, and only removes the listed everyday actions.
BEGIN;

CREATE TABLE IF NOT EXISTS saved_recipes (
    user_id    UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    recipe_id  UUID NOT NULL REFERENCES recipes(recipe_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, recipe_id)
);
CREATE INDEX IF NOT EXISTS saved_recipes_recipe_idx ON saved_recipes (recipe_id);
CREATE INDEX IF NOT EXISTS saved_recipes_user_time_idx ON saved_recipes (user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS audit_log_actor_idx ON audit_log (actor_id, created_at DESC) WHERE actor_id IS NOT NULL;

CREATE OR REPLACE FUNCTION prune_member_activity(keep_rows INTEGER)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    removed INTEGER;
BEGIN
    IF keep_rows IS NULL OR keep_rows < 100 THEN
        RAISE EXCEPTION 'activity rows kept per account is below the minimum (100)';
    END IF;
    DELETE FROM public.audit_log
     WHERE log_id IN (
        SELECT log_id FROM (
            SELECT log_id, row_number() OVER (PARTITION BY actor_id ORDER BY created_at DESC, log_id DESC) AS rn
              FROM public.audit_log
             WHERE actor_id IS NOT NULL AND flagged = FALSE
               AND action IN ('recipe.created', 'recipe.updated', 'recipe.deleted', 'comment.created', 'comment.deleted')
        ) ranked
         WHERE rn > keep_rows
         LIMIT 5000);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;
REVOKE ALL ON FUNCTION prune_member_activity(INTEGER) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'blog_app') THEN
        GRANT SELECT, INSERT, DELETE ON saved_recipes TO blog_app;
        GRANT EXECUTE ON FUNCTION prune_member_activity(INTEGER) TO blog_app;
    END IF;
END
$$;

COMMIT;
