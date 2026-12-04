-- 007: keep free-tier budgets across restarts, and index text search.
--  * limiter_state: long-window rate-limit counters saved by housekeeping and
--    on shutdown (utils/quotaState.js), so a restart or the free host putting
--    the app to sleep doesn't hand out a fresh allowance.
--  * pg_trgm indexes: searching titles, descriptions and ingredients used to
--    read every recipe; with trigram indexes it reads only the matches.
-- After this migration, re-run db/roles.sql (it grants the new table).

CREATE TABLE IF NOT EXISTS limiter_state (
    id       VARCHAR(40) PRIMARY KEY,
    entries  JSONB       NOT NULL,
    saved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- array_to_string is only STABLE in general, but for a text[] and a fixed
-- separator it always gives the same result, so it can back an index. The
-- separator is a control character (chr 31) that search text and saved
-- ingredients can never contain (utils/validation.js stripHidden removes it).
CREATE OR REPLACE FUNCTION recipe_ingredients_text(items TEXT[])
RETURNS TEXT LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT array_to_string(items, chr(31)) $$;

CREATE INDEX IF NOT EXISTS recipes_title_trgm_idx       ON recipes USING gin (title gin_trgm_ops);
CREATE INDEX IF NOT EXISTS recipes_description_trgm_idx ON recipes USING gin (description gin_trgm_ops);
CREATE INDEX IF NOT EXISTS recipes_ingredients_trgm_idx ON recipes USING gin (recipe_ingredients_text(ingredients) gin_trgm_ops);
