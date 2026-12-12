-- Secure Food Blog schema (PostgreSQL 13+)
--
-- Design notes
-- * Primary keys are random UUIDs, so record counts and neighbouring ids
--   cannot be guessed from a URL. Access control never relies on this:
--   every route still checks ownership or role.
-- * Personal data (names, email) is encrypted with AES-256-GCM in the app.
--   email_hash is a keyed HMAC of the normalised email ("blind index") so an
--   account can be found with one indexed query without decrypting rows.
-- * audit_log is append-only for the application account (see roles.sql).
-- * Run this file as the database owner, then run roles.sql.

BEGIN;

CREATE TABLE users (
    user_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    handle             VARCHAR(32) NOT NULL UNIQUE,         -- public, random
    email_hash         CHAR(64)    NOT NULL UNIQUE,         -- HMAC-SHA256 hex
    email_enc          TEXT        NOT NULL,
    first_name_enc     TEXT        NOT NULL,
    last_name_enc      TEXT        NOT NULL,
    password_hash      TEXT        NOT NULL,
    role               VARCHAR(10) NOT NULL DEFAULT 'member'
                       CHECK (role IN ('member', 'admin')),
    status             VARCHAR(10) NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'suspended', 'banned')),
    suspended_until    TIMESTAMPTZ,
    email_verified     BOOLEAN     NOT NULL DEFAULT FALSE,
    verify_token_hash  CHAR(64),
    verify_token_prev_hash CHAR(64),                        -- the link before the newest one stays valid
    verify_expires     TIMESTAMPTZ,
    reset_token_hash   CHAR(64),
    reset_expires      TIMESTAMPTZ,
    failed_attempts    INTEGER     NOT NULL DEFAULT 0,
    locked_until       TIMESTAMPTZ,
    totp_secret_enc    TEXT,
    totp_enabled       BOOLEAN     NOT NULL DEFAULT FALSE,
    totp_last_step     BIGINT,                              -- blocks code replay
    failed_2fa         INTEGER     NOT NULL DEFAULT 0,      -- wrong second-factor codes since last pause/success
    failed_2fa_streak  INTEGER     NOT NULL DEFAULT 0,      -- consecutive wrong codes (NIST caps this at 100)
    twofa_locked_until TIMESTAMPTZ,                         -- code entry paused until then
    recovery_codes     TEXT[]      NOT NULL DEFAULT '{}',   -- keyed hashes, one use each
    deletion_requested_at TIMESTAMPTZ,
    terms_accepted_at  TIMESTAMPTZ,                         -- when the terms and privacy notice were accepted
    terms_version      VARCHAR(20),                         -- which version (utils/legal.js)
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_login_at      TIMESTAMPTZ,
    mailbox_hash       CHAR(64)                             -- HMAC of the inbox (you+x@ = you@): one account per inbox (migration 011)
);
CREATE UNIQUE INDEX users_verify_token_idx ON users (verify_token_hash) WHERE verify_token_hash IS NOT NULL;
CREATE UNIQUE INDEX users_verify_token_prev_idx ON users (verify_token_prev_hash) WHERE verify_token_prev_hash IS NOT NULL;
CREATE UNIQUE INDEX users_reset_token_idx  ON users (reset_token_hash)  WHERE reset_token_hash  IS NOT NULL;
CREATE INDEX users_mailbox_idx ON users (mailbox_hash) WHERE mailbox_hash IS NOT NULL;

CREATE TABLE recipes (
    recipe_id      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    title          VARCHAR(200)  NOT NULL,
    description    VARCHAR(2000) NOT NULL,
    ingredients    TEXT[] NOT NULL,
    steps          TEXT[] NOT NULL,
    prep_time      INTEGER NOT NULL CHECK (prep_time BETWEEN 0 AND 10000),
    cook_time      INTEGER NOT NULL CHECK (cook_time BETWEEN 0 AND 10000),
    servings       INTEGER NOT NULL CHECK (servings BETWEEN 1 AND 100),
    tags           TEXT[] NOT NULL DEFAULT '{}',
    main_image     VARCHAR(64) NOT NULL,
    extra_images   TEXT[] NOT NULL DEFAULT '{}',
    video_id       CHAR(11),                                 -- YouTube id only
    allow_comments BOOLEAN NOT NULL DEFAULT TRUE,
    is_hidden      BOOLEAN NOT NULL DEFAULT FALSE,           -- set by admins
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX recipes_user_idx    ON recipes (user_id);
-- Text search (migration 007): trigram indexes let ILIKE '%word%' use an index.
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE OR REPLACE FUNCTION recipe_ingredients_text(items TEXT[])
RETURNS TEXT LANGUAGE sql IMMUTABLE PARALLEL SAFE
AS $$ SELECT array_to_string(items, chr(31)) $$;
CREATE INDEX recipes_title_trgm_idx       ON recipes USING gin (title gin_trgm_ops);
CREATE INDEX recipes_description_trgm_idx ON recipes USING gin (description gin_trgm_ops);
CREATE INDEX recipes_ingredients_trgm_idx ON recipes USING gin (recipe_ingredients_text(ingredients) gin_trgm_ops);
CREATE INDEX recipes_created_idx ON recipes (created_at DESC);

CREATE TABLE comments (
    comment_id  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    recipe_id   UUID NOT NULL REFERENCES recipes(recipe_id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    body        VARCHAR(1000) NOT NULL,
    is_hidden   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX comments_recipe_idx ON comments (recipe_id, created_at);
CREATE INDEX comments_user_idx   ON comments (user_id, created_at);  -- daily comment limit

CREATE TABLE follows (
    follower_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    followee_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (follower_id, followee_id),
    CHECK (follower_id <> followee_id)
);

CREATE INDEX follows_followee_idx ON follows (followee_id);  -- follower counts on profiles

CREATE TABLE blocks (
    blocker_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    blocked_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (blocker_id, blocked_id),
    CHECK (blocker_id <> blocked_id)
);

CREATE TABLE reports (
    report_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reporter_id  UUID REFERENCES users(user_id) ON DELETE SET NULL,
    target_type  VARCHAR(10) NOT NULL CHECK (target_type IN ('recipe', 'comment', 'user')),
    target_id    UUID NOT NULL,
    reason       VARCHAR(500) NOT NULL,
    status       VARCHAR(10) NOT NULL DEFAULT 'open'
                 CHECK (status IN ('open', 'actioned', 'dismissed')),
    resolved_by  UUID REFERENCES users(user_id) ON DELETE SET NULL,
    resolved_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX reports_status_idx ON reports (status, created_at);
CREATE INDEX reports_reporter_idx ON reports (reporter_id) WHERE status = 'open';  -- open-report limit
-- One open report per person per item stops report spamming.
CREATE UNIQUE INDEX reports_one_open_idx ON reports (reporter_id, target_type, target_id) WHERE status = 'open';

-- One pending email OTP per user. Only a keyed hash (HMAC-SHA256 with the pepper) of the code is stored.
CREATE TABLE login_otps (
    user_id    UUID PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- "Trust this browser for 14 days" (members only). Only a hash of the
-- cookie value is stored.
CREATE TABLE trusted_devices (
    device_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash   CHAR(64) NOT NULL UNIQUE,
    label        VARCHAR(80) NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX trusted_devices_user_idx ON trusted_devices (user_id);

-- Major admin actions need a second admin once two or more admins exist.
CREATE TABLE admin_requests (
    request_id     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action         VARCHAR(20) NOT NULL
                   CHECK (action IN ('grant_admin', 'revoke_admin', 'delete_admin')),
    target_user_id UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    requested_by   UUID REFERENCES users(user_id) ON DELETE SET NULL,
    reason         VARCHAR(500) NOT NULL,
    status         VARCHAR(10) NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'approved', 'rejected', 'cancelled', 'expired')),
    decided_by     UUID REFERENCES users(user_id) ON DELETE SET NULL,
    decided_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at     TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '72 hours',
    -- Separation of duties enforced by the database as well as the app.
    CHECK (decided_by IS NULL OR status = 'cancelled' OR decided_by <> requested_by)
);
CREATE UNIQUE INDEX admin_requests_one_pending_idx
    ON admin_requests (target_user_id, action) WHERE status = 'pending';

-- Append-only audit trail. actor/target are stored as plain UUIDs (no
-- foreign key) so history survives account deletion.
CREATE TABLE audit_log (
    log_id     BIGSERIAL PRIMARY KEY,
    actor_id   UUID,
    action     VARCHAR(40) NOT NULL,
    target_id  UUID,
    details    JSONB NOT NULL DEFAULT '{}',
    ip_address VARCHAR(45),
    flagged    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX audit_log_created_idx ON audit_log (created_at DESC);
CREATE INDEX audit_log_flagged_idx ON audit_log (flagged, created_at DESC) WHERE flagged;
CREATE INDEX audit_log_target_idx  ON audit_log (target_id, created_at DESC) WHERE target_id IS NOT NULL;

-- Audit retention. The app account cannot DELETE from audit_log, so without
-- this the table would grow forever (a way to fill a small database). The
-- function runs with the owner's rights but only deletes rows older than a
-- hard floor (30 days; 90 days for flagged rows), at most 5000 per call, so
-- even a compromised app cannot use it to erase recent evidence.
CREATE FUNCTION purge_audit_log(keep_days INTEGER, keep_flagged_days INTEGER)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    removed INTEGER;
BEGIN
    IF keep_days IS NULL OR keep_flagged_days IS NULL OR keep_days < 30 OR keep_flagged_days < 90 THEN
        RAISE EXCEPTION 'audit retention is below the minimum (30 days, 90 days for flagged rows)';
    END IF;
    DELETE FROM public.audit_log
     WHERE log_id IN (
        SELECT log_id FROM public.audit_log
         WHERE (flagged = FALSE AND created_at < NOW() - make_interval(days => keep_days))
            OR (flagged = TRUE  AND created_at < NOW() - make_interval(days => keep_flagged_days))
         ORDER BY log_id
         LIMIT 5000);
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;
REVOKE ALL ON FUNCTION purge_audit_log(INTEGER, INTEGER) FROM PUBLIC;

-- Site-wide counters that must survive a restart (for example the daily
-- email budget, which protects the email provider's daily cap).
CREATE TABLE daily_counters (
    day   DATE        NOT NULL,
    name  VARCHAR(30) NOT NULL,
    count INTEGER     NOT NULL DEFAULT 0,
    PRIMARY KEY (day, name)
);

-- Limits and on/off switches an administrator may change (utils/limitConfig.js
-- lists which, and the allowed range of each).
CREATE TABLE site_settings (
    key        VARCHAR(40) PRIMARY KEY,
    value      INTEGER     NOT NULL,
    updated_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Uploaded photos. Stored in the database because free web hosts lose files
-- written to disk on every restart. The app caps each photo, each account's
-- total and the whole site's total (utils/limitConfig.js).
CREATE TABLE images (
    name         VARCHAR(60) PRIMARY KEY,                -- "<uuid>.<ext>", chosen by the server
    content_type VARCHAR(20) NOT NULL,
    data         BYTEA       NOT NULL,
    size_bytes   INTEGER     NOT NULL,
    owner_id     UUID REFERENCES users(user_id) ON DELETE CASCADE,
    thumb_of     VARCHAR(60) REFERENCES images(name) ON DELETE CASCADE,  -- set on a photo's small card thumbnail
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX images_owner_idx ON images (owner_id);
CREATE UNIQUE INDEX images_thumb_of_idx ON images (thumb_of) WHERE thumb_of IS NOT NULL;

-- Long-window rate-limit counters, saved so a restart doesn't reset them
-- (migration 007, utils/quotaState.js).
CREATE TABLE limiter_state (
    id       VARCHAR(40) PRIMARY KEY,
    entries  JSONB       NOT NULL,
    saved_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Session store used by connect-pg-simple.
CREATE TABLE "session" (
    sid    VARCHAR NOT NULL PRIMARY KEY,
    sess   JSON NOT NULL,
    expire TIMESTAMP(6) NOT NULL
);
CREATE INDEX session_expire_idx ON "session" (expire);
CREATE INDEX session_user_idx   ON "session" ((sess->>'userId'));   -- per-account session count / sign-out everywhere

COMMIT;

-- Saved recipes (migration 010). A save goes with its recipe or account.
CREATE TABLE saved_recipes (
    user_id    UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    recipe_id  UUID NOT NULL REFERENCES recipes(recipe_id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, recipe_id)
);
CREATE INDEX saved_recipes_recipe_idx ON saved_recipes (recipe_id);
CREATE INDEX saved_recipes_user_time_idx ON saved_recipes (user_id, created_at DESC);

-- "My activity" reads a member's own events (migration 010).
CREATE INDEX audit_log_actor_idx ON audit_log (actor_id, created_at DESC) WHERE actor_id IS NOT NULL;

-- Keeps each account's everyday recipe and comment events to the newest
-- keep_rows (at least 100). Security events and flagged rows are never
-- touched here; they follow purge_audit_log's floors.
CREATE FUNCTION prune_member_activity(keep_rows INTEGER)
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
