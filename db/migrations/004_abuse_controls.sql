-- Abuse controls (run as the database owner on a database created before
-- this change; new databases get all of this from schema.sql + roles.sql).
--
--  * per-account 2FA lockout columns
--  * daily_counters: site-wide counters that must survive restarts (email budget)
--  * site_settings: limits and kill switches an administrator may change
--  * indexes that keep profile, account and admin pages fast as tables grow
--  * purge_audit_log(): lets the app delete OLD audit rows only (see below)

BEGIN;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS failed_2fa         INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS failed_2fa_streak  INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS twofa_locked_until TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS daily_counters (
    day   DATE        NOT NULL,
    name  VARCHAR(30) NOT NULL,
    count INTEGER     NOT NULL DEFAULT 0,
    PRIMARY KEY (day, name)
);

CREATE TABLE IF NOT EXISTS site_settings (
    key        VARCHAR(40) PRIMARY KEY,
    value      INTEGER     NOT NULL,
    updated_by UUID REFERENCES users(user_id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Follower counts on every profile page used to scan the whole table.
CREATE INDEX IF NOT EXISTS follows_followee_idx ON follows (followee_id);
-- The admin user page lists audit entries about one account.
CREATE INDEX IF NOT EXISTS audit_log_target_idx ON audit_log (target_id, created_at DESC) WHERE target_id IS NOT NULL;
-- The Account page counts, and "sign out everywhere" deletes, a person's sessions.
CREATE INDEX IF NOT EXISTS session_user_idx ON "session" ((sess->>'userId'));

-- Audit retention. The app account cannot DELETE from audit_log, so it could
-- never remove old rows and the table would grow without limit (a way to fill
-- a small database). This function is owned by the database owner and runs
-- with the owner's rights, but it only deletes rows older than a hard floor
-- (30 days, or 90 days for flagged rows) and at most 5000 at a time (the app
-- calls it hourly), so even a compromised app cannot use it to erase recent
-- evidence.
CREATE OR REPLACE FUNCTION purge_audit_log(keep_days INTEGER, keep_flagged_days INTEGER)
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

-- Permissions for the app account (same lines as in roles.sql).
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'blog_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON daily_counters, site_settings TO blog_app;
        GRANT EXECUTE ON FUNCTION purge_audit_log(INTEGER, INTEGER) TO blog_app;
    END IF;
END
$$;

COMMIT;
