-- Least-privilege database account for the web application.
--
-- Run as the database owner AFTER schema.sql (pgAdmin Query Tool or psql),
-- then give the role a password:
--   ALTER ROLE blog_app PASSWORD 'choose-a-strong-password';
--
-- The app connects as blog_app. It can read and change data but cannot
-- change the schema, create tables, or edit/delete the audit log. Even if
-- an attacker found a way to run SQL through the app, they could not erase
-- the record of what they did.

DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'blog_app') THEN
        CREATE ROLE blog_app LOGIN;
    END IF;
END
$$;

ALTER ROLE blog_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER ROLE blog_app SET statement_timeout = '5s';   -- slow-query DoS limit

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM blog_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO blog_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON
    users, recipes, comments, follows, blocks, reports,
    login_otps, admin_requests, trusted_devices, "session", daily_counters, site_settings, limiter_state
TO blog_app;

-- Photos: stored images are never edited, only added and removed.
GRANT SELECT, INSERT, DELETE ON images TO blog_app;

-- Lets the app delete OLD audit rows only (hard floor inside the function).
GRANT EXECUTE ON FUNCTION purge_audit_log(INTEGER, INTEGER) TO blog_app;
GRANT EXECUTE ON FUNCTION prune_member_activity(INTEGER) TO blog_app;

-- Saved recipes are added and removed, never edited.
GRANT SELECT, INSERT, DELETE ON saved_recipes TO blog_app;

-- Audit log: append and read only. No UPDATE, no DELETE, no TRUNCATE.
GRANT SELECT, INSERT ON audit_log TO blog_app;
GRANT USAGE ON SEQUENCE audit_log_log_id_seq TO blog_app;
