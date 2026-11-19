-- Photos stored in the database (run as the database owner on a database
-- created before this change; new databases get all of this from
-- schema.sql + roles.sql).
--
-- Why: free web hosts (Render free) have an ephemeral disk, so files written
-- to public/uploads vanish on every restart or redeploy. The database is the
-- one place that persists on the free tier. Photos are small (the app caps
-- each one, each account and the whole site: see utils/limitConfig.js).
--
-- After running this, run scripts/import-uploads.js once if you have photos
-- from an earlier version in public/uploads/ that you want to keep.

BEGIN;

CREATE TABLE IF NOT EXISTS images (
    name         VARCHAR(60) PRIMARY KEY,                -- "<uuid>.<ext>", chosen by the server
    content_type VARCHAR(20) NOT NULL,
    data         BYTEA       NOT NULL,
    size_bytes   INTEGER     NOT NULL,
    owner_id     UUID REFERENCES users(user_id) ON DELETE CASCADE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS images_owner_idx ON images (owner_id);

-- Permissions for the app account (same line as in roles.sql). No UPDATE:
-- stored images never change.
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'blog_app') THEN
        GRANT SELECT, INSERT, DELETE ON images TO blog_app;
    END IF;
END
$$;

COMMIT;
