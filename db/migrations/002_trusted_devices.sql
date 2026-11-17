-- Adds "Trust this browser for 14 days" (members only).
-- Run as the database owner (pgAdmin Query Tool) on each database.
-- Safe to run more than once.
CREATE TABLE IF NOT EXISTS trusted_devices (
    device_id    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    token_hash   CHAR(64) NOT NULL UNIQUE,          -- SHA-256 of the cookie value
    label        VARCHAR(80) NOT NULL,              -- e.g. "Chrome on Windows"
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS trusted_devices_user_idx ON trusted_devices (user_id);

GRANT SELECT, INSERT, UPDATE, DELETE ON trusted_devices TO blog_app;
