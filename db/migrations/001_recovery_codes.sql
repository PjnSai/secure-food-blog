-- Adds one-time recovery codes for authenticator-app users.
-- Only needed for databases created before this change (schema.sql already
-- includes it). Run as the database owner, e.g. in pgAdmin's Query Tool.
ALTER TABLE users ADD COLUMN IF NOT EXISTS recovery_codes TEXT[] NOT NULL DEFAULT '{}';
