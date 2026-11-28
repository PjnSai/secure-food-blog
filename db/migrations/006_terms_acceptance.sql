-- Records when each account accepted the terms and privacy notice, and which
-- version (utils/legal.js), as evidence of agreement at sign-up.
ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_version VARCHAR(20);
