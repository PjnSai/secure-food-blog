-- Keeps the previous email-confirmation link valid when a new one is sent, so
-- someone who clicks an older email (after trying to sign in again, say) is not
-- told the link is dead. Only the two newest links work; one before that is dropped.
ALTER TABLE users ADD COLUMN IF NOT EXISTS verify_token_prev_hash CHAR(64);
CREATE UNIQUE INDEX IF NOT EXISTS users_verify_token_prev_idx ON users (verify_token_prev_hash) WHERE verify_token_prev_hash IS NOT NULL;
