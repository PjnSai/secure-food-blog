-- One account per inbox.
--
-- mailbox_hash is a keyed HMAC of the address with anything after a "+"
-- removed (and, for Gmail, the dots), so you+food@example.com and
-- you@example.com give the same value. Sign-up treats a match as "already
-- registered", which stops one inbox opening many accounts, each with its own
-- allowances. The app fills the column for new accounts, and housekeeping
-- fills it for older ones (it needs the app's key, so SQL can't).
BEGIN;

ALTER TABLE users ADD COLUMN IF NOT EXISTS mailbox_hash CHAR(64);
CREATE INDEX IF NOT EXISTS users_mailbox_idx ON users (mailbox_hash) WHERE mailbox_hash IS NOT NULL;

COMMIT;
