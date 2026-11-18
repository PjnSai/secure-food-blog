-- Indexes for the per-account daily limits (comments) and the open-report
-- limit. Run as the database owner on databases created before this change.
CREATE INDEX IF NOT EXISTS comments_user_idx ON comments (user_id, created_at);
CREATE INDEX IF NOT EXISTS reports_reporter_idx ON reports (reporter_id) WHERE status = 'open';
