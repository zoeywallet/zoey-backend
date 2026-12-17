-- Zoey Wallet - Phase 3C: server-side sessions for token revocation.
-- STATUS: PROPOSED. NOT APPLIED to any database. Requires your approval.
--
-- Recommended order:
--   1. Create a Neon *branch* of production and run this file against the branch.
--   2. Point a Vercel PREVIEW deployment at that branch with SESSION_REVOCATION_ENABLED=true; test.
--   3. Only then run it against production Neon, deploy, and set SESSION_REVOCATION_ENABLED=true.
-- Matches backend/models.py UserSession (SQLAlchemy would create the same table and index
-- names when the flag is on); running it by hand keeps the schema change explicit and reviewed.

BEGIN;

CREATE TABLE IF NOT EXISTS user_sessions (
    id              SERIAL PRIMARY KEY,
    user_id         INTEGER      NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sid_hash        VARCHAR(64)  NOT NULL,          -- SHA-256 of the session id; the id itself is never stored
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ  NOT NULL,
    revoked_at      TIMESTAMPTZ  NULL,
    revoked_reason  VARCHAR(20)  NULL               -- 'logout' | 'password_reset' | 'logout_all' | 'account_claimed'
);

CREATE UNIQUE INDEX IF NOT EXISTS ix_user_sessions_sid_hash   ON user_sessions (sid_hash);
CREATE        INDEX IF NOT EXISTS ix_user_sessions_user_id    ON user_sessions (user_id);
CREATE        INDEX IF NOT EXISTS ix_user_sessions_expires_at ON user_sessions (expires_at);

COMMIT;

-- ROLLBACK (only after setting SESSION_REVOCATION_ENABLED=false, which instantly restores
-- stateless sessions; tokens that carry a `sid` keep working because it is then ignored):
--   DROP TABLE IF EXISTS user_sessions;
--
-- HOUSEKEEPING (the app already purges a user's long-dead rows on each of their logins;
-- this catches users who never sign in again - e.g. a weekly Vercel Cron or manual run):
--   DELETE FROM user_sessions
--    WHERE expires_at < now() - interval '30 days'
--       OR (revoked_at IS NOT NULL AND revoked_at < now() - interval '30 days');
