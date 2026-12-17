-- Zoey Wallet - Phase 3D: shared counters for authentication rate limiting.
-- STATUS: PROPOSED. NOT APPLIED to any database. Requires your approval.
--
-- Recommended order (same as the Phase 3C user_sessions migration):
--   1. Create a Neon *branch* of production and run this file against the branch.
--   2. Point a Vercel PREVIEW deployment at that branch with RATE_LIMIT_STORE=database
--      (and CLIENT_IP_HEADER=x-vercel-forwarded-for); test sign-in limits there.
--   3. Only then run it against production Neon, deploy, and set the same two variables.
-- Matches backend/models.py AuthRateLimit (SQLAlchemy would create the same table and
-- index when RATE_LIMIT_STORE=database); running it by hand keeps the change explicit.
--
-- Contents: no personal data. key_hash is HMAC-SHA256(SECRET_KEY, "scope|kind|value"),
-- so raw IP addresses and email addresses are never stored. Rows live ~2 windows.

BEGIN;

CREATE TABLE IF NOT EXISTS auth_rate_limits (
    key_hash      VARCHAR(64)  NOT NULL,
    window_start  BIGINT       NOT NULL,        -- epoch seconds, start of a fixed window
    hits          INTEGER      NOT NULL DEFAULT 0,
    expires_at    BIGINT       NOT NULL,        -- epoch seconds; row can be deleted after this
    PRIMARY KEY (key_hash, window_start)
);

CREATE INDEX IF NOT EXISTS ix_auth_rate_limits_expires_at ON auth_rate_limits (expires_at);

COMMIT;

-- ROLLBACK (after setting RATE_LIMIT_STORE=memory, which restores per-instance limits at once):
--   DROP TABLE IF EXISTS auth_rate_limits;
--
-- HOUSEKEEPING (the app already deletes expired rows opportunistically):
--   DELETE FROM auth_rate_limits WHERE expires_at < extract(epoch from now());
