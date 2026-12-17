-- Zoey Wallet - auth release (Option B): one-time 6-digit email codes.
-- STATUS: PROPOSED. NOT APPLIED to any database. Requires explicit approval for each target.
--
-- Additive and backward-compatible: one new table, no change to any existing table or row.
-- The running production code (03efe96) and the Phase 3 code never read or write it, so it can be
-- applied before the release is deployed. It is only used once AUTH_EMAIL_CODES=true is set.
-- backend/database.init_db() never creates this table on Postgres (schema "verify" mode); this file is the
-- only way it is created there.
--
-- Contents: no email addresses, no IP addresses, no codes. code_hmac is HMAC-SHA256 keyed from SECRET_KEY
-- over "purpose|user_id|email|code". Rows are short-lived (10-minute codes) and safe to delete at any time.
--
-- Target guard: run through tools/auth_release/apply_migration.py, which refuses any endpoint other than the
-- one passed with --expect-endpoint and refuses the protected rehearsal database.

BEGIN;

CREATE TABLE IF NOT EXISTS auth_codes (
    id             SERIAL       PRIMARY KEY,
    user_id        INTEGER      NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose        VARCHAR(20)  NOT NULL,
    code_hmac      VARCHAR(64)  NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL,
    expires_at     TIMESTAMPTZ  NOT NULL,
    attempts       INTEGER      NOT NULL DEFAULT 0,
    consumed_at    TIMESTAMPTZ  NULL,
    superseded_at  TIMESTAMPTZ  NULL,
    CONSTRAINT ck_auth_codes_purpose  CHECK (purpose IN ('verify_email', 'reset_password')),
    CONSTRAINT ck_auth_codes_attempts CHECK (attempts >= 0)
);

CREATE INDEX IF NOT EXISTS ix_auth_codes_user_purpose ON auth_codes (user_id, purpose);
CREATE INDEX IF NOT EXISTS ix_auth_codes_expires_at  ON auth_codes (expires_at);
-- At most one live code per (user, purpose), even under concurrent requests.
CREATE UNIQUE INDEX IF NOT EXISTS ux_auth_codes_one_live ON auth_codes (user_id, purpose)
    WHERE consumed_at IS NULL AND superseded_at IS NULL;

COMMIT;

-- VERIFY (read-only):
--   SELECT column_name, data_type, is_nullable FROM information_schema.columns
--    WHERE table_name = 'auth_codes' ORDER BY ordinal_position;
--   SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'auth_codes' ORDER BY indexname;
--   SELECT count(*) FROM auth_codes;   -- 0 right after creation
--
-- ROLLBACK (only after AUTH_EMAIL_CODES has been set back to false, which restores the Phase 3 link flow;
-- outstanding codes simply stop existing, no account is affected):
--   DROP TABLE IF EXISTS auth_codes;
--
-- HOUSEKEEPING (optional):
--   DELETE FROM auth_codes WHERE expires_at < now() - interval '7 days';
