-- 0005_identity_session.sql
-- Additive identity/session schema extension for veil-server
-- (docs/architecture/03-server-api-and-storage-design.md §1.2).
--
-- Renumbered from the original 0004 because main (#91) already occupies
-- migration version 0004 with `0004_identity_roots_and_rosters.sql`;
-- `sqlx::migrate!` requires unique contiguous versions.
--
-- Migrations 0001..0004 remain byte-identical: this file ONLY adds columns,
-- CHECK constraints, and indexes via ALTER TABLE / CREATE INDEX IF NOT
-- EXISTS. It never re-creates accounts, sessions, device_public_keys, or
-- device_rosters (those tables already exist in 0001).
--
-- Strict lock ordering (L1..L5) for all multi-table transactions remains:
--   L1: accounts
--   L2: device_public_keys / device_rosters
--   L3: sessions
--
-- All SQLx queries against these tables MUST use bound parameters
-- ($1, $2, ...) only; SQL errors are mapped strictly by SQLSTATE without
-- leaking SQL text.

-- L1: accounts --------------------------------------------------------------
-- Root public key binding (32-byte Ed25519 user root signing key, nullable
-- until the account enrols its root key) and the monotonic root generation.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS root_public_key BYTEA;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS root_generation BIGINT NOT NULL DEFAULT 0;

ALTER TABLE accounts DROP CONSTRAINT IF EXISTS accounts_root_public_key_len;
ALTER TABLE accounts ADD CONSTRAINT accounts_root_public_key_len
    CHECK (root_public_key IS NULL OR octet_length(root_public_key) = 32);

ALTER TABLE accounts DROP CONSTRAINT IF EXISTS accounts_root_generation_nonneg;
ALTER TABLE accounts ADD CONSTRAINT accounts_root_generation_nonneg
    CHECK (root_generation >= 0);

-- L2: device_public_keys ----------------------------------------------------
-- Constrain the device lifecycle status to the canonical enum values.
ALTER TABLE device_public_keys DROP CONSTRAINT IF EXISTS device_public_keys_status_check;
ALTER TABLE device_public_keys ADD CONSTRAINT device_public_keys_status_check
    CHECK (status IN ('pending_approval', 'active', 'revoked'));

-- L3: sessions -------------------------------------------------------------------
-- Active-session lookup per account and expiry-based pruning indexes.
CREATE INDEX IF NOT EXISTS sessions_active_account_idx
    ON sessions (account_id)
    WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS sessions_expires_idx
    ON sessions (expires_at);
