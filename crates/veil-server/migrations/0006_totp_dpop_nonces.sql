-- 0006_totp_dpop_nonces.sql
-- Additive TOTP MFA / DPoP nonce schema extension for veil-server
-- (docs/architecture/03-server-api-and-storage-design.md §1.2 and §2.4).
--
-- Migrations 0001..0005 remain byte-identical: this file ONLY creates new
-- tables, CHECK constraints, and indexes. It never re-creates accounts,
-- sessions, device_public_keys, or device_rosters (those tables already
-- exist in 0001/0005).
--
-- Critical design note (03 §1.2): `dpop_seen_nonces` carries NO foreign key
-- onto `device_public_keys`. Nonce rows are keyed by the device's public key
-- text and MUST survive device revocation/deletion so replay protection is
-- never weakened by device lifecycle cleanup.
--
-- Strict lock ordering (L1..L5) for all multi-table transactions remains:
--   L1: accounts
--   L2: device_public_keys / device_rosters
--   L3: sessions
--
-- All SQLx queries against these tables MUST use bound parameters
-- ($1, $2, ...) only; SQL errors are mapped strictly by SQLSTATE without
-- leaking SQL text.

-- L1: totp_enrollments ------------------------------------------------------
-- One TOTP enrollment per account. The seed is held as raw bytes with a
-- hard minimum entropy floor of 16 bytes; it is never exposed via any API.
CREATE TABLE IF NOT EXISTS totp_enrollments (
    account_id           BIGINT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
    seed                 BYTEA       NOT NULL,
    confirmed            BOOL        NOT NULL DEFAULT FALSE,
    last_accepted_step   BIGINT,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT totp_enrollments_seed_len CHECK (octet_length(seed) >= 16),
    CONSTRAINT totp_enrollments_last_step_nonneg
        CHECK (last_accepted_step IS NULL OR last_accepted_step >= 0)
);

-- L3-adjacent: totp_step_up_tokens --------------------------------------------
-- Short-lived step-up tokens minted after a successful TOTP verification.
-- Only the SHA-256 digest of each token is stored (never the token itself).
-- TTL is hard-capped by the store contract at 300 seconds; the partial index
-- below serves the per-user active-token bound check.
CREATE TABLE IF NOT EXISTS totp_step_up_tokens (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id   BIGINT      NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    token_hash   TEXT        NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT totp_step_up_tokens_hash_unique UNIQUE (token_hash),
    CONSTRAINT totp_step_up_tokens_ttl_bound
        CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS totp_step_up_tokens_active_idx
    ON totp_step_up_tokens (account_id)
    WHERE consumed_at IS NULL;
CREATE INDEX IF NOT EXISTS totp_step_up_tokens_expires_idx
    ON totp_step_up_tokens (expires_at);

-- DPoP replay protection: dpop_seen_nonces -------------------------------------
-- PRIMARY KEY (device_id, nonce) gives O(1) replay rejection. NO foreign key
-- onto device_public_keys (03 §1.2): revoked/deleted devices must never block
-- or orphan nonce bookkeeping. Expired nonces are pruned via the expires_at
-- index; the store contract enforces ±60s clock skew at the contract level.
CREATE TABLE IF NOT EXISTS dpop_seen_nonces (
    device_id  TEXT        NOT NULL,
    nonce      TEXT        NOT NULL,
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (device_id, nonce)
);

CREATE INDEX IF NOT EXISTS dpop_seen_nonces_expires_idx
    ON dpop_seen_nonces (expires_at);
