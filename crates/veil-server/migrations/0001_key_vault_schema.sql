-- 0001_key_vault_schema.sql
-- Contiguous KeyVault schema for veil-server (docs/architecture/03-server-api-and-storage-design.md §1.2).
--
-- Strict lock ordering (L1..L5) for all multi-table transactions:
--   L1: accounts
--   L2: device_public_keys / device_rosters
--   L3: sessions
--   L4: workspace_roles / workspace_wkek_state / workspace_authority_statements /
--       workspace_wkek_epochs / wkek_epoch_commitments
--   L5: opaque_resources / wrapped_key_envelopes / document_edit_leases
--
-- All SQLx queries against these tables MUST use bound parameters ($1, $2, ...)
-- only; SQL errors are mapped strictly by SQLSTATE without leaking SQL text.

-- L1: accounts --------------------------------------------------------------
CREATE TABLE accounts (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_handle  TEXT        NOT NULL,
    account_handle_normalized TEXT NOT NULL,
    password_hash   TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT accounts_handle_unique UNIQUE (account_handle_normalized)
);

-- L2: device_public_keys ----------------------------------------------------
CREATE TABLE device_public_keys (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id        BIGINT      NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id         TEXT        NOT NULL,
    ed25519_pk        BYTEA       NOT NULL,
    x25519_pk         BYTEA       NOT NULL,
    ml_kem_ek         BYTEA       NOT NULL,
    status            TEXT        NOT NULL DEFAULT 'pending_approval',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at        TIMESTAMPTZ,
    CONSTRAINT device_public_keys_unique UNIQUE (account_id, device_id)
);
CREATE INDEX device_public_keys_account_idx ON device_public_keys (account_id);

-- L2: device_rosters ------------------------------------------------------------
CREATE TABLE device_rosters (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id        BIGINT      NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    roster_seq        BIGINT      NOT NULL,
    roster_bytes      BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT device_rosters_unique UNIQUE (account_id, roster_seq)
);
CREATE INDEX device_rosters_account_idx ON device_rosters (account_id);

-- L3: sessions -------------------------------------------------------------------
CREATE TABLE sessions (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id        BIGINT      NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id         TEXT,
    token_hash        TEXT        NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at        TIMESTAMPTZ NOT NULL,
    revoked_at        TIMESTAMPTZ,
    CONSTRAINT sessions_token_hash_unique UNIQUE (token_hash),
    CONSTRAINT sessions_device_fk
        FOREIGN KEY (account_id, device_id)
        REFERENCES device_public_keys (account_id, device_id)
        ON DELETE SET NULL (device_id)
);
CREATE INDEX sessions_account_idx ON sessions (account_id);
CREATE INDEX sessions_device_idx ON sessions (device_id);

-- L4: workspace_roles ----------------------------------------------------------------
CREATE TABLE workspace_roles (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    account_id        BIGINT      NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    role              TEXT        NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT workspace_roles_unique UNIQUE (workspace_id, account_id)
);
CREATE INDEX workspace_roles_workspace_idx ON workspace_roles (workspace_id);

-- L4: workspace_wkek_state (single-row-per-workspace EPQ anchor) -------------------------
-- The authoritative current WKEK epoch per workspace. Every epoch mutation locks
-- this row first (`SELECT ... FOR UPDATE`), so PostgreSQL READ COMMITTED
-- EvalPlanQual always re-reads the latest committed anchor instead of racing
-- against phantom rows in the append-only history table.
CREATE TABLE workspace_wkek_state (
    workspace_id      TEXT        PRIMARY KEY,
    current_epoch     BIGINT      NOT NULL CHECK (current_epoch >= 1),
    wkek_epoch_status TEXT        NOT NULL CHECK (wkek_epoch_status IN ('ACTIVE', 'STALE'))
);

-- L4: workspace_authority_statements ------------------------------------------------------
-- Append-only governance history: authority_seq must be >= 1 and strictly
-- monotonic per workspace (enforced by the store under the L4 workspace lock).
CREATE TABLE workspace_authority_statements (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    authority_seq     BIGINT      NOT NULL CHECK (authority_seq >= 1),
    statement_bytes   BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT workspace_authority_seq_unique UNIQUE (workspace_id, authority_seq)
);
CREATE INDEX workspace_authority_workspace_idx ON workspace_authority_statements (workspace_id);

-- L4: workspace_wkek_epochs (append-only history) ------------------------------------------
CREATE TABLE workspace_wkek_epochs (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    epoch             BIGINT      NOT NULL,
    wkek_epoch_status TEXT        NOT NULL DEFAULT 'ACTIVE',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at        TIMESTAMPTZ,
    CONSTRAINT workspace_wkek_epochs_unique UNIQUE (workspace_id, epoch),
    CONSTRAINT workspace_wkek_epochs_status_check
        CHECK (wkek_epoch_status IN ('ACTIVE', 'STALE'))
);
CREATE INDEX workspace_wkek_epochs_workspace_idx ON workspace_wkek_epochs (workspace_id);
-- At most one ACTIVE epoch row per workspace (the anchor in
-- workspace_wkek_state remains the lock serialization point).
CREATE UNIQUE INDEX workspace_wkek_epochs_active_unique
    ON workspace_wkek_epochs (workspace_id)
    WHERE wkek_epoch_status = 'ACTIVE';

-- L4: wkek_epoch_commitments ---------------------------------------------------------
-- Signed WKEK epoch commitments (veil_crypto::signing::WkekEpochCommitment),
-- bound to a workspace's current epoch and verified strict Ed25519.
CREATE TABLE wkek_epoch_commitments (
    id                      BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id            TEXT        NOT NULL,
    wk_version              BIGINT      NOT NULL CHECK (wk_version >= 1),
    authority_seq           BIGINT      NOT NULL CHECK (authority_seq >= 1),
    wkek_key_commitment     BYTEA       NOT NULL CHECK (octet_length(wkek_key_commitment) = 32),
    recipient_devices_hash  BYTEA       NOT NULL CHECK (octet_length(recipient_devices_hash) = 32),
    statement_bytes         BYTEA       NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT wkek_epoch_commitments_unique UNIQUE (workspace_id, wk_version)
);
CREATE INDEX wkek_epoch_commitments_workspace_idx ON wkek_epoch_commitments (workspace_id);

-- L5: opaque_resources ------------------------------------------------------------------------
CREATE TABLE opaque_resources (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    resource_id       TEXT        NOT NULL,
    head_blob_sha256  BYTEA,
    revision          BIGINT      NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT opaque_resources_unique UNIQUE (workspace_id, resource_id),
    CONSTRAINT opaque_resources_revision_nonneg CHECK (revision >= 0),
    CONSTRAINT opaque_resources_head_sha_len
        CHECK (head_blob_sha256 IS NULL OR octet_length(head_blob_sha256) = 32),
    -- Initial-shape invariant: a resource row is either brand-new
    -- (revision = 0 AND head_blob_sha256 IS NULL) or committed
    -- (revision > 0 AND head_blob_sha256 IS NOT NULL). A caller-supplied
    -- head blob at revision 0 would bypass the commit_blob_freshness CAS
    -- chain (revision 0 -> 1 chaining from [0; 32]) and is rejected at the
    -- store layer AND enforced here as a DB-level backstop.
    CONSTRAINT opaque_resources_initial_shape
        CHECK ((revision = 0 AND head_blob_sha256 IS NULL)
            OR (revision > 0 AND head_blob_sha256 IS NOT NULL))
);
CREATE INDEX opaque_resources_workspace_idx ON opaque_resources (workspace_id);

-- L5: wrapped_key_envelopes ------------------------------------------------------------------------
CREATE TABLE wrapped_key_envelopes (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    epoch             BIGINT      NOT NULL,
    device_id         TEXT        NOT NULL,
    envelope_bytes    BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT wrapped_key_envelopes_unique UNIQUE (workspace_id, epoch, device_id)
);
CREATE INDEX wrapped_key_envelopes_workspace_idx ON wrapped_key_envelopes (workspace_id);

-- L5: document_edit_leases ------------------------------------------------------------------------
CREATE TABLE document_edit_leases (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    resource_id       TEXT        NOT NULL,
    holder_account_id BIGINT      NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    holder_device_id  TEXT,
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT document_edit_leases_unique UNIQUE (workspace_id, resource_id, holder_account_id)
);
CREATE INDEX document_edit_leases_workspace_idx ON document_edit_leases (workspace_id);
CREATE INDEX document_edit_leases_expiry_idx ON document_edit_leases (expires_at);
