-- 0001_key_vault_schema.sql
-- Contiguous KeyVault schema for veil-server (docs/architecture/03-server-api-and-storage-design.md §1.2).
--
-- Strict lock ordering (L1..L5) for all multi-table transactions:
--   L1: accounts
--   L2: device_public_keys / device_rosters
--   L3: sessions
--   L4: workspace_roles / workspace_authority_statements / workspace_wkek_epochs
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

-- L4: workspace_authority_statements ------------------------------------------------------
CREATE TABLE workspace_authority_statements (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    authority_seq     BIGINT      NOT NULL,
    statement_bytes   BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT workspace_authority_seq_unique UNIQUE (workspace_id, authority_seq)
);
CREATE INDEX workspace_authority_workspace_idx ON workspace_authority_statements (workspace_id);

-- L4: workspace_wkek_epochs -----------------------------------------------------------------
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
    CONSTRAINT opaque_resources_revision_nonneg CHECK (revision >= 0)
);
CREATE INDEX opaque_resources_workspace_idx ON opaque_resources (workspace_id);

-- L5: wrapped_key_envelopes ------------------------------------------------------------------------
CREATE TABLE wrapped_key_envelopes (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    epoch             BIGINT      NOT NULL,
    device_id         BYTEA       NOT NULL,
    envelope_bytes    BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT wrapped_key_envelopes_unique UNIQUE (workspace_id, epoch, device_id),
    CONSTRAINT wrapped_key_envelopes_device_id_len CHECK (octet_length(device_id) = 32)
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
