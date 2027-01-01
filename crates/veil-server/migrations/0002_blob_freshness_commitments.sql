-- 0002_blob_freshness_commitments.sql
-- Contiguous follow-on migration for veil-server (#55): persists strictly
-- verified canonical `veil_crypto::signing::BlobFreshnessCommitment` signed
-- statements together with their bound metadata for the compare-and-swap
-- tamper/rollback chain (docs/architecture/03-server-api-and-storage-design.md §1.2, §3).
--
-- Strict lock ordering (L1..L5) for all multi-table transactions:
--   L1: accounts
--   L2: device_public_keys / device_rosters
--   L3: sessions
--   L4: workspace_roles / workspace_wkek_state / workspace_authority_statements /
--       workspace_wkek_epochs / wkek_epoch_commitments
--   L5: opaque_resources / blob_freshness_commitments / wrapped_key_envelopes /
--       document_edit_leases
--
-- Lock order extension introduced by this migration:
--   L5: blob_freshness_commitments joins opaque_resources, wrapped_key_envelopes,
--       and document_edit_leases. The `commit_blob_freshness` CAS critical
--       section locks the L4 workspace_wkek_state anchor first (epoch gate),
--       then the L5 opaque_resources row (`SELECT ... FOR UPDATE`), and only
--       then inserts into L5 blob_freshness_commitments in the same
--       transaction. Never acquire an L5 lock before an L4 lock.
--
-- All SQLx queries against these tables MUST use bound parameters ($1, $2, ...)
-- only; SQL errors are mapped strictly by SQLSTATE without leaking SQL text.
--
-- Zero-knowledge boundary: only opaque identifiers, SHA-256 digests, revision
-- counters, and verified canonical signed statement bytes are stored. No
-- plaintext, DEK/WKEK key material, filenames, or folder paths.

-- L5: blob_freshness_commitments -----------------------------------------------------------
-- Append-only, monotonic per (workspace_id, resource_id) revision chain. Each row
-- carries the verified canonical signed transcript (`statement_bytes`) so a
-- pre-decrypt verifier can re-check the writer's Ed25519 signature offline.
CREATE TABLE blob_freshness_commitments (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    resource_id       TEXT        NOT NULL,
    opaque_blob_id    TEXT        NOT NULL,
    revision          BIGINT      NOT NULL CHECK (revision >= 1),
    key_version       BIGINT      NOT NULL CHECK (key_version >= 1),
    authority_seq     BIGINT      NOT NULL CHECK (authority_seq >= 1),
    prev_blob_sha256  BYTEA       NOT NULL CHECK (octet_length(prev_blob_sha256) = 32),
    blob_sha256       BYTEA       NOT NULL CHECK (octet_length(blob_sha256) = 32),
    statement_bytes   BYTEA       NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT blob_freshness_commitments_unique
        UNIQUE (workspace_id, resource_id, revision)
);
CREATE INDEX blob_freshness_commitments_workspace_idx
    ON blob_freshness_commitments (workspace_id);
-- No separate (workspace_id, resource_id, revision) index: the UNIQUE
-- (workspace_id, resource_id, revision) constraint above already provides an
-- equivalent B-tree for the ascending-revision read path.
