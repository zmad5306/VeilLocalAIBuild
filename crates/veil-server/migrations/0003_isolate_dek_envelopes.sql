-- 0003_isolate_dek_envelopes.sql
-- Contiguous follow-on migration for veil-server (#70): isolates
-- resource-scoped DEK envelopes (new L5 table resource_dek_envelopes) from
-- workspace-scoped WKEK envelopes (wrapped_key_envelopes from 0001).
--
-- Contract after this migration:
--   * wrapped_key_envelopes stays STRICTLY workspace-scoped: rows are written
--     ONLY by rotate_wkek_epoch (WKEK epoch bootstrap/rotation) and keyed by
--     UNIQUE (workspace_id, epoch, device_id). No resource column exists.
--   * resource_dek_envelopes is STRICTLY resource-scoped: one immutable row
--     per (workspace_id, resource_id, epoch, device_id), FK-bound to the
--     opaque_resources row that owns the resource, with ON DELETE CASCADE so
--     resource deletion never orphans DEK envelope bytes.
--
-- Strict lock ordering (L1..L5) for all multi-table transactions is unchanged:
--   L4 workspace_wkek_state anchor is locked first (epoch gate), then the L5
--   opaque_resources row (`SELECT ... FOR UPDATE`), and only then inserts into
--   L5 resource_dek_envelopes in the same transaction. Never acquire an L5
--   lock before an L4 lock.
--
-- All SQLx queries against these tables MUST use bound parameters ($1, $2, ...)
-- only; SQL errors are mapped strictly by SQLSTATE without leaking SQL text.
--
-- Zero-knowledge boundary: only opaque identifiers and encrypted envelope bytes
-- are stored. No plaintext, DEK/WKEK key material, filenames, or folder paths.

-- L5: resource_dek_envelopes ------------------------------------------------------------------
-- Immutable resource-scoped DEK envelope store. Every insert is
-- `ON CONFLICT DO NOTHING` from the store layer (zero overwrites); the UNIQUE
-- constraint is the DB-level backstop.
CREATE TABLE resource_dek_envelopes (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id      TEXT        NOT NULL,
    resource_id       TEXT        NOT NULL,
    epoch             BIGINT      NOT NULL CHECK (epoch >= 1),
    device_id         TEXT        NOT NULL,
    envelope_bytes    BYTEA       NOT NULL CHECK (octet_length(envelope_bytes) > 0),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT resource_dek_envelopes_unique
        UNIQUE (workspace_id, resource_id, epoch, device_id),
    CONSTRAINT resource_dek_envelopes_resource_fk
        FOREIGN KEY (workspace_id, resource_id)
        REFERENCES opaque_resources (workspace_id, resource_id)
        ON DELETE CASCADE
);
CREATE INDEX resource_dek_envelopes_workspace_idx
    ON resource_dek_envelopes (workspace_id);