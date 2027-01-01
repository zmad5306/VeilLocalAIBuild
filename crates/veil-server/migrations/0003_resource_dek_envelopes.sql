-- 0003_resource_dek_envelopes.sql
-- Contiguous follow-on migration for veil-server (#67): isolates
-- resource-scoped DEK envelopes (`resource_dek_envelopes`) from the
-- workspace-scoped WKEK rotation envelope namespace
-- (`wrapped_key_envelopes`, written exclusively by `rotate_wkek_epoch`).
--
-- Strict lock ordering (L1..L5) for all multi-table transactions:
--   L1: accounts
--   L2: device_public_keys / device_rosters
--   L3: sessions
--   L4: workspace_roles / workspace_wkek_state / workspace_authority_statements /
--       workspace_wkek_epochs / wkek_epoch_commitments
--   L5: opaque_resources / blob_freshness_commitments / wrapped_key_envelopes /
--       resource_dek_envelopes / document_edit_leases
--
-- Lock order extension introduced by this migration:
--   L5: resource_dek_envelopes joins opaque_resources, wrapped_key_envelopes,
--       blob_freshness_commitments, and document_edit_leases. The
--       `put_wrapped_key_envelope` critical section locks the L4
--       workspace_wkek_state anchor first (epoch gate), then the L5
--       opaque_resources row (`SELECT ... FOR UPDATE`), and only then
--       inserts into L5 resource_dek_envelopes in the same transaction.
--       Never acquire an L5 lock before an L4 lock.
--
-- All SQLx queries against these tables MUST use bound parameters ($1, $2, ...)
-- only; SQL errors are mapped strictly by SQLSTATE without leaking SQL text.
--
-- Zero-knowledge boundary: only opaque identifiers, device ids, epoch
-- counters, and opaque envelope bytes are stored. No plaintext, DEK/WKEK key
-- material, filenames, or folder paths.

-- L5: resource_dek_envelopes -------------------------------------------------------------
-- Immutable, resource-scoped DEK envelope storage. Each row is keyed uniquely
-- by (workspace_id, resource_id, epoch, device_id) and is bound to its owning
-- opaque resource row via a composite foreign key with ON DELETE RESTRICT:
-- a resource that still owns envelopes can never be deleted out from under
-- its envelope namespace. Inserts are immutable (ON CONFLICT DO NOTHING ->
-- 409 CONFLICT); there is deliberately NO update path.
CREATE TABLE resource_dek_envelopes (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    workspace_id     TEXT        NOT NULL,
    resource_id      TEXT        NOT NULL,
    epoch            BIGINT      NOT NULL CHECK (epoch >= 1),
    device_id        TEXT        NOT NULL,
    envelope_bytes   BYTEA       NOT NULL CHECK (octet_length(envelope_bytes) > 0),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT resource_dek_envelopes_unique
        UNIQUE (workspace_id, resource_id, epoch, device_id),
    CONSTRAINT resource_dek_envelopes_resource_fk
        FOREIGN KEY (workspace_id, resource_id)
        REFERENCES opaque_resources (workspace_id, resource_id)
        ON DELETE RESTRICT
);
CREATE INDEX resource_dek_envelopes_workspace_idx
    ON resource_dek_envelopes (workspace_id);
-- No separate (workspace_id, resource_id, epoch, device_id) index: the UNIQUE
-- constraint above already provides an equivalent B-tree for the exact-tuple
-- read path.