-- 0004_identity_roots_and_rosters.sql
-- Contiguous follow-on migration for veil-server (#91): adds the user-scoped
-- identity root key namespace (`identity_root_keys`) and the signed
-- `DeviceRosterStatement` history table (`identity_device_rosters`) that back
-- the pre-decrypt verification chain
-- `IdentityPinStore -> DeviceRosterStatement -> WorkspaceAuthorityStatement ->
--  WkekEpochCommitment -> BlobFreshnessCommitment -> blob SHA-256`.
--
-- Migrations 0001..0003 are byte-identical and untouched: this migration only
-- ADDS new tables. In particular 0001's account-scoped `device_rosters` table
-- (keyed by `account_id`) is deliberately left alone — the new
-- `identity_device_rosters` table is user-scoped and root-generation-scoped,
-- so the two namespaces never collide and no existing reader/writer changes.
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
--   L1: identity_root_keys joins the L1 lock layer. A single
--       `SELECT ... FOR UPDATE` (or an insert-or-conflict probe) on the
--       `(user_id, root_generation)` row serializes every concurrent roster
--       append for that root generation, exactly like the L4
--       `workspace_wkek_state` anchor serializes WKEK rotations.
--   L2: identity_device_rosters joins the L2 lock layer. Roster rows are only
--       ever inserted AFTER the owning L1 `identity_root_keys` row has been
--       locked inside the SAME transaction; the composite foreign key
--       `(user_id, root_generation) -> identity_root_keys` with
--       `ON DELETE RESTRICT` makes the L1 -> L2 dependency structural, so an
--       L2 write can never exist without its L1 anchor and a pinned root can
--       never be deleted out from under its roster history.
--       Never acquire an L2 identity lock before the matching L1 lock, and
--       never acquire an L4/L5 lock before the L1 identity anchor.
--
-- All SQLx queries against these tables MUST use bound parameters ($1, $2, ...)
-- only; SQL errors are mapped strictly by SQLSTATE without leaking SQL text.
--
-- Zero-knowledge boundary: only opaque user identifiers, monotonic generation
-- and sequence counters, and the opaque canonical signed-statement bytes are
-- stored. No plaintext, no private keys, no filenames, and no folder paths.

-- L1: identity_root_keys ----------------------------------------------------------------
-- Immutable TOFU root pinning: exactly one root public key per
-- `(user_id, root_generation)`. The store enforces first-pin-wins semantics
-- (an identical re-pin is accepted as a no-op, a conflicting pin for the same
-- `(user_id, root_generation)` is rejected with 409 CONFLICT); the composite
-- PRIMARY KEY below is the DB-level backstop that makes the invariant
-- unconditional even under concurrent writers.
CREATE TABLE identity_root_keys (
    user_id          TEXT        NOT NULL,
    root_generation  BIGINT      NOT NULL CHECK (root_generation >= 1),
    root_pk          BYTEA       NOT NULL CHECK (octet_length(root_pk) = 32),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT identity_root_keys_pkey PRIMARY KEY (user_id, root_generation)
);

-- L2: identity_device_rosters ---------------------------------------------------------------
-- Append-only history of strictly Ed25519-verified `DeviceRosterStatement`
-- bytes for one identity root generation. `roster_seq` is strictly monotonic
-- per `(user_id, roster_seq)` (rollback/replay rejected with 409 CONFLICT) and
-- is bound to its L1 root anchor via a composite foreign key with
-- `ON DELETE RESTRICT`: a pinned root that still owns roster rows can never be
-- deleted. Inserts are immutable — there is deliberately no update path.
CREATE TABLE identity_device_rosters (
    user_id          TEXT        NOT NULL,
    root_generation  BIGINT      NOT NULL CHECK (root_generation >= 1),
    roster_seq       BIGINT      NOT NULL CHECK (roster_seq >= 1),
    roster_bytes     BYTEA       NOT NULL CHECK (octet_length(roster_bytes) > 0),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT identity_device_rosters_unique
        UNIQUE (user_id, roster_seq),
    CONSTRAINT identity_device_rosters_root_fk
        FOREIGN KEY (user_id, root_generation)
        REFERENCES identity_root_keys (user_id, root_generation)
        ON DELETE RESTRICT
);
CREATE INDEX identity_device_rosters_user_idx
    ON identity_device_rosters (user_id);
-- No separate (user_id, roster_seq) index: the UNIQUE constraint above already
-- provides an equivalent B-tree for the exact-tuple read path.
