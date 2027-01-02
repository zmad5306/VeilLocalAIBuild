//! KeyVault domain types shared by every `KeyVaultStore` backend.
//!
//! Types here are backend-neutral so `InMemoryKeyVaultStore` and
//! `PostgresKeyVaultStore` provide full behavioral parity (see
//! `docs/architecture/03-server-api-and-storage-design.md` §1.1).

use serde::{Deserialize, Serialize};
use veil_core::{ResourceId, UserId, WorkspaceId};

/// Monotonic revision counter for a workspace's blob freshness chain.
pub type CommitmentRevision = u64;

/// Lifecycle status of a workspace WKEK epoch.
///
/// Mirrors the server contract: stale workspaces reject team uploads,
/// rotations, and manifest shares with `WKEK_EPOCH_STALE` until a rotation
/// wraps `WKEK(v+1)` for every verified surviving device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WkekEpochStatus {
    /// Epoch is current; team mutations are permitted.
    Active,
    /// A device revocation or verified-survivor change flipped the epoch to
    /// stale; mutations must wait for a rotation wrapping `WKEK(v+1)`.
    Stale,
}

/// A WKEK epoch row: the epoch number plus its lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WkekEpoch {
    /// Monotonic epoch number; rotations only wrap `WKEK(v+1)`.
    pub epoch: u64,
    /// Lifecycle status of this epoch.
    pub status: WkekEpochStatus,
}

/// One wrapped key envelope binding a WKEK to a device's hybrid PQ public key.
///
/// Contains zero filenames or paths — only opaque key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedKeyEnvelope {
    /// Workspace the envelope belongs to.
    pub workspace_id: WorkspaceId,
    /// WKEK epoch the wrapped key belongs to.
    pub epoch: u64,
    /// Device the envelope is addressed to (32-byte Ed25519 public key).
    pub device_id: [u8; 32],
    /// Canonical hybrid `X25519 + ML-KEM-768` key-wrap envelope bytes.
    pub envelope_bytes: Vec<u8>,
}

/// An opaque resource registered in a workspace (zero filenames/paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueResource {
    /// Workspace the resource belongs to.
    pub workspace_id: WorkspaceId,
    /// Opaque resource identifier.
    pub resource_id: ResourceId,
    /// SHA-256 of the current committed blob, or `None` before the first
    /// `BlobFreshnessCommitment` lands.
    pub head_blob_sha256: Option<[u8; 32]>,
    /// Current committed revision; first commit moves `0 -> 1`.
    pub revision: CommitmentRevision,
}

/// A `BlobFreshnessCommitment` CAS input.
///
/// The store enforces `expected_revision -> revision + 1`, validates
/// `prev_blob_sha256` chaining against the stored head, and enforces the
/// one-way commitment ratchet. Every commitment field (revision chaining,
/// blob digests, key version, authority sequence, opaque blob id) comes
/// STRICTLY from the verified signed transcript — the store runs strict
/// Ed25519 verification of `statement_raw_bytes` against
/// `expected_signer_pk` BEFORE any lock is acquired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFreshnessCommitmentInput {
    /// Workspace the commitment targets.
    pub workspace_id: WorkspaceId,
    /// Resource the commitment targets.
    pub resource_id: ResourceId,
    /// Revision the client believes is current (CAS precondition).
    pub expected_revision: CommitmentRevision,
    /// Exact canonical signed `BlobFreshnessCommitment` wire bytes.
    pub statement_raw_bytes: Vec<u8>,
    /// The authority signer public key (32 bytes) the statement MUST verify
    /// against; both backends run strict Ed25519 verification pre-lock.
    pub expected_signer_pk: [u8; 32],
}

/// A persisted, strictly verified `BlobFreshnessCommitment` row.
///
/// Every field is derived EXCLUSIVELY from the verified canonical signed
/// transcript — zero client-supplied values are trusted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFreshnessCommitment {
    /// Workspace the commitment belongs to.
    pub workspace_id: WorkspaceId,
    /// Resource the commitment belongs to.
    pub resource_id: ResourceId,
    /// Committed revision (`expected_revision + 1` on success).
    pub revision: CommitmentRevision,
    /// Workspace key version that wraps the document DEK (must equal the
    /// workspace's current WKEK epoch).
    pub key_version: CommitmentRevision,
    /// Authority sequence active at write time.
    pub authority_seq: CommitmentRevision,
    /// Canonical blind-storage opaque blob name from the signed transcript.
    pub opaque_blob_id: String,
    /// SHA-256 of the previous committed blob (all zeros for revision 1).
    pub prev_blob_sha256: [u8; 32],
    /// SHA-256 of the committed blob.
    pub blob_sha256: [u8; 32],
    /// Exact canonical signed-statement bytes (verified strict Ed25519).
    pub statement_raw_bytes: Vec<u8>,
}

/// A `WorkspaceAuthorityStatement` record locked by strict Ed25519
/// verification.
///
/// `raw_bytes` holds the exact canonical signed statement bytes that
/// verified successfully; both backends only ever persist bytes that passed
/// the shared strict verifier in [`crate::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityStatementRecord {
    /// Workspace the statement governs.
    pub workspace_id: WorkspaceId,
    /// Exact canonical signed-statement bytes (verified strict Ed25519).
    pub raw_bytes: Vec<u8>,
}

/// A `WkekEpochCommitment` row bound to a workspace WKEK epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WkekEpochCommitmentRecord {
    /// Workspace the commitment governs.
    pub workspace_id: WorkspaceId,
    /// Exact canonical signed-statement bytes (verified strict Ed25519).
    pub raw_bytes: Vec<u8>,
}

/// How a WKEK rotation treats the workspace's CURRENT epoch, enforced INSIDE
/// the store's single atomic critical section (never by a caller pre-check):
///
/// * [`RotationPolicy::RequireActive`] — the current epoch must be present and
///   `ACTIVE`; an absent or `STALE` epoch is rejected fail-closed with
///   [`crate::error::ErrorCode::WkekEpochStale`] (`409 WKEK_EPOCH_STALE`).
///   Used by the staleness-enforced `POST /v1/keys/rotate` route.
/// * [`RotationPolicy::AllowStaleRecovery`] — a `STALE` current epoch is
///   accepted so a revoked device can recover; the rotation wraps `WKEK(v+1)`
///   `ACTIVE`. Used by the recovery route `POST /v1/workspaces/{id}/rotate-wkek`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RotationPolicy {
    /// Accept a `STALE` current epoch and recover it to `ACTIVE` (recovery path).
    #[default]
    AllowStaleRecovery,
    /// Require the current epoch to be present and `ACTIVE` (staleness-enforced path).
    RequireActive,
}

/// A mandatory WKEK rotation payload: the signed `WkekEpochCommitment` for
/// `WKEK(v+1)` plus the non-empty set of unique-device wrapped key envelopes
/// for every verified surviving device.
///
/// Rotation is NEVER unconditional: the store contract requires this payload so
/// a rotation atomically retires epoch `v` (`STALE`), activates epoch `v+1`,
/// persists the verified commitment, and stores every envelope in ONE critical
/// section. Both backends strictly Ed25519-verify `commitment_raw_bytes`
/// against the workspace authority signer key BEFORE any lock is acquired.
#[derive(Debug, Clone)]
pub struct WkekEpochRotation {
    /// Workspace whose WKEK rotates to `WKEK(v+1)`.
    pub workspace_id: WorkspaceId,
    /// Exact canonical signed `WkekEpochCommitment` bytes (verified strict
    /// Ed25519 against the workspace authority signer key). Its decoded
    /// `wk_version` must equal `current_epoch + 1` and its `workspace_id`
    /// must bind to `workspace_id`.
    pub commitment_raw_bytes: Vec<u8>,
    /// The server-configured authority signer public key (32 bytes) the
    /// commitment MUST verify against. Both backends run the strict Ed25519
    /// verification BEFORE acquiring any lock/transaction, mirroring
    /// `KeyVaultStore::put_authority_statement`'s explicit `expected_signer_pk`
    /// contract — the store never trusts a caller-supplied key implicitly.
    pub expected_signer_pk: [u8; 32],
    /// WKEK(`v+1`) wrapped key envelopes — one per verified surviving device.
    /// Must be non-empty with unique `device_id`s, every envelope bound to
    /// `workspace_id` and epoch `current_epoch + 1`, with non-empty
    /// `envelope_bytes`.
    pub envelopes: Vec<WrappedKeyEnvelope>,
    /// How the store treats the workspace's CURRENT epoch inside its atomic
    /// critical section. Set by the HTTP handlers (`RequireActive` for the
    /// staleness-enforced `POST /v1/keys/rotate` route, `AllowStaleRecovery`
    /// for the recovery route). The store — never the handler — enforces it.
    ///
    /// This field is PRIVATE: construct payloads with
    /// [`WkekEpochRotation::new`] (which defaults to
    /// [`RotationPolicy::AllowStaleRecovery`]) and apply
    /// [`WkekEpochRotation::with_policy`] to upgrade the policy. Keeping the
    /// field private makes the policy ALWAYS explicit at the call site and
    /// prevents accidental struct-literal construction that silently drops it.
    policy: RotationPolicy,
}

impl WkekEpochRotation {
    /// Build a rotation payload with the default
    /// [`RotationPolicy::AllowStaleRecovery`] policy (the recovery path: a
    /// `STALE` current epoch is accepted and recovered to `ACTIVE`). The
    /// staleness-enforced `POST /v1/keys/rotate` route upgrades its payload
    /// with `with_policy(RotationPolicy::RequireActive)`.
    pub fn new(
        workspace_id: WorkspaceId,
        commitment_raw_bytes: Vec<u8>,
        expected_signer_pk: [u8; 32],
        envelopes: Vec<WrappedKeyEnvelope>,
    ) -> Self {
        Self {
            workspace_id,
            commitment_raw_bytes,
            expected_signer_pk,
            envelopes,
            policy: RotationPolicy::default(),
        }
    }

    /// Read the payload's [`RotationPolicy`]. The policy is enforced INSIDE
    /// the store's single atomic critical section on every backend — never by
    /// a caller-side pre-check.
    #[must_use]
    pub fn policy(&self) -> RotationPolicy {
        self.policy
    }
    /// Return a copy of this payload with `policy` applied. The staleness-
    /// enforced `POST /v1/keys/rotate` route upgrades its payload with
    /// `RotationPolicy::RequireActive` via this helper — the policy is ALWAYS
    /// enforced inside the store's single atomic critical section, never by a
    /// caller-side pre-check.
    #[must_use]
    pub fn with_policy(mut self, policy: RotationPolicy) -> Self {
        self.policy = policy;
        self
    }
}

/// A pinned user identity root key (`RSK_u`) for one root generation.
///
/// Root pinning is trust-on-first-use and IMMUTABLE per
/// `(user_id, root_generation)`: the first verified pin wins, an identical
/// re-pin is accepted as a no-op, and a conflicting pin for the same tuple is
/// rejected with `409 CONFLICT`. Both
/// [`crate::store::IdentityStore`] backends enforce this inside their single
/// atomic critical section (L1 `identity_root_keys` lock in
/// `PostgresIdentityStore`, a single `RwLock` write guard in
/// `InMemoryIdentityStore`), AFTER the caller has strict-Ed25519-verified the
/// binding statement via [`crate::verify::verify_device_roster_statement`].
///
/// Zero-knowledge boundary: only the 32-byte public root key is stored — never
/// a private key, plaintext, filename, or folder path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRootKey {
    /// Owner of the root key pair.
    pub user_id: UserId,
    /// Monotonic root key generation (>= 1).
    pub root_generation: u64,
    /// The 32-byte Ed25519 identity root public key (`RSK_u`).
    pub root_pk: [u8; 32],
}

/// A persisted, strictly verified `DeviceRosterStatement` row.
///
/// `statement_raw_bytes` holds the exact canonical signed statement bytes that
/// verified successfully against the pinned root key; both backends only ever
/// persist bytes that passed the shared strict verifier in
/// [`crate::verify::verify_device_roster_statement`] BEFORE any lock was
/// acquired. `roster_seq` is strictly monotonic per `(user_id, roster_seq)` —
/// a rollback or replay is rejected with `409 CONFLICT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRosterRecord {
    /// Owner of the roster.
    pub user_id: UserId,
    /// Root key generation the roster was signed under.
    pub root_generation: u64,
    /// Strictly monotonic roster sequence number (>= 1).
    pub roster_seq: u64,
    /// Exact canonical signed-statement bytes (verified strict Ed25519).
    pub statement_raw_bytes: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::{WkekEpoch, WkekEpochStatus};
    use crate::error::{ErrorCode, ServerError};

    #[test]
    fn wkek_epoch_status_variants_are_distinct() {
        assert_ne!(WkekEpochStatus::Active, WkekEpochStatus::Stale);
        let epoch = WkekEpoch {
            epoch: 7,
            status: WkekEpochStatus::Active,
        };
        assert_eq!(epoch.epoch, 7);
        assert_eq!(epoch.status, WkekEpochStatus::Active);
    }

    #[test]
    fn identity_root_key_is_backend_neutral_value() -> Result<(), ServerError> {
        let user_id = veil_core::UserId::new("user-identity-1")
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        let key = super::IdentityRootKey {
            user_id,
            root_generation: 1,
            root_pk: [7u8; 32],
        };
        assert_eq!(key.root_pk, [7u8; 32]);
        assert_eq!(key, key);
        Ok(())
    }

    #[test]
    fn device_roster_record_holds_verified_bytes_only() -> Result<(), ServerError> {
        let user_id = veil_core::UserId::new("user-identity-1")
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        let record = super::DeviceRosterRecord {
            user_id,
            root_generation: 1,
            roster_seq: 3,
            statement_raw_bytes: vec![0xab; 8],
        };
        assert_eq!(record.roster_seq, 3);
        assert_eq!(record.statement_raw_bytes.len(), 8);
        Ok(())
    }
}
