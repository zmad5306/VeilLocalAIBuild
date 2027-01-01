//! KeyVault domain types shared by every `KeyVaultStore` backend.
//!
//! Types here are backend-neutral so `InMemoryKeyVaultStore` and
//! `PostgresKeyVaultStore` provide full behavioral parity (see
//! `docs/architecture/03-server-api-and-storage-design.md` §1.1).

use serde::{Deserialize, Serialize};
use veil_core::{ResourceId, WorkspaceId};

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
}

#[cfg(test)]
mod tests {
    use super::{WkekEpoch, WkekEpochStatus};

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
}
