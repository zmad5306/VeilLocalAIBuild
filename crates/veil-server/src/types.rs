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
/// one-way commitment ratchet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFreshnessCommitmentInput {
    /// Workspace the commitment targets.
    pub workspace_id: WorkspaceId,
    /// Resource the commitment targets.
    pub resource_id: ResourceId,
    /// Revision the client believes is current (CAS precondition).
    pub expected_revision: CommitmentRevision,
    /// SHA-256 of the previous committed blob (chaining).
    pub prev_blob_sha256: [u8; 32],
    /// SHA-256 of the newly committed blob.
    pub new_blob_sha256: [u8; 32],
}

/// A persisted `BlobFreshnessCommitment` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFreshnessCommitment {
    /// Workspace the commitment belongs to.
    pub workspace_id: WorkspaceId,
    /// Resource the commitment belongs to.
    pub resource_id: ResourceId,
    /// Committed revision (`expected_revision + 1` on success).
    pub revision: CommitmentRevision,
    /// SHA-256 of the previous committed blob (all zeros for revision 1).
    pub prev_blob_sha256: [u8; 32],
    /// SHA-256 of the committed blob.
    pub blob_sha256: [u8; 32],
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

/// A persisted `WkekEpochCommitment` row bound to a workspace WKEK epoch.
///
/// `raw_bytes` holds the exact canonical signed-statement bytes that verified
/// successfully under strict Ed25519; both backends only ever persist bytes
/// that passed the shared strict verifier in [`crate::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WkekEpochCommitmentRecord {
    /// Workspace the commitment governs.
    pub workspace_id: WorkspaceId,
    /// Exact canonical signed-statement bytes (verified strict Ed25519).
    pub raw_bytes: Vec<u8>,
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
