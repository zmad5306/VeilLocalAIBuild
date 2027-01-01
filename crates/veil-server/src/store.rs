//! The backend-neutral [`KeyVaultStore`] contract.
//!
//! Both [`crate::memory::InMemoryKeyVaultStore`] and
//! [`crate::postgres::PostgresKeyVaultStore`] implement this trait with
//! identical observable semantics:
//!
//! - `BlobFreshnessCommitment` CAS: `expected_revision -> revision + 1`,
//!   `prev_blob_sha256` chaining against the stored head (`[0; 32]` for
//!   revision 1), and a one-way ratchet (regressing commitments are rejected
//!   with `COMMITMENT_CONFLICT`).
//! - WKEK epochs: rotations only wrap `WKEK(v+1)`; operations against a
//!   stale epoch fail closed with `WKEK_EPOCH_STALE`.
//! - `WorkspaceAuthorityStatement`: legacy unsigned role mutations are locked
//!   behind `SIGNED_AUTHORITY_REQUIRED`; stored statements are exactly the
//!   canonical bytes that passed the shared strict Ed25519 verifier in
//!   [`crate::verify`].
//!
//! The async methods use RPITIT (matching `crates/veil-storage/src/backend.rs`).

use veil_core::{ResourceId, WorkspaceId};

use veil_crypto::signing::{SignedStatement, WorkspaceAuthorityStatement};

use crate::error::{ErrorCode, Result, ServerError};
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    OpaqueResource, WkekEpoch, WkekEpochCommitmentRecord, WkekEpochStatus, WrappedKeyEnvelope,
};
use crate::verify::verify_workspace_authority_statement;

/// Construct the typed stale-WKEK error (never carries raw SQL or secrets).
#[must_use]
pub fn wkek_epoch_stale() -> ServerError {
    ServerError::new(ErrorCode::WkekEpochStale)
}

/// Construct the typed signed-authority-required error.
#[must_use]
pub fn signed_authority_required() -> ServerError {
    ServerError::new(ErrorCode::SignedAuthorityRequired)
}

/// Construct the typed commitment-conflict error.
#[must_use]
pub fn commitment_conflict() -> ServerError {
    ServerError::new(ErrorCode::CommitmentConflict)
}

/// Construct the typed not-found error.
#[must_use]
pub fn not_found() -> ServerError {
    ServerError::new(ErrorCode::NotFound)
}

/// Construct the typed invalid-input error.
#[must_use]
pub fn invalid_input() -> ServerError {
    ServerError::new(ErrorCode::InvalidInput)
}

/// Construct the typed one-way-ratchet error: the target resource row is
/// already committed (`revision > 0` or a head blob exists) and can never be
/// re-registered through the generic `put_resource` path — only
/// `commit_blob_freshness` may advance a committed resource.
#[must_use]
pub fn blob_commitment_required() -> ServerError {
    ServerError::new(ErrorCode::BlobCommitmentRequired)
}

/// Validate a `BlobFreshnessCommitment` CAS input against the stored resource
/// head, shared by every backend so both fail closed identically.
///
/// # Errors
///
/// - [`ErrorCode::NotFound`] when the resource does not exist yet.
/// - [`ErrorCode::WkekEpochStale`] when the workspace WKEK epoch is stale.
/// - [`ErrorCode::CommitmentConflict`] when `expected_revision` mismatches the
///   stored head, when `prev_blob_sha256` does not chain against the stored
///   head, or when the commitment regresses the one-way ratchet.
pub fn check_blob_commitment(
    input: &BlobFreshnessCommitmentInput,
    stored: Option<&OpaqueResource>,
    epoch_stale: bool,
) -> Result<BlobFreshnessCommitment> {
    if epoch_stale {
        return Err(wkek_epoch_stale());
    }
    let resource = stored.ok_or_else(not_found)?;
    if input.expected_revision != resource.revision {
        return Err(commitment_conflict());
    }
    let expected_prev = resource.head_blob_sha256.unwrap_or_default();
    if input.prev_blob_sha256 != expected_prev {
        return Err(commitment_conflict());
    }
    let revision = input
        .expected_revision
        .checked_add(1)
        .ok_or_else(invalid_input)?;
    Ok(BlobFreshnessCommitment {
        workspace_id: input.workspace_id.clone(),
        resource_id: input.resource_id.clone(),
        revision,
        prev_blob_sha256: input.prev_blob_sha256,
        blob_sha256: input.new_blob_sha256,
    })
}

/// Convert a caller-supplied `u64` sequence/version number into a non-negative
/// `i64` that fits the DB column domain. Both backends route every externally
/// supplied sequence (`authority_seq`, `wk_version`, `epoch`, revision) through
/// this single helper so `u64 > i64::MAX` fails identically with
/// [`ErrorCode::InvalidInput`] on both backends (PostgreSQL `BIGINT` parity).
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] when `value` exceeds `i64::MAX`.
pub fn i64_bound(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| invalid_input())
}

/// Validate that a caller-supplied [`OpaqueResource`] is an INITIAL resource
/// envelope: `put_resource` may only register a brand-new resource at
/// revision 0 with no head blob. A non-zero revision or a caller-supplied
/// `head_blob_sha256` would bypass the `commit_blob_freshness` CAS chain
/// (`revision 0 -> 1` chaining from `[0; 32]`) and is rejected on BOTH
/// backends before any lock is acquired.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] when the resource is not initial.
pub fn validate_initial_resource(resource: &OpaqueResource) -> Result<()> {
    if resource.revision != 0 || resource.head_blob_sha256.is_some() {
        return Err(invalid_input());
    }
    Ok(())
}

/// Validate a `WorkspaceAuthorityStatement` against the expected signer key and
/// return the exact canonical bytes to persist.
///
/// Governance is strictly monotonic: a statement whose `authority_seq` does not
/// exceed the currently stored statement's `authority_seq` is rejected with
/// [`ErrorCode::Conflict`] (no rollback, no duplicate replay), and the
/// statement's `genesis_wk_version` must remain immutable once a statement has
/// been stored for the workspace.
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] when the statement is forged,
///   truncated, malleable, wrong-key, or non-canonical (delegated to the
///   shared strict verifier).
/// - [`ErrorCode::InvalidInput`] when the statement targets a different
///   workspace than the one being mutated, when `authority_seq` overflows the
///   DB `i64` domain, or when `genesis_wk_version < 1`.
/// - [`ErrorCode::Conflict`] when `authority_seq` is `< 1`, does not strictly
///   exceed the stored statement's sequence, or when `genesis_wk_version`
///   differs from the stored statement's genesis version.
pub fn check_authority_statement(
    raw: &[u8],
    expected_signer_pk: &[u8; 32],
    workspace_id: WorkspaceId,
    current: Option<&AuthorityStatementRecord>,
) -> Result<Vec<u8>> {
    let statement = verify_workspace_authority_statement(raw, expected_signer_pk)?;
    if statement.workspace_id != workspace_id {
        return Err(invalid_input());
    }
    // Fail closed on the DB column domain BEFORE any lock is acquired: a
    // u64 > i64::MAX authority_seq can never be stored in a BIGINT column,
    // and both backends must reject it identically.
    i64_bound(statement.authority_seq)?;
    if statement.genesis_wk_version < 1 {
        return Err(invalid_input());
    }
    if statement.authority_seq < 1 {
        return Err(crate::error::ServerError::new(ErrorCode::Conflict));
    }
    if let Some(current) = current {
        let current_seq = decode_authority_seq(&current.raw_bytes)?;
        if statement.authority_seq <= current_seq {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
        // Genesis immutability: once a workspace has a verified authority
        // statement, its `genesis_wk_version` can never change.
        let current_genesis = decode_genesis_wk_version(&current.raw_bytes)?;
        if statement.genesis_wk_version != current_genesis {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
    }
    Ok(raw.to_vec())
}

/// Decode a canonical signed `WorkspaceAuthorityStatement` WITHOUT verifying its
/// signature (framing/structure only) to read its `authority_seq`.
///
/// This is used solely to inspect the monotonic governance sequence of an
/// ALREADY-verified stored statement; callers must never persist bytes accepted
/// by this helper without strict signature verification.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, or non-canonical statements.
fn decode_authority_seq(raw: &[u8]) -> Result<u64> {
    let signed: SignedStatement<WorkspaceAuthorityStatement> = SignedStatement::decode(raw)
        .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
    Ok(signed.statement.authority_seq)
}

/// Decode a canonical signed `WorkspaceAuthorityStatement` WITHOUT verifying its
/// signature (framing/structure only) to read its `genesis_wk_version`.
///
/// This is used solely to enforce genesis immutability against an
/// ALREADY-verified stored statement; callers must never persist bytes accepted
/// by this helper without strict signature verification.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, or non-canonical statements.
fn decode_genesis_wk_version(raw: &[u8]) -> Result<u64> {
    let signed: SignedStatement<WorkspaceAuthorityStatement> = SignedStatement::decode(raw)
        .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
    Ok(signed.statement.genesis_wk_version)
}

/// Driver-agnostic KeyVault store contract with full behavioral parity across
/// the in-memory and PostgreSQL backends.
pub trait KeyVaultStore: Send + Sync {
    /// Register or update the opaque resource row for `(workspace, resource)`.
    ///
    /// Returns the stored resource after the write. Fails closed with
    /// [`ErrorCode::WkekEpochStale`] when the workspace WKEK epoch is stale,
    /// and with [`ErrorCode::BlobCommitmentRequired`] (one-way ratchet) when
    /// the target resource row is already committed (`revision > 0` or a head
    /// blob exists) — only `commit_blob_freshness` may advance a committed
    /// resource.
    ///
    /// # Errors
    ///
    /// Typed [`ServerError`] only; never raw SQL text or credentials.
    fn put_resource(
        &self,
        resource: &OpaqueResource,
    ) -> impl std::future::Future<Output = Result<OpaqueResource>> + Send;

    /// Fetch an opaque resource row.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when absent.
    fn get_resource(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) -> impl std::future::Future<Output = Result<OpaqueResource>> + Send;

    /// Apply a `BlobFreshnessCommitment` CAS: `expected_revision -> rev + 1`,
    /// `prev_blob_sha256` chaining, and the one-way ratchet.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::CommitmentConflict`] on any CAS precondition failure,
    /// [`ErrorCode::WkekEpochStale`] when the workspace epoch is stale,
    /// [`ErrorCode::NotFound`] when the resource is unknown.
    fn commit_blob_freshness(
        &self,
        input: &BlobFreshnessCommitmentInput,
    ) -> impl std::future::Future<Output = Result<BlobFreshnessCommitment>> + Send;

    /// Create the initial WKEK epoch (`epoch = 1`, `ACTIVE`) for a workspace.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Conflict`] when an epoch already exists.
    fn create_wkek_epoch(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<WkekEpoch>> + Send;

    /// Fetch the current WKEK epoch for a workspace.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when no epoch exists.
    fn get_wkek_epoch(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<WkekEpoch>> + Send;

    /// Rotate the workspace WKEK to `WKEK(v+1)`; the previous epoch becomes
    /// `STALE` and the new epoch starts `ACTIVE`. A `STALE` current epoch is
    /// accepted (recovery rotation) and never bricks the workspace.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when no epoch exists;
    /// [`ErrorCode::InvalidInput`] on epoch overflow.
    fn rotate_wkek_epoch(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<WkekEpoch>> + Send;

    /// Flip the current WKEK epoch to `STALE` (device revocation / verified
    /// survivor change). Idempotent per epoch.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when no epoch exists.
    fn mark_wkek_epoch_stale(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<WkekEpoch>> + Send;

    /// Store a wrapped key envelope for `(workspace, epoch, device)`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::WkekEpochStale`] when the target epoch is not current.
    fn put_wrapped_key_envelope(
        &self,
        envelope: &WrappedKeyEnvelope,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Fetch the wrapped key envelope for `(workspace, epoch, device)`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when absent.
    fn get_wrapped_key_envelope(
        &self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<WrappedKeyEnvelope>> + Send;

    /// Persist a strictly verified `WorkspaceAuthorityStatement` with strictly
    /// monotonic governance: `authority_seq >= 1` and every accepted statement
    /// must exceed the stored sequence (no rollback, no duplicate replay).
    ///
    /// Legacy (unsigned) role mutations are locked behind
    /// [`ErrorCode::SignedAuthorityRequired`]: only statements that pass the
    /// shared strict Ed25519 verification against `expected_signer_pk` are
    /// ever persisted.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::VerificationFailed`] for forged/truncated/malleable/
    /// wrong-key statements; [`ErrorCode::InvalidInput`] when the statement
    /// targets another workspace; [`ErrorCode::Conflict`] when the sequence is
    /// `< 1` or does not strictly exceed the stored sequence.
    fn put_authority_statement(
        &self,
        record: &AuthorityStatementRecord,
        expected_signer_pk: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<AuthorityStatementRecord>> + Send;

    /// Fetch the latest persisted authority statement for a workspace.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when no statement has been verified yet.
    fn get_authority_statement(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<AuthorityStatementRecord>> + Send;

    /// Whether the workspace has a verified authority statement locking
    /// legacy unsigned role mutations.
    ///
    /// # Errors
    ///
    /// Typed [`ServerError`] only.
    fn has_verified_authority(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    /// Persist a strictly verified `WkekEpochCommitment` bound to the
    /// workspace's CURRENT WKEK epoch.
    ///
    /// The commitment's `wk_version` must equal the current epoch, its
    /// `workspace_id` must match the store key, and its `authority_seq` must
    /// be `>= 1`; wrong-workspace bindings and forged/malleable bytes fail
    /// closed identically on every backend.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::VerificationFailed`] for forged/truncated/malleable/
    /// wrong-key commitments; [`ErrorCode::InvalidInput`] when the commitment
    /// targets another workspace or a non-current epoch;
    /// [`ErrorCode::WkekEpochStale`] when the workspace has no current epoch.
    fn put_wkek_epoch_commitment(
        &self,
        commitment: &WkekEpochCommitmentRecord,
        expected_signer_pk: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<WkekEpochCommitmentRecord>> + Send;

    /// Fetch every persisted `WkekEpochCommitment` for a workspace, ordered by
    /// ascending `wk_version`.
    ///
    /// # Errors
    ///
    /// Typed [`ServerError`] only.
    fn get_wkek_epoch_commitments(
        &self,
        workspace_id: WorkspaceId,
    ) -> impl std::future::Future<Output = Result<Vec<WkekEpochCommitmentRecord>>> + Send;
}

/// Map the current epoch status for staleness gating.
#[must_use]
pub fn epoch_is_stale(status: WkekEpochStatus) -> bool {
    matches!(status, WkekEpochStatus::Stale)
}

/// Gate a workspace mutation on the workspace's current WKEK epoch, enforcing
/// the IDENTICAL fail-closed rule on every backend:
///
/// - a workspace with **no** current epoch has never been key-rotated, so any
///   mutation is rejected with [`ErrorCode::WkekEpochStale`] (fail closed —
///   key material is never stored against an unversioned epoch);
/// - a stale epoch is rejected with [`ErrorCode::WkekEpochStale`];
/// - an envelope addressed to a superseded (non-current) epoch is rejected
///   with [`ErrorCode::WkekEpochStale`] — the target epoch is retired, which
///   is exactly the staleness condition callers must handle.
///
/// # Errors
///
/// Typed [`ServerError`] with one of the codes documented above.
pub fn gate_workspace_epoch(
    current_epoch: Option<WkekEpoch>,
    envelope_epoch: Option<u64>,
) -> Result<()> {
    match current_epoch {
        None => Err(wkek_epoch_stale()),
        Some(epoch) => {
            if epoch_is_stale(epoch.status) {
                return Err(wkek_epoch_stale());
            }
            if let Some(envelope_epoch) = envelope_epoch {
                if envelope_epoch != epoch.epoch {
                    return Err(wkek_epoch_stale());
                }
            }
            Ok(())
        }
    }
}
