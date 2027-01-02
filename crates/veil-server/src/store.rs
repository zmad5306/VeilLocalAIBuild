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

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, MAX_ID_LEN};
use veil_crypto::signing::{
    BlobFreshnessCommitment as SignedBlobCommitment, DeviceRosterStatement,
    DeviceStatus as WireDeviceStatus, SignedStatement, WorkspaceAuthorityStatement, WorkspaceRole,
};

use crate::error::{ErrorCode, Result, ServerError};
use crate::http::DynKeyVaultStore;
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    DeviceRosterRecord, IdentityRootKey, OpaqueResource, WkekEpoch, WkekEpochCommitmentRecord,
    WkekEpochRotation, WkekEpochStatus, WrappedKeyEnvelope,
};
use crate::verify::{
    verify_blob_freshness_commitment, verify_device_roster_statement, verify_wkek_epoch_commitment,
    verify_workspace_authority_statement,
};

/// Default bounded page size for `get_blob_freshness_commitments` listings.
pub const DEFAULT_COMMITMENT_PAGE_LIMIT: u32 = 100;

/// Hard maximum bounded page size for `get_blob_freshness_commitments`
/// listings; any larger `limit` is rejected with
/// [`ErrorCode::InvalidInput`] before any store call.
pub const MAX_COMMITMENT_PAGE_LIMIT: u32 = 500;

/// Validate the bounded pagination arguments shared by every backend's
/// `get_blob_freshness_commitments`:
///
/// - `limit` must be `>= 1` and `<= [`MAX_COMMITMENT_PAGE_LIMIT`];
/// - `after_revision` must be `>= 1` when present (revision 0 is never a
///   persisted revision — the ratchet starts at 1) and must fit the DB `i64`
///   column domain.
///
/// Returns the validated `after_revision` as the `i64` SQL cursor value
/// (`None` maps to `0`, i.e. "from the beginning of the chain"; the SQL
/// predicate is always `revision > $cursor ORDER BY revision ASC`).
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] on any violation documented above.
pub fn validate_commitment_page(limit: u32, after_revision: Option<u64>) -> Result<i64> {
    if limit == 0 || limit > MAX_COMMITMENT_PAGE_LIMIT {
        return Err(invalid_input());
    }
    match after_revision {
        None => Ok(0),
        Some(0) => Err(invalid_input()),
        Some(value) => i64_bound(value),
    }
}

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

/// Verify a `BlobFreshnessCommitment` CAS input BEFORE any lock is acquired
/// (stateless, no stored state involved): strict Ed25519 signature
/// verification, workspace/resource binding, `revision == expected_revision +
/// 1`, `key_version >= 1`, `authority_seq >= 1`, and the DB column-domain
/// invariants. This is the ONLY place strict crypto runs for
/// `commit_blob_freshness` on both backends — it must be called exactly once,
/// strictly before any `RwLock` write guard, DB transaction, or row lock.
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] when the statement is forged,
///   truncated, malleable, wrong-key, or non-canonical (delegated to the
///   shared strict verifier).
/// - [`ErrorCode::InvalidInput`] when the statement targets a different
///   workspace or resource than the one being mutated, when `key_version` or
///   `authority_seq` is `< 1`, or when a sequence overflows the DB `i64`
///   domain.
pub fn verify_blob_freshness_input(
    input: &BlobFreshnessCommitmentInput,
) -> Result<SignedBlobCommitment> {
    // Strict Ed25519 verification via the shared canonical decoder.
    let statement =
        verify_blob_freshness_commitment(&input.statement_raw_bytes, &input.expected_signer_pk)?;
    // Fail closed on the binding BEFORE any lock is acquired: the signed
    // transcript must target exactly the workspace/resource being mutated.
    if statement.workspace_id != input.workspace_id || statement.resource_id != input.resource_id {
        return Err(invalid_input());
    }
    // Fail closed on the DB column domain and positive-sequence invariants.
    i64_bound(statement.revision)?;
    i64_bound(statement.key_version)?;
    i64_bound(statement.authority_seq)?;
    if statement.key_version < 1 {
        return Err(invalid_input());
    }
    if statement.authority_seq < 1 {
        return Err(invalid_input());
    }
    // Overflow-safe revision invariant: the signed transcript's revision MUST
    // equal expected_revision + 1. `checked_add` (never `+ 1`) so an
    // attacker-supplied `expected_revision == u64::MAX` fails closed with
    // INVALID_INPUT instead of panicking (debug) or wrapping (release).
    match input.expected_revision.checked_add(1) {
        Some(next) if statement.revision == next => {}
        _ => return Err(invalid_input()),
    }
    Ok(statement)
}

/// Validate a strictly verified `BlobFreshnessCommitment` CAS statement against
/// the stored resource head, shared by every backend so both fail closed
/// identically. The statement is the ALREADY-verified canonical transcript
/// (via [`verify_blob_freshness_input`]); this helper only applies the CAS
/// state invariants under the backend's write lock / DB transaction.
///
/// # Errors
///
/// - [`ErrorCode::WkekEpochStale`] when the workspace WKEK epoch is stale, or
///   when the statement's `key_version` does not equal the current epoch.
/// - [`ErrorCode::NotFound`] when the resource does not exist yet.
/// - [`ErrorCode::CommitmentConflict`] when `expected_revision` mismatches the
///   stored head, when `prev_blob_sha256` does not chain against the stored
///   head, or when the statement's `revision` is not `expected_revision + 1`.
pub fn check_blob_commitment(
    statement: &SignedBlobCommitment,
    input: &BlobFreshnessCommitmentInput,
    stored: Option<&OpaqueResource>,
    current_epoch: Option<u64>,
) -> Result<BlobFreshnessCommitment> {
    // Fail closed on the epoch gate: an absent current epoch rejects the
    // write, and a strictly-signed statement whose `key_version` does not
    // equal the workspace's CURRENT epoch is rejected even when the epoch is
    // ACTIVE (fail-closed key_version == current-epoch binding).
    if current_epoch != Some(statement.key_version) {
        return Err(wkek_epoch_stale());
    }
    let resource = stored.ok_or_else(not_found)?;
    if input.expected_revision != resource.revision {
        return Err(commitment_conflict());
    }
    let expected_prev = resource.head_blob_sha256.unwrap_or_default();
    if statement.prev_blob_sha256 != expected_prev {
        return Err(commitment_conflict());
    }
    // The signed transcript's revision MUST be exactly expected_revision + 1
    // (checked pre-lock in `verify_blob_freshness_input` against the raw
    // input, re-checked here for defense in depth). `checked_add` keeps this
    // overflow-safe: an attacker-supplied `expected_revision == u64::MAX`
    // fails closed with COMMITMENT_CONFLICT instead of wrapping.
    if input.expected_revision.checked_add(1) != Some(statement.revision) {
        return Err(commitment_conflict());
    }
    Ok(BlobFreshnessCommitment {
        workspace_id: statement.workspace_id.clone(),
        resource_id: statement.resource_id.clone(),
        revision: statement.revision,
        key_version: statement.key_version,
        authority_seq: statement.authority_seq,
        opaque_blob_id: statement.opaque_blob_id.as_str().to_owned(),
        prev_blob_sha256: statement.prev_blob_sha256,
        blob_sha256: statement.blob_sha256,
        statement_raw_bytes: input.statement_raw_bytes.clone(),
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

/// Statically verify a `WorkspaceAuthorityStatement` input BEFORE any lock is
/// acquired (stateless, no stored state involved): strict Ed25519 signature
/// verification, workspace binding, and the DB column-domain / positive-sequence
/// invariants. This is the ONLY place strict crypto runs for
/// `put_authority_statement` on both backends — it must be called exactly once,
/// strictly before any `RwLock` write guard, DB transaction, or advisory lock.
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] when the statement is forged,
///   truncated, malleable, wrong-key, or non-canonical (delegated to the
///   shared strict verifier).
/// - [`ErrorCode::InvalidInput`] when the statement targets a different
///   workspace than the one being mutated, when `authority_seq` overflows the
///   DB `i64` domain, or when `genesis_wk_version < 1`.
/// - [`ErrorCode::Conflict`] when `authority_seq < 1`.
pub fn verify_authority_statement_input(
    raw: &[u8],
    expected_signer_pk: &[u8; 32],
    workspace_id: WorkspaceId,
) -> Result<WorkspaceAuthorityStatement> {
    // Strict Ed25519 verification via the shared canonical decoder.
    let statement = verify_workspace_authority_statement(raw, expected_signer_pk)?;
    if statement.workspace_id != workspace_id {
        return Err(invalid_input());
    }
    // Fail closed on the DB column domain BEFORE any lock is acquired: a
    // u64 > i64::MAX authority_seq can never be stored in a BIGINT column,
    // and both backends must reject it identically.
    i64_bound(statement.authority_seq)?;
    if statement.authority_seq < 1 {
        return Err(ServerError::new(ErrorCode::Conflict));
    }
    if statement.genesis_wk_version < 1 {
        return Err(invalid_input());
    }
    Ok(statement)
}

/// Enforce the governance transition invariants of an ALREADY-verified
/// [`WorkspaceAuthorityStatement`] against the LIVE stored statement, under the
/// backend's write lock / DB transaction: `authority_seq` must strictly increase
/// (no rollback, no duplicate replay) and `genesis_wk_version` is immutable once
/// a statement exists for the workspace.
///
/// The stored `current` record is decoded EXACTLY ONCE (through the canonical
/// [`crate::verify::decode_authority_seq`] decoder) — zero crypto and zero
/// re-verification of `current` bytes happens here.
///
/// # Errors
///
/// - [`ErrorCode::Conflict`] when the statement does not strictly exceed the
///   stored `authority_seq`, or when `genesis_wk_version` differs from the
///   stored statement's genesis version.
/// - [`ErrorCode::VerificationFailed`] when the stored record's canonical
///   bytes are malformed (must never happen for already-verified state).
pub fn check_authority_transition(
    statement: &WorkspaceAuthorityStatement,
    current: Option<&AuthorityStatementRecord>,
) -> Result<()> {
    if let Some(current) = current {
        // Single canonical decode of the stored record (no signature check —
        // the stored bytes were strictly verified before persistence).
        let current_signed: SignedStatement<WorkspaceAuthorityStatement> =
            SignedStatement::decode(&current.raw_bytes)
                .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
        let current_statement = &current_signed.statement;
        if statement.authority_seq <= current_statement.authority_seq {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
        // Genesis immutability: once a workspace has a verified authority
        // statement, its `genesis_wk_version` can never change.
        if statement.genesis_wk_version != current_statement.genesis_wk_version {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
    }
    Ok(())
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

    /// Fetch persisted `BlobFreshnessCommitment` rows for a resource in bounded
    /// pages, ordered by ascending `revision`.
    ///
    /// `limit` must be `>= 1` and `<= [`MAX_COMMITMENT_PAGE_LIMIT`]; rows with
    /// `revision > after_revision` (when present) form the page, truncated to
    /// at most `limit` rows. `after_revision == None` starts from revision 1.
    ///
    /// # Errors
    ///
    /// Typed [`ServerError`] only; an empty vector is returned when no
    /// commitment matches the page window. Invalid pagination arguments are
    /// rejected with [`ErrorCode::InvalidInput`] before any storage access.
    fn get_blob_freshness_commitments(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        limit: u32,
        after_revision: Option<u64>,
    ) -> impl std::future::Future<Output = Result<Vec<BlobFreshnessCommitment>>> + Send;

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

    /// Rotate the workspace WKEK to `WKEK(v+1)` — rotation REQUIRES a
    /// [`WkekEpochRotation`] payload: the strict Ed25519-verified
    /// `WkekEpochCommitment` whose decoded `wk_version` equals
    /// `current_epoch + 1`, plus a non-empty set of unique-device
    /// `WKEK(v+1)` wrapped key envelopes. The commitment is verified BEFORE
    /// any lock/transaction is acquired; the epoch-v retirement (`STALE`),
    /// epoch-`v+1` activation, commitment persistence, and every envelope
    /// insert commit atomically in one critical section (single lock guard /
    /// single SQLx transaction, `L4 -> L5` order). The payload's
    /// [`RotationPolicy`] is enforced INSIDE that critical section:
    /// `RequireActive` rejects an absent or `STALE` current epoch with
    /// `WKEK_EPOCH_STALE`; `AllowStaleRecovery` accepts a `STALE` epoch so a
    /// revoked device can recover and the workspace is never bricked.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::VerificationFailed`] for forged/truncated/malleable/
    /// wrong-key commitment bytes; [`ErrorCode::InvalidInput`] on an empty
    /// envelope list, duplicate device ids, wrong-workspace/wrong-epoch
    /// bindings, empty envelope bytes, or epoch overflow;
    /// [`ErrorCode::WkekEpochStale`] under `RotationPolicy::RequireActive`
    /// when the current epoch is absent or `STALE`.
    fn rotate_wkek_epoch(
        &self,
        rotation: &WkekEpochRotation,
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

    /// Store a resource-scoped DEK envelope for `(workspace, resource, epoch,
    /// device)` in the isolated `resource_dek_envelopes` namespace.
    ///
    /// Enforces, atomically in ONE critical section on every backend, the L4
    /// WKEK epoch gate (absent or `STALE` epoch, or an envelope epoch that is
    /// not the current epoch -> `WKEK_EPOCH_STALE`) BEFORE the L5 checks: the
    /// owning opaque resource row must exist (`FOR UPDATE` -> `NOT_FOUND` for
    /// an unregistered `resource_id`), then the one-way commitment ratchet (a
    /// committed resource row — `revision > 0` or a head blob exists — can
    /// never receive further uncommitted envelope writes ->
    /// `BLOB_COMMITMENT_REQUIRED`), then the immutable insert (a duplicate
    /// `(workspace, resource, epoch, device)` tuple -> `CONFLICT`; never
    /// `DO UPDATE`). Strict `L4 -> L5` ordering; identical error codes on both
    /// backends.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::WkekEpochStale`] when the workspace epoch is absent or
    /// stale; [`ErrorCode::NotFound`] when the owning resource row is
    /// unregistered; [`ErrorCode::BlobCommitmentRequired`] when the owning
    /// resource row is already committed; [`ErrorCode::Conflict`] on a
    /// duplicate `(workspace, resource, epoch, device)` tuple.
    fn put_wrapped_key_envelope(
        &self,
        envelope: &WrappedKeyEnvelope,
        resource_id: &ResourceId,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Fetch the resource-scoped DEK envelope for the exact tuple
    /// `(workspace, resource, epoch, device)` from the isolated
    /// `resource_dek_envelopes` namespace. Workspace-scoped WKEK rotation
    /// envelopes are NEVER returned by this path — they live exclusively in
    /// the separate `wrapped_key_envelopes` namespace read via
    /// [`KeyVaultStore::get_wkek_envelope`].
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when the resource or envelope is missing.
    fn get_wrapped_key_envelope(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<WrappedKeyEnvelope>> + Send;

    /// Fetch the workspace-scoped WKEK rotation envelope for
    /// `(workspace, epoch, device)` from the isolated
    /// `wrapped_key_envelopes` namespace (written exclusively by
    /// [`KeyVaultStore::rotate_wkek_epoch`]). Resource-scoped DEK envelopes
    /// are NEVER returned by this path.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when absent.
    fn get_wkek_envelope(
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

/// Construct the typed identity-conflict error (never carries raw bytes, SQL
/// text, or key material).
#[must_use]
pub fn identity_conflict() -> ServerError {
    ServerError::new(ErrorCode::Conflict)
}

/// Validate a caller-supplied identity root public key (`RSK_u`): must be a
/// valid, non-weak Ed25519 verifying key (never all-zero, never the low-order
/// identity point). Enforced identically on every backend BEFORE any lock is
/// acquired.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] when `root_pk` is not a valid,
/// non-weak Ed25519 verifying key.
pub fn validate_root_pk(root_pk: &[u8; 32]) -> Result<()> {
    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(root_pk).map_err(|_| invalid_input())?;
    if verifying_key.is_weak() {
        return Err(invalid_input());
    }
    Ok(())
}

/// Shared pre-lock validation for a signed `DeviceRosterStatement` identity
/// write: strict Ed25519 verification against the pinned user root key
/// (`RSK_u`) via the single shared verifier, then the DB column-domain checks.
///
/// This MUST be invoked strictly BEFORE any `RwLock` write guard acquisition or
/// SQLx transaction begin on both backends, so forged, truncated, trailing-byte,
/// malleable, wrong-key, or unexpected-`pq_signature` statements never mutate
/// store state.
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] when the statement is forged,
///   truncated, malleable, wrong-key, or non-canonical.
/// - [`ErrorCode::InvalidInput`] when `roster_seq` overflows the DB `i64`
///   domain or `root_generation < 1`.
pub fn verify_device_roster_input(
    raw: &[u8],
    expected_root_pk: &[u8; 32],
) -> Result<DeviceRosterStatement> {
    let statement = verify_device_roster_statement(raw, expected_root_pk)?;
    // Fail closed on the DB column domain BEFORE any lock is acquired.
    i64_bound(statement.roster_seq)?;
    if statement.root_generation < 1 {
        return Err(invalid_input());
    }
    Ok(statement)
}

/// Enforce the identity invariants of an ALREADY-verified
/// [`DeviceRosterStatement`] against the caller-supplied storage key, the
/// pinned root, and the stored roster sequence, shared by every backend so both
/// fail closed identically:
///
/// - the statement's transcript `user_id` must equal the caller-supplied
///   storage key (a statement signed for user A can never be appended to user
///   B's roster chain);
/// - the statement's `root_generation` must match the pinned root generation
///   for the user;
/// - `roster_seq` must be strictly greater than the highest stored sequence
///   across every generation (no rollback, no duplicate replay).
///
/// # Errors
///
/// - [`ErrorCode::Conflict`] when the statement's transcript user differs from
///   the caller-supplied storage key, or when `roster_seq` does not strictly
///   exceed the stored maximum.
/// - [`ErrorCode::NotFound`] when no root key is pinned for the user yet.
///
/// Note: backends additionally reject a mismatch between the caller-supplied
/// expected root key and the pinned root key with [`ErrorCode::Conflict`]
/// BEFORE this check runs.
pub fn check_roster_transition(
    statement: &DeviceRosterStatement,
    caller_user_id: &UserId,
    pinned_generation: Option<u64>,
    stored_max_seq: Option<u64>,
) -> Result<()> {
    // Identity binding: the signed transcript's authoritative user must equal
    // the caller-supplied storage key, or the statement would silently extend a
    // DIFFERENT user's identity chain.
    if statement.user_id != *caller_user_id {
        return Err(identity_conflict());
    }
    match pinned_generation {
        Some(pinned) if pinned == statement.root_generation => {}
        // Unpinned user or a statement bound to a different root generation:
        // fail closed — a roster can only extend the pinned root chain.
        _ => return Err(identity_conflict()),
    }
    if let Some(max_seq) = stored_max_seq {
        if statement.roster_seq <= max_seq {
            return Err(identity_conflict());
        }
    }
    Ok(())
}

/// Driver-agnostic identity store contract: TOFU-immutable per-user root key
/// pinning and strictly monotonic signed `DeviceRosterStatement` persistence,
/// with full behavioral parity across the in-memory and PostgreSQL backends.
///
/// Lock-ordering chain (see `docs/architecture/03-server-api-and-storage-design.md`):
/// the identity root key table is the **L1** anchor for the identity chain;
/// `identity_device_rosters` is **L2** and is only ever written after the L1
/// root row is locked.
pub trait IdentityStore: Send + Sync {
    /// Pin a user identity root key (`RSK_u`) TOFU-immutable per
    /// `(user_id, root_generation)`.
    ///
    /// An identical re-pin of an existing `(user_id, root_generation)` tuple is
    /// idempotent; a CONFLICTING `root_pk` for an existing tuple is rejected.
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::InvalidInput`] when `root_pk` is not a valid, non-weak
    ///   Ed25519 verifying key or `root_generation < 1`.
    /// - [`ErrorCode::Conflict`] when a different `root_pk` is already pinned
    ///   for `(user_id, root_generation)`.
    fn pin_identity_root(
        &self,
        user_id: &UserId,
        root_generation: u64,
        root_pk: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<IdentityRootKey>> + Send;

    /// Fetch the pinned identity root key for `(user_id, root_generation)`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when no root is pinned for the tuple.
    fn get_identity_root(
        &self,
        user_id: &UserId,
        root_generation: u64,
    ) -> impl std::future::Future<Output = Result<IdentityRootKey>> + Send;

    /// Fetch the latest pinned identity root key (highest `root_generation`)
    /// for `user_id`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when no root is pinned for `user_id`.
    fn get_latest_identity_root(
        &self,
        user_id: &UserId,
    ) -> impl std::future::Future<Output = Result<IdentityRootKey>> + Send;

    /// Persist a strictly verified `DeviceRosterStatement` bound to the pinned
    /// root key of the statement's user.
    ///
    /// The statement bytes are verified strictly against the pinned root BEFORE
    /// any lock/transaction; `roster_seq` must strictly exceed every stored
    /// sequence for the user (no rollback, no duplicate replay).
    ///
    /// # Errors
    ///
    /// - [`ErrorCode::VerificationFailed`] for forged/truncated/malleable/
    ///   wrong-key statements.
    /// - [`ErrorCode::InvalidInput`] for malformed input.
    /// - [`ErrorCode::NotFound`] when no root key is pinned for the user.
    /// - [`ErrorCode::Conflict`] on a non-monotonic `roster_seq` or a root
    ///   generation mismatch.
    fn put_device_roster(
        &self,
        user_id: &UserId,
        raw_bytes: &[u8],
        expected_root_pk: &[u8; 32],
    ) -> impl std::future::Future<Output = Result<DeviceRosterRecord>> + Send;

    /// Fetch the latest persisted signed roster for a user (highest
    /// `roster_seq` across all generations).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::NotFound`] when the user has no pinned root or no roster.
    fn get_latest_device_roster(
        &self,
        user_id: &UserId,
    ) -> impl std::future::Future<Output = Result<DeviceRosterRecord>> + Send;
}

/// Object-safe adapter over the RPITIT [`IdentityStore`] trait.
///
/// The blanket impl keeps every backend usable as
/// `Arc<dyn DynIdentityStore>` without an `async-trait` dependency, mirroring
/// [`DynKeyVaultStore`].
pub trait DynIdentityStore: Send + Sync + 'static {
    /// Pin a user identity root key TOFU-immutable (see [`IdentityStore`]).
    fn pin_identity_root<'a>(
        &'a self,
        user_id: &'a UserId,
        root_generation: u64,
        root_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<IdentityRootKey>> + Send + 'a>,
    >;

    /// Fetch a pinned identity root key (see [`IdentityStore`]).
    fn get_identity_root<'a>(
        &'a self,
        user_id: &'a UserId,
        root_generation: u64,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<IdentityRootKey>> + Send + 'a>,
    >;

    /// Fetch the latest pinned identity root key for a user (see
    /// [`IdentityStore`]).
    fn get_latest_identity_root<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<IdentityRootKey>> + Send + 'a>,
    >;

    /// Persist a strictly verified `DeviceRosterStatement` (see
    /// [`IdentityStore`]).
    fn put_device_roster<'a>(
        &'a self,
        user_id: &'a UserId,
        raw_bytes: &'a [u8],
        expected_root_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<DeviceRosterRecord>> + Send + 'a>,
    >;

    /// Fetch the latest persisted signed roster for a user (see
    /// [`IdentityStore`]).
    fn get_latest_device_roster<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<DeviceRosterRecord>> + Send + 'a>,
    >;
}

impl<T: IdentityStore + ?Sized + 'static> DynIdentityStore for T {
    fn pin_identity_root<'a>(
        &'a self,
        user_id: &'a UserId,
        root_generation: u64,
        root_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<IdentityRootKey>> + Send + 'a>,
    > {
        Box::pin(self.pin_identity_root(user_id, root_generation, root_pk))
    }

    fn get_identity_root<'a>(
        &'a self,
        user_id: &'a UserId,
        root_generation: u64,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<IdentityRootKey>> + Send + 'a>,
    > {
        Box::pin(self.get_identity_root(user_id, root_generation))
    }

    fn get_latest_identity_root<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<IdentityRootKey>> + Send + 'a>,
    > {
        Box::pin(self.get_latest_identity_root(user_id))
    }

    fn put_device_roster<'a>(
        &'a self,
        user_id: &'a UserId,
        raw_bytes: &'a [u8],
        expected_root_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<DeviceRosterRecord>> + Send + 'a>,
    > {
        Box::pin(self.put_device_roster(user_id, raw_bytes, expected_root_pk))
    }

    fn get_latest_device_roster<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<DeviceRosterRecord>> + Send + 'a>,
    > {
        Box::pin(self.get_latest_device_roster(user_id))
    }
}

/// Validate the mandatory [`WkekEpochRotation`] envelope set: non-empty,
/// unique device ids, every envelope bound to the rotating workspace and the
/// new epoch, with non-empty envelope bytes. Enforced identically on every
/// backend BEFORE any state mutation, so a rejected rotation never advances
/// the epoch.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] on any violation documented above.
pub fn validate_rotation_envelopes(rotation: &WkekEpochRotation, next_epoch: u64) -> Result<()> {
    if rotation.envelopes.is_empty() {
        return Err(invalid_input());
    }
    let mut seen: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    for envelope in &rotation.envelopes {
        if envelope.workspace_id != rotation.workspace_id {
            return Err(invalid_input());
        }
        if envelope.epoch != next_epoch {
            return Err(invalid_input());
        }
        if envelope.envelope_bytes.is_empty() {
            return Err(invalid_input());
        }
        if !seen.insert(envelope.device_id) {
            return Err(invalid_input());
        }
    }
    Ok(())
}

/// Map the current epoch status for staleness gating.
#[must_use]
pub fn epoch_is_stale(status: WkekEpochStatus) -> bool {
    matches!(status, WkekEpochStatus::Stale)
}

// ---------------------------------------------------------------------------
// Per-role Ed25519 signer resolution (FIND-002 remediation)
// ---------------------------------------------------------------------------
//
// The five signed-statement HTTP endpoints must verify against DISTINCT
// per-role keys — never a single process-global signer:
//
// * `POST /v1/workspaces/{id}/authority` verifies the incoming
//   `WorkspaceAuthorityStatement` against the workspace Owner's pinned
//   identity root key (`RSK_u`);
// * the three rotation routes verify a `WkekEpochCommitment` against the
//   UNIQUE Active rotator device key (`DPK_d`) of an Owner|Admin member,
//   mirroring `veil_cli::pre_decrypt::rotator_epoch_dpk`;
// * `POST /v1/workspaces/{id}/resources/{res}/commitment` verifies a
//   `BlobFreshnessCommitment` against the writer device key (`DPK_d`)
//   named by the commitment's own signer coordinates.
//
// All three resolvers are backend-agnostic (they consume only the
// [`DynIdentityStore`]/[`DynKeyVaultStore`] traits), run STRICT Ed25519
// verification via [`crate::verify`] BEFORE any lock or transaction, and
// fail closed with [`ErrorCode::VerificationFailed`] — never leaking raw
// key bytes or statement bytes in error values.

/// Construct the typed identity-not-found error (never carries raw bytes).
#[must_use]
pub fn identity_not_found() -> ServerError {
    ServerError::new(ErrorCode::NotFound)
}

/// Resolve the workspace Owner's pinned identity root key (`RSK_u`) that must
/// sign the incoming `WorkspaceAuthorityStatement`.
///
/// Semantics (strictly BEFORE any lock or transaction):
///
/// * when the workspace already has a verified authority statement, the
///   statement's single unique `Owner` member is resolved and the signer must
///   be that Owner's pinned root key;
/// * when no verified authority statement exists yet (genesis bootstrap), the
///   incoming statement must carry exactly one `Owner` member, whose pinned
///   root the signature must verify against.
///
/// Unrostered, non-Owner, ambiguous, or forged signers all fail closed with
/// [`ErrorCode::VerificationFailed`].
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] for unrostered, non-Owner, ambiguous,
///   forged, or wrong-key statements.
/// - [`ErrorCode::NotFound`] when the resolved Owner has no pinned root yet.
/// - [`ErrorCode::InvalidInput`] when the statement's `authority_seq`/
///   `genesis_wk_version` violate the DB column-domain invariants.
pub async fn resolve_authority_signer_pk(
    vault: &dyn DynKeyVaultStore,
    identity: &dyn DynIdentityStore,
    workspace_id: WorkspaceId,
    raw: &[u8],
) -> Result<[u8; 32]> {
    // The currently verified authority statement (if any) defines the trusted
    // Owner set; the incoming statement must be verified against that Owner's
    // pinned root BEFORE any state mutation.
    let current = match vault.get_authority_statement(workspace_id.clone()).await {
        Ok(record) => Some(record),
        Err(error) if error.code() == ErrorCode::NotFound => None,
        Err(error) => return Err(error),
    };
    let incoming = decode_authority_raw(raw)?;
    if incoming.workspace_id != workspace_id {
        return Err(verification_failed());
    }
    let trusted_owner = match &current {
        Some(record) => {
            let current_statement = decode_authority_statement(record)?;
            if current_statement.workspace_id != workspace_id {
                return Err(verification_failed());
            }
            Some(unique_owner_user_id(&current_statement)?)
        }
        None => Some(unique_owner_user_id(&incoming)?),
    };
    let owner_user_id = trusted_owner.ok_or_else(verification_failed)?;
    let root_pk = pinned_root_pk(identity, &owner_user_id).await?;
    // Strict Ed25519 verification against the Owner's pinned root key.
    verify_workspace_authority_statement(raw, &root_pk).map_err(|_| verification_failed())?;
    Ok(root_pk)
}

/// Resolve the UNIQUE Active rotator device key (`DPK_d`) that must sign the
/// incoming `WkekEpochCommitment`, mirroring
/// `veil_cli::pre_decrypt::rotator_epoch_dpk`:
///
/// every member of the verified authority statement holding the Owner or Admin
/// role must have a strictly verified latest `DeviceRosterStatement` with
/// unique device ids; the commitment must verify against EXACTLY ONE such
/// Active device's `ed25519_dpk`. A revoked match, an absent roster, a
/// duplicate device id, or an ambiguous (>1) match all fail closed.
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] for unrostered, revoked, ambiguous,
///   duplicate-device, wrong-role, or forged signers.
/// - [`ErrorCode::NotFound`] when a required identity root or roster is absent.
pub async fn resolve_rotator_signer_pk(
    vault: &dyn DynKeyVaultStore,
    identity: &dyn DynIdentityStore,
    workspace_id: WorkspaceId,
    raw: &[u8],
) -> Result<[u8; 32]> {
    // Decode the commitment structurally first so its workspace binding is
    // checked before any store read.
    let commitment = decode_wkek_commitment(raw)?;
    if commitment.workspace_id != workspace_id {
        return Err(verification_failed());
    }
    // The verified authority statement defines the Owner|Admin rotator set.
    let record = vault
        .get_authority_statement(workspace_id.clone())
        .await
        .map_err(|_| verification_failed())?;
    let statement = decode_authority_statement(&record)?;
    if statement.workspace_id != workspace_id {
        return Err(verification_failed());
    }
    let mut matches = 0usize;
    let mut resolved: Option<[u8; 32]> = None;
    for member in &statement.members {
        if !matches!(member.role, WorkspaceRole::Owner | WorkspaceRole::Admin) {
            continue;
        }
        let roster = match identity.get_latest_device_roster(&member.user_id).await {
            Ok(roster) => roster,
            Err(error) if error.code() == ErrorCode::NotFound => continue,
            Err(_) => return Err(verification_failed()),
        };
        let root_pk = identity
            .get_identity_root(&member.user_id, roster.root_generation)
            .await
            .map_err(|_| verification_failed())?;
        // Strict Ed25519 verification of the roster against the pinned root.
        let roster_statement =
            verify_device_roster_statement(&roster.statement_raw_bytes, &root_pk.root_pk)
                .map_err(|_| verification_failed())?;
        if roster_statement.user_id != member.user_id {
            return Err(verification_failed());
        }
        let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
        for device in &roster_statement.devices {
            if !seen.insert(device.device_id.as_str()) {
                // Duplicate device ids inside a verified roster fail closed.
                return Err(verification_failed());
            }
            if verify_wkek_epoch_commitment(raw, &device.ed25519_dpk).is_ok() {
                if device.status != WireDeviceStatus::Active {
                    // Mirror veil_cli::pre_decrypt::rotator_epoch_dpk: a
                    // revoked device matching the signature fails closed.
                    return Err(verification_failed());
                }
                matches += 1;
                resolved = Some(device.ed25519_dpk);
            }
        }
    }
    if matches == 1 {
        Ok(resolved.ok_or_else(verification_failed)?)
    } else {
        // Absent, revoked-only, or ambiguous (>1 Active match): fail closed.
        Err(verification_failed())
    }
}

/// Resolve the writer device key (`DPK_d`) that must sign the incoming
/// `BlobFreshnessCommitment`, from the commitment's OWN signer coordinates
/// `(signer_user_id, signer_root_generation, signer_roster_seq,
/// signer_device_id)`:
///
/// the named user must hold a write-capable role (Owner|Admin|Editor) in the
/// verified authority statement, the named roster must strictly verify against
/// the pinned root, the named device must be Active with a unique device id,
/// and the commitment must strictly verify against that device's
/// `ed25519_dpk`. Viewer, unrostered, revoked, ambiguous, or forged signers
/// fail closed.
///
/// # Errors
///
/// - [`ErrorCode::VerificationFailed`] for unrostered, revoked, Viewer,
///   ambiguous, duplicate-device, wrong-role, or forged signers.
/// - [`ErrorCode::NotFound`] when the named identity root or roster is absent.
pub async fn resolve_writer_signer_pk(
    vault: &dyn DynKeyVaultStore,
    identity: &dyn DynIdentityStore,
    workspace_id: WorkspaceId,
    resource_id: ResourceId,
    raw: &[u8],
) -> Result<[u8; 32]> {
    // Decode the commitment structurally and enforce the workspace/resource
    // binding before any store read.
    let commitment = decode_blob_commitment(raw)?;
    if commitment.workspace_id != workspace_id || commitment.resource_id != resource_id {
        return Err(verification_failed());
    }
    // The verified authority statement must grant the signer a write-capable
    // role in THIS workspace.
    let record = vault
        .get_authority_statement(workspace_id.clone())
        .await
        .map_err(|_| verification_failed())?;
    let statement = decode_authority_statement(&record)?;
    if statement.workspace_id != workspace_id {
        return Err(verification_failed());
    }
    let write_capable = statement.members.iter().any(|member| {
        member.user_id == commitment.signer_user_id
            && matches!(
                member.role,
                WorkspaceRole::Owner | WorkspaceRole::Admin | WorkspaceRole::Editor
            )
    });
    if !write_capable {
        return Err(verification_failed());
    }
    // Resolve the signer's roster strictly against the pinned root.
    let roster = identity
        .get_latest_device_roster(&commitment.signer_user_id)
        .await
        .map_err(|_| verification_failed())?;
    let root_pk = identity
        .get_identity_root(&commitment.signer_user_id, roster.root_generation)
        .await
        .map_err(|_| verification_failed())?;
    let roster_statement =
        verify_device_roster_statement(&roster.statement_raw_bytes, &root_pk.root_pk)
            .map_err(|_| verification_failed())?;
    if roster_statement.user_id != commitment.signer_user_id {
        return Err(verification_failed());
    }
    if roster_statement.root_generation != commitment.signer_root_generation {
        return Err(verification_failed());
    }
    if roster_statement.roster_seq != commitment.signer_roster_seq {
        return Err(verification_failed());
    }
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut matches = 0usize;
    let mut resolved: Option<[u8; 32]> = None;
    for device in &roster_statement.devices {
        if !seen.insert(device.device_id.as_str()) {
            return Err(verification_failed());
        }
        if device.status != WireDeviceStatus::Active {
            continue;
        }
        if device.device_id == commitment.signer_device_id
            && verify_blob_freshness_commitment(raw, &device.ed25519_dpk).is_ok()
        {
            matches += 1;
            resolved = Some(device.ed25519_dpk);
        }
    }
    if matches == 1 {
        Ok(resolved.ok_or_else(verification_failed)?)
    } else {
        Err(verification_failed())
    }
}

/// Look up the pinned root key for `user_id` at the latest pinned generation
/// discoverable via the user's latest verified roster (never trusts a
/// client-supplied generation).
async fn pinned_root_pk(identity: &dyn DynIdentityStore, user_id: &UserId) -> Result<[u8; 32]> {
    let roster = identity
        .get_latest_device_roster(user_id)
        .await
        .map_err(|_| verification_failed())?;
    let root = identity
        .get_identity_root(user_id, roster.root_generation)
        .await
        .map_err(|_| verification_failed())?;
    validate_root_pk(&root.root_pk)?;
    // Defense in depth: re-verify the stored roster strictly against the
    // pinned root key before trusting its root generation.
    let roster_statement =
        verify_device_roster_statement(&roster.statement_raw_bytes, &root.root_pk)
            .map_err(|_| verification_failed())?;
    if roster_statement.user_id != *user_id
        || roster_statement.root_generation != roster.root_generation
    {
        return Err(verification_failed());
    }
    Ok(root.root_pk)
}

/// Strictly decode raw bytes into a canonical signed
/// [`WorkspaceAuthorityStatement`], mapping any framing failure to
/// [`ErrorCode::VerificationFailed`] (no raw bytes in the error).
fn decode_authority_raw(raw: &[u8]) -> Result<WorkspaceAuthorityStatement> {
    SignedStatement::<WorkspaceAuthorityStatement>::decode(raw)
        .map(|signed| signed.statement)
        .map_err(|_| verification_failed())
}

/// Strictly decode an already-persisted authority statement record's canonical
/// bytes (defense in depth — persisted bytes were verified before persistence).
fn decode_authority_statement(
    record: &AuthorityStatementRecord,
) -> Result<WorkspaceAuthorityStatement> {
    decode_authority_raw(&record.raw_bytes)
}

/// Strictly decode raw bytes into a canonical signed
/// [`veil_crypto::signing::WkekEpochCommitment`].
fn decode_wkek_commitment(raw: &[u8]) -> Result<veil_crypto::signing::WkekEpochCommitment> {
    SignedStatement::<veil_crypto::signing::WkekEpochCommitment>::decode(raw)
        .map(|signed| signed.statement)
        .map_err(|_| verification_failed())
}

/// Strictly decode raw bytes into a canonical signed
/// [`veil_crypto::signing::BlobFreshnessCommitment`].
fn decode_blob_commitment(raw: &[u8]) -> Result<veil_crypto::signing::BlobFreshnessCommitment> {
    SignedStatement::<veil_crypto::signing::BlobFreshnessCommitment>::decode(raw)
        .map(|signed| signed.statement)
        .map_err(|_| verification_failed())
}

/// Return the unique `Owner` user of a verified authority statement; ambiguous
/// (0 or >1 Owner entries) fail closed.
fn unique_owner_user_id(statement: &WorkspaceAuthorityStatement) -> Result<UserId> {
    let mut owners = statement
        .members
        .iter()
        .filter(|member| member.role == WorkspaceRole::Owner)
        .map(|member| member.user_id.clone());
    let first = owners.next().ok_or_else(verification_failed)?;
    if owners.next().is_some() {
        return Err(verification_failed());
    }
    Ok(first)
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

// ---------------------------------------------------------------------------
// Identity & session store contract (story #94)
// ---------------------------------------------------------------------------

use veil_crypto::kem_wrap::{ML_KEM_768_EK_LEN, X25519_KEY_LEN};
use zeroize::Zeroizing;

use crate::types::{AccountHandle, PasswordHash, SessionTokenHash};

/// Construct the typed conflict error (duplicate normalized handle, duplicate
/// token hash, duplicate roster sequence, ...).
#[must_use]
pub fn conflict() -> ServerError {
    ServerError::new(ErrorCode::Conflict)
}

/// Construct the typed unauthorized error (unknown handle, bad password,
/// revoked/expired session, ...). Never carries the rejected input.
#[must_use]
pub fn unauthorized() -> ServerError {
    ServerError::new(ErrorCode::Unauthorized)
}

/// Construct the typed verification-failed error.
#[must_use]
pub fn verification_failed() -> ServerError {
    ServerError::new(ErrorCode::VerificationFailed)
}

/// Current wall-clock time in whole seconds since the Unix epoch.
///
/// Falls back to `0` if the system clock is before the epoch (fail-safe,
/// never panics).
#[must_use]
pub fn now_epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate a raw account handle candidate and return its normalized form.
///
/// Shared by BOTH backends: normalization is `trim` + ASCII lowercase; the
/// normalized form must be non-empty, at most [`AccountHandle::MAX_LEN`]
/// bytes, and free of ASCII control characters (0x00..=0x1F and 0x7F).
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] for empty, overlong, or control-character
/// handles. The error never carries the rejected input.
pub fn validate_account_handle(raw: &str) -> Result<AccountHandle> {
    AccountHandle::normalize(raw)
}

/// Validate a raw session token hash candidate: exactly 64 lowercase hex
/// characters (a SHA-256 digest).
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] for any non-conforming value. The error never
/// carries the rejected input.
pub fn validate_token_hash(raw: &str) -> Result<SessionTokenHash> {
    SessionTokenHash::new(raw)
}

/// Validate a device identifier binding: the raw string must be a valid
/// [`DeviceId`] (veil-core identifier rules).
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] for malformed device identifiers.
pub fn validate_device_id(raw: &str) -> Result<DeviceId> {
    DeviceId::new(raw).map_err(|_| invalid_input())
}

/// Validate a user identifier binding: the raw string must be a valid
/// [`veil_core::UserId`].
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] for malformed user identifiers.
pub fn validate_user_id(raw: &str) -> Result<veil_core::UserId> {
    veil_core::UserId::new(raw).map_err(|_| invalid_input())
}

/// Enforce the monotonic roster sequence rule shared by both backends:
/// `roster_seq >= 1` and strictly greater than the stored head (when one
/// exists).
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] when `roster_seq < 1`;
/// [`ErrorCode::Conflict`] when the sequence does not advance.
pub fn check_roster_monotonic(current: Option<u64>, incoming: u64) -> Result<()> {
    if incoming < 1 {
        return Err(invalid_input());
    }
    match current {
        Some(head) if incoming <= head => Err(conflict()),
        _ => Ok(()),
    }
}

/// Validate a decoded [`DeviceRosterStatement`] against the account it is being
/// stored under, BEFORE any lock/transaction is opened:
///
/// - `roster_seq >= 1` (monotonic root ratchet floor);
/// - every device record binds to a valid [`DeviceId`];
/// - the statement's user identifier matches the account handle's normalized
///   form (the server treats the normalized handle as the user identifier).
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] on any violation. The error never carries key
/// material or the rejected statement.
pub fn validate_roster_binding(
    statement: &DeviceRosterStatement,
    handle: &AccountHandle,
) -> Result<()> {
    if statement.roster_seq < 1 {
        return Err(invalid_input());
    }
    // Root generation floor: generation 0 is reserved for "unpinned"; a
    // signed roster must bind to a real root chain (generation >= 1).
    if statement.root_generation < 1 {
        return Err(invalid_input());
    }
    if statement.user_id.as_str() != handle.as_str() {
        return Err(invalid_input());
    }
    if statement.devices.is_empty() {
        return Err(invalid_input());
    }
    for record in &statement.devices {
        if record.device_id.as_str().is_empty() || record.device_id.as_str().len() > MAX_ID_LEN {
            return Err(invalid_input());
        }
    }
    Ok(())
}

/// Map a wire [`WireDeviceStatus`] to the server-side lifecycle status.
#[must_use]
pub fn device_status_from_wire(status: WireDeviceStatus) -> DeviceStatus {
    match status {
        WireDeviceStatus::Active => DeviceStatus::Active,
        WireDeviceStatus::Revoked => DeviceStatus::Revoked,
    }
}

/// A 32-byte Ed25519 public key held in a [`Zeroizing`] container.
///
/// [`std::fmt::Debug`] emits `"[REDACTED]"`; equality is constant-time via
/// [`subtle::ConstantTimeEq`]; hashing folds a SHA-256 digest so raw key
/// material never appears in a hasher state.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey32(Zeroizing<[u8; 32]>);

impl PublicKey32 {
    /// Construct from raw bytes.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Borrow the raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time comparison against another key.
    #[must_use]
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl std::fmt::Debug for PublicKey32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl std::hash::Hash for PublicKey32 {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(self.0.as_slice());
        digest.as_slice().hash(state);
    }
}

/// Lifecycle status of an enrolled device public key (L2 row).
///
/// Mirrors the `device_public_keys.status` CHECK constraint added by
/// migration `0005_identity_session.sql`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DeviceStatus {
    /// Enrolled but awaiting approval.
    PendingApproval,
    /// Approved and authorized.
    Active,
    /// Revoked; sessions bound to this device are revoked atomically.
    Revoked,
}

impl DeviceStatus {
    /// Stable wire/storage representation used by both backends.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Active => "active",
            Self::Revoked => "revoked",
        }
    }
}

/// Ordered/Hash key wrapper around [`SessionTokenHash`] so token hashes can
/// key the shared `IdentitySessionState` session map (L3).
///
/// `SessionTokenHash` itself lives in `crate::types` (out of this step's write
/// scope) and only implements `PartialEq`/`Eq` (constant-time). This key
/// wrapper adds a total order over the raw digest bytes (never logged) plus a
/// SHA-256-folded `Hash` so raw digest material never appears in a hasher
/// state.
#[derive(Clone)]
pub(crate) struct SessionTokenKey(SessionTokenHash);

impl SessionTokenKey {
    /// Wrap a hash for ordered-map use.
    #[must_use]
    pub(crate) fn new(hash: SessionTokenHash) -> Self {
        Self(hash)
    }
}

impl std::fmt::Debug for SessionTokenKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for SessionTokenKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for SessionTokenKey {}

impl PartialOrd for SessionTokenKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SessionTokenKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_str().cmp(other.0.as_str())
    }
}

impl std::hash::Hash for SessionTokenKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(self.0.as_str().as_bytes());
        digest.as_slice().hash(state);
    }
}

/// A stable, server-assigned account identifier (L1 row key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(u64);

impl AccountId {
    /// Construct from a stable numeric identifier.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A stable, server-assigned session identifier (L3 row key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId(u64);

impl SessionId {
    /// Construct from a stable numeric identifier.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The numeric value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// An identity account row (L1) as returned by [`IdentityStore`].
#[derive(Clone)]
pub struct IdentityAccount {
    /// Stable server-assigned account identifier.
    pub account_id: AccountId,
    /// Normalized account handle (trim + ASCII lowercase).
    pub handle: AccountHandle,
    /// Password hash payload, held zeroizing.
    pub password_hash: PasswordHash,
    /// Current monotonic root key generation (0 until enrolment).
    pub root_generation: u64,
    /// Bound user root public key, if enrolled.
    pub root_public_key: Option<PublicKey32>,
}

impl std::fmt::Debug for IdentityAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityAccount")
            .field("account_id", &self.account_id)
            .field("handle", &self.handle.as_str())
            .field("root_generation", &self.root_generation)
            .finish_non_exhaustive()
    }
}

/// An enrolled device public key row (L2).
#[derive(Clone)]
pub struct DevicePublicKeyRecord {
    /// Validated device identifier.
    pub device_id: DeviceId,
    /// Ed25519 device signing public key (`DPK_d`).
    pub ed25519_pk: PublicKey32,
    /// X25519 public key.
    pub x25519_pk: PublicKey32,
    /// ML-KEM-768 encapsulation key, held zeroizing.
    pub ml_kem_ek: Zeroizing<Vec<u8>>,
    /// Lifecycle status.
    pub status: DeviceStatus,
}

impl std::fmt::Debug for DevicePublicKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DevicePublicKeyRecord")
            .field("device_id", &self.device_id)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// A session row (L3) as returned by [`SessionStore`].
#[derive(Clone)]
pub struct SessionRecord {
    /// Stable server-assigned session identifier.
    pub session_id: SessionId,
    /// Owning account.
    pub account_id: AccountId,
    /// Enrolling device, if any (set to `None` when the device is deleted,
    /// matching PostgreSQL's `ON DELETE SET NULL (device_id)` FK).
    pub device_id: Option<DeviceId>,
    /// SHA-256 digest of the bearer token, held zeroizing.
    pub token_hash: SessionTokenHash,
    /// Expiry instant (seconds since the Unix epoch).
    pub expires_at: u64,
    /// Revocation instant, if revoked.
    pub revoked_at: Option<u64>,
}

impl std::fmt::Debug for SessionRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionRecord")
            .field("session_id", &self.session_id)
            .field("account_id", &self.account_id)
            .field("device_id", &self.device_id)
            .field("token_hash", &self.token_hash)
            .field("expires_at", &self.expires_at)
            .field("revoked_at", &self.revoked_at)
            .finish()
    }
}

/// Input payload for [`IdentityStore::register_account`].
#[derive(Clone)]
pub struct AccountRegistration {
    /// Raw (un-normalized) account handle; the store normalizes it.
    pub handle: String,
    /// Password hash payload; held zeroizing inside the store.
    pub password_hash: PasswordHash,
}

/// Input payload for [`SessionStore::create_session`].
#[derive(Clone)]
pub struct SessionCreation {
    /// Owning account.
    pub account_id: AccountId,
    /// Enrolling device, if the session is device-bound.
    pub device_id: Option<DeviceId>,
    /// SHA-256 digest of the bearer token (validated by the store).
    pub token_hash: SessionTokenHash,
    /// Expiry instant (seconds since the Unix epoch).
    pub expires_at: u64,
}

/// Input payload for [`IdentityStore::put_device_roster`]: the canonical
/// signed bytes of a [`DeviceRosterStatement`] plus the expected signer public
/// key. Strict Ed25519 verification runs BEFORE any lock is acquired.
#[derive(Clone)]
pub struct RosterSubmission {
    /// Canonical signed statement bytes.
    pub raw_bytes: Vec<u8>,
    /// Expected Ed25519 signer public key (the user's root signing key).
    pub expected_signer_pk: [u8; 32],
}

/// The backend-neutral account identity contract (L1/L2).
///
/// Both `InMemoryAccountIdentityStore` and the PostgreSQL account identity
/// store implement this trait with identical observable semantics:
/// normalized-handle uniqueness ([`ErrorCode::Conflict`] on duplicates),
/// zeroizing password hashes, strict Ed25519 roster verification, and
/// monotonic `roster_seq >= 1` ratcheting.
///
/// This is the account-scoped binding surface of story #94; the user-scoped
/// TOFU root-key authority of story #91 remains [`IdentityStore`].
pub trait AccountIdentityStore: Send + Sync {
    /// Register a new account. Duplicate normalized handles fail closed with
    /// [`ErrorCode::Conflict`].
    fn register_account(
        &self,
        registration: &AccountRegistration,
    ) -> impl std::future::Future<Output = Result<IdentityAccount>> + Send;

    /// Look up an account by its normalized handle.
    fn get_account_by_handle(
        &self,
        handle: &AccountHandle,
    ) -> impl std::future::Future<Output = Result<IdentityAccount>> + Send;

    /// Verify a password hash against the stored account in constant time.
    /// Unknown handles and mismatches both fail closed with
    /// [`ErrorCode::Unauthorized`] (no existence oracle).
    fn verify_password(
        &self,
        handle: &AccountHandle,
        password_hash: &PasswordHash,
    ) -> impl std::future::Future<Output = Result<IdentityAccount>> + Send;

    /// Store a strictly-signed device roster for an account, enforcing strict
    /// monotonic `roster_seq`. The signature is verified BEFORE any lock.
    fn put_device_roster(
        &self,
        account_id: AccountId,
        submission: &RosterSubmission,
    ) -> impl std::future::Future<Output = Result<DeviceRosterStatement>> + Send;

    /// Read the latest stored roster for an account.
    fn get_device_roster(
        &self,
        account_id: AccountId,
    ) -> impl std::future::Future<Output = Result<DeviceRosterStatement>> + Send;

    /// Enrol or refresh a device public key row (L2).
    fn put_device_public_key(
        &self,
        account_id: AccountId,
        record: &DevicePublicKeyRecord,
    ) -> impl std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send;

    /// Look up an enrolled device public key row.
    fn get_device_public_key(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send;

    /// Revoke a device: its row transitions to
    /// [`DeviceStatus::Revoked`] and every live session bound to it is revoked
    /// atomically (identical to PostgreSQL's `ON DELETE SET NULL` + explicit
    /// session revocation in one transaction).
    fn revoke_device(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send;

    /// Delete a device row; matching sessions keep existing with
    /// `device_id = None` (mirrors `ON DELETE SET NULL (device_id)`).
    fn delete_device(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<()>> + Send;
}

/// The backend-neutral session contract (L3).
///
/// Both `InMemorySessionStore` and the PostgreSQL session store implement this
/// trait with identical observable semantics: unique token hashes, expired
/// session pruning, and device-bound revocation.
pub trait SessionStore: Send + Sync {
    /// Create a session. Duplicate token hashes fail closed with
    /// [`ErrorCode::Conflict`]; the bound device must exist and be active.
    fn create_session(
        &self,
        creation: &SessionCreation,
    ) -> impl std::future::Future<Output = Result<SessionRecord>> + Send;

    /// Resolve a live (non-revoked, non-expired) session by its token hash.
    fn get_session(
        &self,
        token_hash: &SessionTokenHash,
    ) -> impl std::future::Future<Output = Result<SessionRecord>> + Send;

    /// Revoke a single session by token hash.
    fn revoke_session(
        &self,
        token_hash: &SessionTokenHash,
    ) -> impl std::future::Future<Output = Result<SessionRecord>> + Send;

    /// Revoke every live session bound to a device.
    fn revoke_device_sessions(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<u64>> + Send;

    /// Detach the device binding from every session of a deleted device
    /// (mirrors `ON DELETE SET NULL (device_id)`). Returns the number of
    /// sessions detached.
    fn detach_device_sessions(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> impl std::future::Future<Output = Result<u64>> + Send;

    /// Delete expired sessions, returning the number pruned.
    fn prune_expired_sessions(
        &self,
        now: u64,
    ) -> impl std::future::Future<Output = Result<u64>> + Send;
}

/// The stored L2 device-roster row: the raw canonical signed wire bytes plus
/// the decoded `roster_seq` ratchet value, mirroring PostgreSQL's
/// `device_rosters (account_id, roster_seq, roster_bytes)` row. Keeping the
/// raw bytes allows read-time Ed25519 re-verification against the account's
/// pinned root key on both backends.
#[derive(Clone)]
pub struct StoredDeviceRoster {
    /// The signed roster sequence number (monotonic ratchet value).
    pub roster_seq: u64,
    /// The raw canonical signed wire bytes (never re-parsed from a decoded
    /// statement — the exact bytes that passed strict verification are stored).
    pub raw_bytes: Vec<u8>,
}

/// Shared identity/session state backing BOTH [`InMemoryIdentityStore`] and
/// [`InMemorySessionStore`].
///
/// The two stores are constructed as a pair via [`IdentitySessionState::new_pair`]
/// so `revoke_device` can atomically revoke the device's sessions and
/// `delete_device` can set `sessions.device_id = None`, matching PostgreSQL's
/// `ON DELETE SET NULL (device_id)` FK behavior exactly.
///
/// No [`RwLock`] guard is ever held across an `.await`; poisoned locks fail
/// closed with [`ErrorCode::Internal`].
#[derive(Default)]
pub struct IdentitySessionState {
    /// L1: accounts keyed by normalized handle.
    pub(crate) accounts: BTreeMap<AccountHandle, IdentityAccount>,
    /// L2: device public keys keyed by (account, device).
    pub(crate) device_keys: BTreeMap<(AccountId, DeviceId), DevicePublicKeyRecord>,
    /// L2: latest verified roster per account (raw canonical wire bytes,
    /// re-verified at read time against the account's pinned root key —
    /// identical to PostgreSQL's `device_rosters.roster_bytes` column).
    pub(crate) rosters: BTreeMap<AccountId, StoredDeviceRoster>,
    /// L3: sessions keyed by token hash digest (ordered by the digest bytes).
    pub(crate) sessions: BTreeMap<SessionTokenKey, SessionRecord>,
    /// Monotonic L1 identifier allocator.
    pub(crate) next_account_id: u64,
    /// Monotonic L3 identifier allocator.
    pub(crate) next_session_id: u64,
}

impl IdentitySessionState {
    /// Construct an empty shared state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a paired `(Arc<IdentitySessionState>, Arc<IdentitySessionState>)`
    /// handle for wiring an `InMemoryIdentityStore` and an
    /// `InMemorySessionStore` over the SAME state.
    #[must_use]
    pub fn new_pair() -> (SharedIdentitySessionState, SharedIdentitySessionState) {
        let state = Arc::new(RwLock::new(Self::new()));
        (Arc::clone(&state), Arc::clone(&state))
    }

    /// Fault-injection helper for conformance tests: remove the account's
    /// pinned root public key so `get_device_roster` fails closed with
    /// [`ErrorCode::VerificationFailed`] (mirroring the PostgreSQL
    /// missing-pinned-key path). Not part of the stable store contract.
    #[doc(hidden)]
    pub fn clear_account_root_public_key(&mut self, account_id: AccountId) {
        if let Some(account) = self
            .accounts
            .values_mut()
            .find(|account| account.account_id == account_id)
        {
            account.root_public_key = None;
        }
    }

    /// Fault-injection helper for conformance tests: replace the stored raw
    /// canonical roster wire bytes so read-time verification fails closed with
    /// [`ErrorCode::VerificationFailed`] (mirroring tampered
    /// `device_rosters.roster_bytes` on PostgreSQL). Not part of the stable
    /// store contract.
    #[doc(hidden)]
    pub fn replace_roster_bytes(&mut self, account_id: AccountId, raw_bytes: Vec<u8>) {
        if let Some(stored) = self.rosters.get_mut(&account_id) {
            stored.raw_bytes = raw_bytes;
        }
    }
}

/// Shared state handle used by the InMemory identity/session stores.
pub type SharedIdentitySessionState = Arc<RwLock<IdentitySessionState>>;

/// The single shared expiry boundary predicate for every backend: a session is
/// live (non-expired) exactly when `expires_at > now` (strictly greater). The
/// PostgreSQL pruning predicate (`DELETE ... WHERE expires_at <= $1`) and the
/// InMemory `retain` predicate both route through this helper so the two
/// backends can never diverge on the boundary second.
#[must_use]
pub fn session_expiry_is_live(expires_at: u64, now: u64) -> bool {
    expires_at > now
}

/// Look up a session row by its token hash, failing closed with
/// [`ErrorCode::Unauthorized`] when no live (non-revoked, non-expired) session
/// matches. Shared by both backends' session lookup semantics.
pub(crate) fn lookup_live_session(
    sessions: &BTreeMap<SessionTokenKey, SessionRecord>,
    token_hash: &SessionTokenHash,
    now: u64,
) -> Result<SessionRecord> {
    match sessions.get(&SessionTokenKey::new(token_hash.clone())) {
        Some(record)
            if record.revoked_at.is_none() && session_expiry_is_live(record.expires_at, now) =>
        {
            Ok(record.clone())
        }
        _ => Err(unauthorized()),
    }
}

/// Acquire the exclusive guard for a shared identity/session state, failing
/// closed on a poisoned lock with [`ErrorCode::Internal`].
pub(crate) fn lock_identity_state(
    state: &SharedIdentitySessionState,
) -> Result<std::sync::RwLockWriteGuard<'_, IdentitySessionState>> {
    state
        .write()
        .map_err(|_| ServerError::new(ErrorCode::Internal))
}

/// Acquire the shared guard for a shared identity/session state, failing closed
/// on a poisoned lock with [`ErrorCode::Internal`].
pub(crate) fn read_identity_state(
    state: &SharedIdentitySessionState,
) -> Result<std::sync::RwLockReadGuard<'_, IdentitySessionState>> {
    state
        .read()
        .map_err(|_| ServerError::new(ErrorCode::Internal))
}

/// Verify a canonical [`DeviceRosterStatement`] submission (strict Ed25519 via
/// the shared verifier) and bind it to the target account's normalized handle.
///
/// This is the ONLY strict-verification point for rosters on every backend and
/// MUST run strictly before any lock, transaction, or row lock is acquired.
///
/// # Errors
///
/// [`ErrorCode::VerificationFailed`] for forged/truncated/malleable/wrong-key
/// statements; [`ErrorCode::InvalidInput`] for binding violations.
pub fn verify_roster_submission(
    submission: &RosterSubmission,
    handle: &AccountHandle,
) -> Result<DeviceRosterStatement> {
    let statement = crate::verify::verify_device_roster_statement(
        &submission.raw_bytes,
        &submission.expected_signer_pk,
    )?;
    validate_roster_binding(&statement, handle)?;
    Ok(statement)
}

/// Validate a session creation payload BEFORE any lock is acquired:
///
/// - the token hash is an exact 64-char lowercase-hex SHA-256 digest;
/// - `expires_at` is strictly in the future relative to `now`.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] on any violation.
pub fn validate_session_creation(creation: &SessionCreation, now: u64) -> Result<()> {
    // Validate the token hash shape so malformed digests fail closed with
    // INVALID_INPUT on BOTH backends before any DB round-trip (the PostgreSQL
    // UNIQUE constraint alone would only catch duplicates, not shapes).
    SessionTokenHash::new(creation.token_hash.as_str())?;
    if creation.expires_at <= now {
        return Err(invalid_input());
    }
    Ok(())
}

/// Validate a device key payload BEFORE any lock is acquired.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] when the ML-KEM-768 encapsulation key length is
/// not exactly [`ML_KEM_768_EK_LEN`] bytes.
pub fn validate_device_key(record: &DevicePublicKeyRecord) -> Result<()> {
    if record.ml_kem_ek.len() != ML_KEM_768_EK_LEN {
        return Err(invalid_input());
    }
    if record.x25519_pk.as_bytes().len() != X25519_KEY_LEN {
        return Err(invalid_input());
    }
    Ok(())
}

/// Object-safe adapter over the RPITIT [`AccountIdentityStore`] trait so callers
/// can hold an `Arc<dyn DynAccountIdentityStore>` without an `async-trait`
/// dependency (mirrors [`DynKeyVaultStore`]).
pub trait DynAccountIdentityStore: Send + Sync + 'static {
    /// Boxed `register_account`.
    fn register_account<'a>(
        &'a self,
        registration: &'a AccountRegistration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<IdentityAccount>> + Send + 'a>>;
    /// Boxed `get_account_by_handle`.
    fn get_account_by_handle<'a>(
        &'a self,
        handle: &'a AccountHandle,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<IdentityAccount>> + Send + 'a>>;
    /// Boxed `verify_password`.
    fn verify_password<'a>(
        &'a self,
        handle: &'a AccountHandle,
        password_hash: &'a PasswordHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<IdentityAccount>> + Send + 'a>>;
    /// Boxed `put_device_roster`.
    fn put_device_roster<'a>(
        &'a self,
        account_id: AccountId,
        submission: &'a RosterSubmission,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DeviceRosterStatement>> + Send + 'a>,
    >;
    /// Boxed `get_device_roster`.
    fn get_device_roster<'a>(
        &'a self,
        account_id: AccountId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DeviceRosterStatement>> + Send + 'a>,
    >;
    /// Boxed `put_device_public_key`.
    fn put_device_public_key<'a>(
        &'a self,
        account_id: AccountId,
        record: &'a DevicePublicKeyRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send + 'a>,
    >;
    /// Boxed `get_device_public_key`.
    fn get_device_public_key<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send + 'a>,
    >;
    /// Boxed `revoke_device`.
    fn revoke_device<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send + 'a>,
    >;
    /// Boxed `delete_device`.
    fn delete_device<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;
}

/// Object-safe adapter over the RPITIT [`SessionStore`] trait (mirrors
/// [`DynKeyVaultStore`]).
pub trait DynSessionStore: Send + Sync + 'static {
    /// Boxed `create_session`.
    fn create_session<'a>(
        &'a self,
        creation: &'a SessionCreation,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SessionRecord>> + Send + 'a>>;
    /// Boxed `get_session`.
    fn get_session<'a>(
        &'a self,
        token_hash: &'a SessionTokenHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SessionRecord>> + Send + 'a>>;
    /// Boxed `revoke_session`.
    fn revoke_session<'a>(
        &'a self,
        token_hash: &'a SessionTokenHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SessionRecord>> + Send + 'a>>;
    /// Boxed `revoke_device_sessions`.
    fn revoke_device_sessions<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>>;
    /// Boxed `detach_device_sessions`.
    fn detach_device_sessions<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>>;
    /// Boxed `prune_expired_sessions`.
    fn prune_expired_sessions<'a>(
        &'a self,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>>;
}

impl<T: AccountIdentityStore + 'static> DynAccountIdentityStore for T {
    fn register_account<'a>(
        &'a self,
        registration: &'a AccountRegistration,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<IdentityAccount>> + Send + 'a>>
    {
        Box::pin(AccountIdentityStore::register_account(self, registration))
    }
    fn get_account_by_handle<'a>(
        &'a self,
        handle: &'a AccountHandle,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<IdentityAccount>> + Send + 'a>>
    {
        Box::pin(AccountIdentityStore::get_account_by_handle(self, handle))
    }
    fn verify_password<'a>(
        &'a self,
        handle: &'a AccountHandle,
        password_hash: &'a PasswordHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<IdentityAccount>> + Send + 'a>>
    {
        Box::pin(AccountIdentityStore::verify_password(
            self,
            handle,
            password_hash,
        ))
    }
    fn put_device_roster<'a>(
        &'a self,
        account_id: AccountId,
        submission: &'a RosterSubmission,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DeviceRosterStatement>> + Send + 'a>,
    > {
        Box::pin(AccountIdentityStore::put_device_roster(
            self, account_id, submission,
        ))
    }
    fn get_device_roster<'a>(
        &'a self,
        account_id: AccountId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DeviceRosterStatement>> + Send + 'a>,
    > {
        Box::pin(AccountIdentityStore::get_device_roster(self, account_id))
    }
    fn put_device_public_key<'a>(
        &'a self,
        account_id: AccountId,
        record: &'a DevicePublicKeyRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send + 'a>,
    > {
        Box::pin(AccountIdentityStore::put_device_public_key(
            self, account_id, record,
        ))
    }
    fn get_device_public_key<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send + 'a>,
    > {
        Box::pin(AccountIdentityStore::get_device_public_key(
            self, account_id, device_id,
        ))
    }
    fn revoke_device<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DevicePublicKeyRecord>> + Send + 'a>,
    > {
        Box::pin(AccountIdentityStore::revoke_device(
            self, account_id, device_id,
        ))
    }
    fn delete_device<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(AccountIdentityStore::delete_device(
            self, account_id, device_id,
        ))
    }
}

// ---------------------------------------------------------------------------
// TOTP MFA & DPoP nonce store contract (story #95)
// ---------------------------------------------------------------------------

use crate::types::{
    StepUpTokenHash, TotpSeed, DPOP_MAX_CLOCK_SKEW_SECONDS, MAX_STEP_UP_TTL_SECONDS,
};

/// Hard cap on the number of simultaneously active (unconsumed, non-expired)
/// step-up tokens per account (03 §1.3). Minting beyond this bound fails closed
/// with [`ErrorCode::Conflict`] on both backends.
pub const MAX_ACTIVE_STEP_UP_TOKENS_PER_USER: usize = 10;

/// Validate a step-up token TTL request: must satisfy
/// `1 <= ttl_seconds <= [`MAX_STEP_UP_TTL_SECONDS`]` (hard 300s cap).
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] when the TTL is `0` or exceeds the hard cap.
pub fn validate_step_up_ttl(ttl_seconds: u64) -> Result<()> {
    if ttl_seconds == 0 || ttl_seconds > MAX_STEP_UP_TTL_SECONDS as u64 {
        return Err(invalid_input());
    }
    Ok(())
}

/// Enforce the shared DPoP ±[`DPOP_MAX_CLOCK_SKEW_SECONDS`] clock-skew
/// boundary (exact boundary inclusive) identically on every backend.
///
/// Callers (DPoP middleware, story #76) MUST invoke this before accepting a
/// proof whose `iat` timestamp diverges from server time by more than 60
/// seconds; the store-level nonce bookkeeping itself is timestamp-agnostic.
///
/// # Errors
///
/// [`ErrorCode::Unauthorized`] when the absolute skew exceeds the bound. The
/// error never carries the rejected timestamps.
pub fn validate_dpop_clock_skew(now: u64, token_time: u64) -> Result<()> {
    let diff = now.max(token_time) - now.min(token_time);
    if diff > DPOP_MAX_CLOCK_SKEW_SECONDS as u64 {
        return Err(unauthorized());
    }
    Ok(())
}

/// Hard bound (in bytes) on a DPoP proof nonce, enforced identically on every
/// backend BEFORE any lock acquisition or SQL statement.
pub const MAX_DPOP_NONCE_LEN: usize = 256;

/// Validate a DPoP proof nonce: must be non-empty and at most
/// [`MAX_DPOP_NONCE_LEN`] bytes.
///
/// Callers MUST invoke this strictly BEFORE any lock acquisition or SQL
/// statement so malformed nonces never mutate store state on either backend.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] when the nonce is empty or over-length.
pub fn validate_dpop_nonce(nonce: &str) -> Result<()> {
    if nonce.is_empty() || nonce.len() > MAX_DPOP_NONCE_LEN {
        return Err(invalid_input());
    }
    Ok(())
}

/// Compute the retention expiry (seconds since the Unix epoch) for a DPoP nonce
/// recorded at `now`.
///
/// A nonce must outlive the full ±[`DPOP_MAX_CLOCK_SKEW_SECONDS`] acceptance
/// window (both the early-clock and late-clock directions), so it is retained
/// for `2 * DPOP_MAX_CLOCK_SKEW_SECONDS` seconds. Both backends route through
/// this helper so they can never diverge on the boundary.
#[must_use]
pub fn dpop_nonce_expiry_seconds(now: u64) -> u64 {
    now.saturating_add((DPOP_MAX_CLOCK_SKEW_SECONDS as u64) * 2)
}

/// A TOTP enrollment row: one per account, holding the zeroizing secret seed.
///
/// `seed` is held in a [`TotpSeed`] (`Zeroizing<Vec<u8>>`); `Debug` is
/// redacted so the secret never appears in logs or error output.
#[derive(Clone)]
pub struct TotpEnrollment {
    /// Owning account.
    pub account_id: AccountId,
    /// The TOTP secret seed (>= 16 bytes), held zeroizing.
    pub seed: TotpSeed,
    /// Whether a successful first verification has confirmed the enrollment.
    pub confirmed: bool,
    /// Highest RFC 6238 time-step counter accepted so far (replay floor).
    pub last_accepted_step: Option<u64>,
}

impl std::fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("account_id", &self.account_id)
            .field("confirmed", &self.confirmed)
            .field("last_accepted_step", &self.last_accepted_step)
            .finish_non_exhaustive()
    }
}

/// The outcome of a successful [`TotpStore::compare_and_advance_step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TotpStepAdvance {
    /// Owning account.
    pub account_id: AccountId,
    /// The accepted RFC 6238 time-step counter (`time_seconds / 30`).
    pub accepted_step: u64,
}

/// A minted step-up token row: only the SHA-256 digest of the token is ever
/// stored, held in a [`StepUpTokenHash`] (`Zeroizing<String>`).
#[derive(Debug, Clone)]
pub struct StepUpTokenRecord {
    /// Owning account.
    pub account_id: AccountId,
    /// SHA-256 digest of the step-up token, held zeroizing.
    pub token_hash: StepUpTokenHash,
    /// Expiry instant (seconds since the Unix epoch), hard-capped at a 300s
    /// TTL from minting by the store contract.
    pub expires_at: u64,
    /// Consumption instant, set exactly once by
    /// [`TotpStore::consume_step_up_token`].
    pub consumed_at: Option<u64>,
}

/// Ordered/Hash map-key wrapper around [`StepUpTokenHash`] so step-up token
/// digests can key the InMemory step-up token map.
///
/// `StepUpTokenHash` itself lives in `crate::types` and only implements
/// `PartialEq`/`Eq` (constant-time). This wrapper adds a total order over the
/// raw digest bytes plus a SHA-256-folded `Hash` so raw digest material never
/// appears in a hasher state (mirrors [`SessionTokenKey`]).
#[derive(Clone)]
pub(crate) struct StepUpTokenKey(StepUpTokenHash);

impl StepUpTokenKey {
    /// Wrap a digest for ordered-map use.
    #[must_use]
    pub(crate) fn new(hash: StepUpTokenHash) -> Self {
        Self(hash)
    }
}

impl std::fmt::Debug for StepUpTokenKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl PartialEq for StepUpTokenKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for StepUpTokenKey {}

impl PartialOrd for StepUpTokenKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for StepUpTokenKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.as_str().cmp(other.0.as_str())
    }
}

impl std::hash::Hash for StepUpTokenKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(self.0.as_str().as_bytes());
        digest.as_slice().hash(state);
    }
}

/// The backend-neutral TOTP MFA contract (story #95).
///
/// Both `InMemoryTotpStore` and `PostgresTotpStore` implement this trait with
/// identical observable semantics:
///
/// - [`TotpStore::compare_and_advance_step`] is a SINGLE atomic operation: a
///   6-digit RFC 6238 code can never be replayed within the same 30s window,
///   including concurrent in-flight attempts (InMemory: one `RwLock` write
///   guard; PostgreSQL: a single guarded `UPDATE ... WHERE last_accepted_step
///   IS NULL OR last_accepted_step < $step` — never a separate read + write).
/// - [`TotpStore::consume_step_up_token`] is likewise a SINGLE atomic
///   statement/guard: double consumption fails exactly once with
///   [`ErrorCode::NotFound`].
/// - Step-up token TTLs are hard-capped at [`MAX_STEP_UP_TTL_SECONDS`] (300s)
///   and per-user active token counts are bounded by
///   [`MAX_ACTIVE_STEP_UP_TOKENS_PER_USER`].
pub trait TotpStore: Send + Sync {
    /// Enrol (or re-enrol) an account's TOTP seed. Requires the L1 account to
    /// exist. Re-enrolment replaces the seed and resets the replay floor.
    fn enroll(
        &self,
        account_id: AccountId,
        seed: &TotpSeed,
    ) -> impl std::future::Future<Output = Result<TotpEnrollment>> + Send;

    /// Read the account's enrollment row.
    fn get_enrollment(
        &self,
        account_id: AccountId,
    ) -> impl std::future::Future<Output = Result<TotpEnrollment>> + Send;

    /// Verify a 6-digit TOTP code against the account's stored seed and
    /// atomically advance the replay floor.
    ///
    /// The code is verified (RFC 6238, ±[`crate::types::TOTP_WINDOW_DRIFT`]
    /// windows, constant-time) against the PASSED seed, which must also
    /// constant-time-equal the stored enrollment seed. A code whose time-step
    /// counter is `<= last_accepted_step` is a same-window replay and fails
    /// closed with [`ErrorCode::Conflict`].
    fn compare_and_advance_step(
        &self,
        account_id: AccountId,
        seed: &TotpSeed,
        code: &str,
        time_seconds: u64,
    ) -> impl std::future::Future<Output = Result<TotpStepAdvance>> + Send;

    /// Mint a step-up token for an account. The TTL must satisfy
    /// `1..=[`MAX_STEP_UP_TTL_SECONDS`]`; minting beyond
    /// [`MAX_ACTIVE_STEP_UP_TOKENS_PER_USER`] active tokens fails closed with
    /// [`ErrorCode::Conflict`].
    fn mint_step_up_token(
        &self,
        account_id: AccountId,
        token_hash: &StepUpTokenHash,
        ttl_seconds: u64,
    ) -> impl std::future::Future<Output = Result<StepUpTokenRecord>> + Send;

    /// Atomically consume a step-up token exactly once. Double consumption
    /// fails with [`ErrorCode::NotFound`].
    fn consume_step_up_token(
        &self,
        account_id: AccountId,
        token_hash: &StepUpTokenHash,
    ) -> impl std::future::Future<Output = Result<StepUpTokenRecord>> + Send;

    /// Delete expired step-up tokens (freeing per-user active slots),
    /// returning the number pruned.
    fn prune_expired_step_up_tokens(
        &self,
        now: u64,
    ) -> impl std::future::Future<Output = Result<u64>> + Send;
}

/// The backend-neutral DPoP replay-protection contract (story #95, 03 §2.4).
///
/// CRITICAL ORDER: callers MUST invoke
/// [`crate::verify::verify_dpop_proof_strict`] (strict Ed25519
/// `verify_strict`) STRICTLY BEFORE calling
/// [`DpopNonceStore::record_nonce`] — a failed proof must never consume or
/// shadow a nonce. Both backends document and rely on this order; the store
/// itself is a pure replay bookkeeping primitive.
///
/// `dpop_seen_nonces` carries NO foreign key onto `device_public_keys`
/// (03 §1.2): revoked/deleted devices never block or orphan nonce
/// bookkeeping.
pub trait DpopNonceStore: Send + Sync {
    /// Record a seen nonce for a device. A replay of a still-retained nonce
    /// fails closed with [`ErrorCode::Conflict`]. Nonces are retained for
    /// `2 * [`DPOP_MAX_CLOCK_SKEW_SECONDS`]` seconds (see
    /// [`dpop_nonce_expiry_seconds`]).
    fn record_nonce(
        &self,
        device_id: &DeviceId,
        nonce: &str,
        now: u64,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Whether a still-retained (non-expired) nonce exists for a device.
    fn has_nonce(
        &self,
        device_id: &DeviceId,
        nonce: &str,
        now: u64,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    /// Delete expired nonces, returning the number pruned.
    fn prune_expired_nonces(
        &self,
        now: u64,
    ) -> impl std::future::Future<Output = Result<u64>> + Send;
}

/// Object-safe adapter over the RPITIT [`TotpStore`] trait (mirrors
/// [`DynSessionStore`]).
pub trait DynTotpStore: Send + Sync + 'static {
    /// Boxed `enroll`.
    fn enroll<'a>(
        &'a self,
        account_id: AccountId,
        seed: &'a TotpSeed,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TotpEnrollment>> + Send + 'a>>;
    /// Boxed `get_enrollment`.
    fn get_enrollment<'a>(
        &'a self,
        account_id: AccountId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TotpEnrollment>> + Send + 'a>>;
    /// Boxed `compare_and_advance_step`.
    fn compare_and_advance_step<'a>(
        &'a self,
        account_id: AccountId,
        seed: &'a TotpSeed,
        code: &'a str,
        time_seconds: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TotpStepAdvance>> + Send + 'a>>;
    /// Boxed `mint_step_up_token`.
    fn mint_step_up_token<'a>(
        &'a self,
        account_id: AccountId,
        token_hash: &'a StepUpTokenHash,
        ttl_seconds: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<StepUpTokenRecord>> + Send + 'a>>;
    /// Boxed `consume_step_up_token`.
    fn consume_step_up_token<'a>(
        &'a self,
        account_id: AccountId,
        token_hash: &'a StepUpTokenHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<StepUpTokenRecord>> + Send + 'a>>;
    /// Boxed `prune_expired_step_up_tokens`.
    fn prune_expired_step_up_tokens<'a>(
        &'a self,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>>;
}

/// Object-safe adapter over the RPITIT [`DpopNonceStore`] trait (mirrors
/// [`DynSessionStore`]).
pub trait DynDpopNonceStore: Send + Sync + 'static {
    /// Boxed `record_nonce`.
    fn record_nonce<'a>(
        &'a self,
        device_id: &'a DeviceId,
        nonce: &'a str,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>>;
    /// Boxed `has_nonce`.
    fn has_nonce<'a>(
        &'a self,
        device_id: &'a DeviceId,
        nonce: &'a str,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>>;
    /// Boxed `prune_expired_nonces`.
    fn prune_expired_nonces<'a>(
        &'a self,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>>;
}

impl<T: TotpStore + 'static> DynTotpStore for T {
    fn enroll<'a>(
        &'a self,
        account_id: AccountId,
        seed: &'a TotpSeed,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TotpEnrollment>> + Send + 'a>>
    {
        Box::pin(TotpStore::enroll(self, account_id, seed))
    }
    fn get_enrollment<'a>(
        &'a self,
        account_id: AccountId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TotpEnrollment>> + Send + 'a>>
    {
        Box::pin(TotpStore::get_enrollment(self, account_id))
    }
    fn compare_and_advance_step<'a>(
        &'a self,
        account_id: AccountId,
        seed: &'a TotpSeed,
        code: &'a str,
        time_seconds: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<TotpStepAdvance>> + Send + 'a>>
    {
        Box::pin(TotpStore::compare_and_advance_step(
            self,
            account_id,
            seed,
            code,
            time_seconds,
        ))
    }
    fn mint_step_up_token<'a>(
        &'a self,
        account_id: AccountId,
        token_hash: &'a StepUpTokenHash,
        ttl_seconds: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<StepUpTokenRecord>> + Send + 'a>>
    {
        Box::pin(TotpStore::mint_step_up_token(
            self,
            account_id,
            token_hash,
            ttl_seconds,
        ))
    }
    fn consume_step_up_token<'a>(
        &'a self,
        account_id: AccountId,
        token_hash: &'a StepUpTokenHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<StepUpTokenRecord>> + Send + 'a>>
    {
        Box::pin(TotpStore::consume_step_up_token(
            self, account_id, token_hash,
        ))
    }
    fn prune_expired_step_up_tokens<'a>(
        &'a self,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(TotpStore::prune_expired_step_up_tokens(self, now))
    }
}

impl<T: DpopNonceStore + 'static> DynDpopNonceStore for T {
    fn record_nonce<'a>(
        &'a self,
        device_id: &'a DeviceId,
        nonce: &'a str,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(DpopNonceStore::record_nonce(self, device_id, nonce, now))
    }
    fn has_nonce<'a>(
        &'a self,
        device_id: &'a DeviceId,
        nonce: &'a str,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool>> + Send + 'a>> {
        Box::pin(DpopNonceStore::has_nonce(self, device_id, nonce, now))
    }
    fn prune_expired_nonces<'a>(
        &'a self,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(DpopNonceStore::prune_expired_nonces(self, now))
    }
}

impl<T: SessionStore + 'static> DynSessionStore for T {
    fn create_session<'a>(
        &'a self,
        creation: &'a SessionCreation,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SessionRecord>> + Send + 'a>>
    {
        Box::pin(SessionStore::create_session(self, creation))
    }
    fn get_session<'a>(
        &'a self,
        token_hash: &'a SessionTokenHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SessionRecord>> + Send + 'a>>
    {
        Box::pin(SessionStore::get_session(self, token_hash))
    }
    fn revoke_session<'a>(
        &'a self,
        token_hash: &'a SessionTokenHash,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<SessionRecord>> + Send + 'a>>
    {
        Box::pin(SessionStore::revoke_session(self, token_hash))
    }
    fn revoke_device_sessions<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(SessionStore::revoke_device_sessions(
            self, account_id, device_id,
        ))
    }
    fn detach_device_sessions<'a>(
        &'a self,
        account_id: AccountId,
        device_id: &'a DeviceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(SessionStore::detach_device_sessions(
            self, account_id, device_id,
        ))
    }
    fn prune_expired_sessions<'a>(
        &'a self,
        now: u64,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<u64>> + Send + 'a>> {
        Box::pin(SessionStore::prune_expired_sessions(self, now))
    }
}
