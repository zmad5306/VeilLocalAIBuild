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

use veil_core::UserId;
use veil_crypto::signing::{
    BlobFreshnessCommitment as SignedBlobCommitment, CanonicalStatement, DeviceRosterStatement,
    DeviceStatus, SignedStatement, WkekEpochCommitment, WorkspaceAuthorityStatement, WorkspaceRole,
};

use crate::error::{ErrorCode, Result, ServerError};
use crate::http::DynKeyVaultStore;
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    DeviceRosterRecord, IdentityRootKey, OpaqueResource, WkekEpoch, WkekEpochCommitmentRecord,
    WkekEpochRotation, WkekEpochStatus, WrappedKeyEnvelope,
};
use crate::verify::{
    verify_blob_freshness_commitment, verify_device_roster_statement,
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

/// Construct the typed fail-closed verification error (never carries raw key
/// bytes, statement bytes, SQL text, or credentials).
#[must_use]
pub fn verification_failed() -> ServerError {
    ServerError::new(ErrorCode::VerificationFailed)
}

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
    let trusted_owner = match &current {
        Some(record) => {
            let current_statement = decode_authority_statement(record)?;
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
        let roster = identity
            .get_latest_device_roster(&member.user_id)
            .await
            .map_err(|_| verification_failed())?;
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
        let mut seen: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
        for device in &roster_statement.devices {
            if !seen.insert(device.ed25519_dpk) {
                // Duplicate device ids inside a verified roster fail closed.
                return Err(verification_failed());
            }
            if device.status != DeviceStatus::Active {
                continue;
            }
            if ed25519_verifies(raw, &device.ed25519_dpk) {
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
    let mut seen: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    let mut matches = 0usize;
    let mut resolved: Option<[u8; 32]> = None;
    for device in &roster_statement.devices {
        if !seen.insert(device.ed25519_dpk) {
            return Err(verification_failed());
        }
        if device.status != DeviceStatus::Active {
            continue;
        }
        if device.ed25519_dpk == *commitment.signer_device_id.as_str().as_bytes()
            && ed25519_verifies(raw, &device.ed25519_dpk)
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
        .map_err(|_| identity_not_found())?;
    validate_root_pk(&root.root_pk)?;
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

/// Strict Ed25519 `verify_strict` of `raw` (a canonical signed
/// [`WkekEpochCommitment`] envelope) against `pk`, returning whether the
/// signature verifies (never propagates raw bytes).
fn ed25519_verifies(raw: &[u8], pk: &[u8; 32]) -> bool {
    let Ok(signed) = SignedStatement::<WkekEpochCommitment>::decode(raw) else {
        return false;
    };
    let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let Ok(transcript) = signed.statement.encode_canonical_transcript() else {
        return false;
    };
    verifying_key
        .verify_strict(
            &transcript,
            &ed25519_dalek::Signature::from_bytes(&signed.signature.ed25519_signature),
        )
        .is_ok()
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
