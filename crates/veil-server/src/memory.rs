//! In-memory [`KeyVaultStore`] backend, plus the paired
//! [`InMemoryIdentityStore`] / [`InMemorySessionStore`] backends for story
//! #94.
//!
//! Uses `std::sync::RwLock` guards that are ALWAYS dropped before any
//! `.await` point (no lock is ever held across an await). Poisoned locks are
//! rejected fail-closed with [`ErrorCode::Internal`] — state is NEVER silently
//! rebuilt from a fresh default.
//!
//! Lifecycle guards enforced here (mirrored 1:1 by `postgres.rs`):
//! - `create_session` requires the bound device to be [`DeviceStatus::Active`];
//!   `PendingApproval` and `Revoked` devices are rejected with
//!   [`ErrorCode::Unauthorized`].
//! - `put_device_public_key` rejects `Revoked` inbound status and refuses to
//!   resurrect a stored `Revoked` row with [`ErrorCode::Conflict`], so device
//!   revocation is strictly monotonic.
//! - `pin_identity_root` enforces the `root_generation >= 1` floor and strict
//!   monotonicity per user (regressing generations map to
//!   [`ErrorCode::Conflict`]).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};

use veil_crypto::signing::DeviceRosterStatement;

use crate::error::{ErrorCode, Result};

use crate::store::{
    check_authority_transition, check_blob_commitment, check_roster_monotonic,
    check_roster_transition, conflict, dpop_nonce_expiry_seconds, epoch_is_stale,
    lock_identity_state, now_epoch_seconds, read_identity_state, unauthorized, validate_device_key,
    validate_root_pk, validate_roster_binding, validate_rotation_envelopes,
    validate_session_creation, validate_step_up_ttl, verify_authority_statement_input,
    verify_blob_freshness_input, verify_device_roster_input, verify_roster_submission, AccountId,
    AccountIdentityStore, AccountRegistration, DevicePublicKeyRecord, DeviceStatus, DpopNonceStore,
    IdentityAccount, IdentitySessionState, KeyVaultStore, RosterSubmission, SessionCreation,
    SessionId, SessionRecord, SessionStore, SessionTokenKey, StepUpTokenKey, StepUpTokenRecord,
    TotpEnrollment, TotpStepAdvance, TotpStore, MAX_ACTIVE_STEP_UP_TOKENS_PER_USER,
};
use crate::types::{
    AccountHandle, AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    DeviceRosterRecord, IdentityRootKey, OpaqueResource, RotationPolicy, SessionTokenHash,
    StepUpTokenHash, TotpSeed, WkekEpoch, WkekEpochCommitmentRecord, WkekEpochRotation,
    WkekEpochStatus, WrappedKeyEnvelope,
};
use crate::verify::{decode_wkek_epoch_version, verify_wkek_epoch_commitment};

type ResourceKey = (WorkspaceId, ResourceId);

#[derive(Default)]
struct MemoryState {
    /// L5-ish: opaque resource rows keyed by (workspace, resource).
    resources: BTreeMap<ResourceKey, OpaqueResource>,
    /// L4: current WKEK epoch per workspace.
    wkek_epochs: BTreeMap<WorkspaceId, WkekEpoch>,
    /// L5: workspace-scoped WKEK rotation envelopes keyed by
    /// (workspace, epoch, device) — written exclusively by
    /// `rotate_wkek_epoch`, completely isolated from resource DEK envelopes.
    envelopes: BTreeMap<(WorkspaceId, u64, [u8; 32]), WrappedKeyEnvelope>,
    /// L5: resource-scoped DEK envelopes keyed by
    /// (workspace, resource, epoch, device) — isolated from the workspace
    /// WKEK rotation envelope namespace above.
    resource_envelopes: BTreeMap<(WorkspaceId, ResourceId, u64, [u8; 32]), WrappedKeyEnvelope>,
    /// L4: latest verified authority statement per workspace.
    authority_statements: BTreeMap<WorkspaceId, AuthorityStatementRecord>,
    /// L4: verified WKEK epoch commitments per workspace (ascending wk_version).
    wkek_epoch_commitments: BTreeMap<WorkspaceId, Vec<WkekEpochCommitmentRecord>>,
    /// L5: verified blob freshness commitments per (workspace, resource),
    /// appended in ascending revision order.
    blob_freshness_commitments: BTreeMap<ResourceKey, Vec<BlobFreshnessCommitment>>,
}

/// In-memory [`KeyVaultStore`] backend used for tests and local parity runs.
pub struct InMemoryKeyVaultStore {
    state: RwLock<MemoryState>,
}

impl Default for InMemoryKeyVaultStore {
    fn default() -> Self {
        Self {
            state: RwLock::new(MemoryState::default()),
        }
    }
}

impl InMemoryKeyVaultStore {
    /// Construct an empty in-memory store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire the exclusive state guard for a compound read-modify-write
    /// critical section. The `RwLock` write guard alone makes each method body
    /// atomic (no lock is ever held across an `.await`); poisoned locks are
    /// recovered fail-closed so a poisoned lock never panics.
    fn lock_state(&self) -> Result<std::sync::RwLockWriteGuard<'_, MemoryState>> {
        self.state
            .write()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))
    }
}

impl KeyVaultStore for InMemoryKeyVaultStore {
    async fn put_resource(&self, resource: &OpaqueResource) -> Result<OpaqueResource> {
        // Validate the resource is INITIAL (revision == 0, no head blob) BEFORE
        // acquiring any lock — identical rule to the PostgreSQL backend. A
        // caller-supplied head_blob_sha256 or non-zero revision would bypass
        // the commit_blob_freshness CAS chain and is rejected fail-closed.
        crate::store::validate_initial_resource(resource)?;
        let mut state = self.lock_state()?;
        // Fail closed unless the workspace has a current, non-stale WKEK epoch
        // (identical rule to the PostgreSQL backend via `gate_workspace_epoch`).
        crate::store::gate_workspace_epoch(
            state.wkek_epochs.get(&resource.workspace_id).copied(),
            None,
        )?;
        let key = (resource.workspace_id.clone(), resource.resource_id.clone());
        // One-way ratchet: insert the opaque resource row exactly once.
        // Existing rows (especially committed rows with revision > 0 or a
        // head blob) can NEVER be re-registered through the generic
        // put_resource path — only commit_blob_freshness may advance them.
        // Matches Postgres `ON CONFLICT DO NOTHING` + `rows_affected` check.
        if state.resources.contains_key(&key) {
            return Err(crate::store::blob_commitment_required());
        }
        let stored = OpaqueResource {
            workspace_id: resource.workspace_id.clone(),
            resource_id: resource.resource_id.clone(),
            head_blob_sha256: None,
            revision: 0,
        };
        state.resources.insert(key, stored.clone());
        Ok(stored)
    }

    async fn get_resource(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) -> Result<OpaqueResource> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .resources
            .get(&(workspace_id, resource_id))
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn commit_blob_freshness(
        &self,
        input: &BlobFreshnessCommitmentInput,
    ) -> Result<BlobFreshnessCommitment> {
        // Strict Ed25519 verification, workspace/resource binding,
        // revision == expected_revision + 1, and key_version >= 1 /
        // authority_seq >= 1 bounds ALL run BEFORE any RwLock write guard is
        // acquired — identical rule to the PostgreSQL backend.
        let statement = verify_blob_freshness_input(input)?;
        let mut state = self.lock_state()?;
        // Fail closed when the workspace has no current epoch, mirroring the
        // PostgreSQL backend (no epoch row -> WKEK_EPOCH_STALE). The shared
        // check_blob_commitment additionally enforces the fail-closed binding
        // statement.key_version == current epoch.
        let current_epoch = state
            .wkek_epochs
            .get(&input.workspace_id)
            .filter(|epoch| !epoch_is_stale(epoch.status))
            .map(|epoch| epoch.epoch);
        let key = (input.workspace_id.clone(), input.resource_id.clone());
        let stored = state.resources.get(&key);
        let commitment = check_blob_commitment(&statement, input, stored, current_epoch)?;
        // Fail closed: the CAS only updates an EXISTING resource row (the
        // shared check already returned NOT_FOUND when absent), so this
        // `if let` can never silently drop a write.
        if let Some(resource) = state.resources.get_mut(&key) {
            resource.revision = commitment.revision;
            resource.head_blob_sha256 = Some(commitment.blob_sha256);
        }
        // Persist the strictly verified commitment inside the SAME single
        // RwLock write-guard critical section (mirrors the PostgreSQL
        // backend's INSERT INTO blob_freshness_commitments in the same
        // transaction). No lock is ever held across an `.await`.
        state
            .blob_freshness_commitments
            .entry(key)
            .or_default()
            .push(commitment.clone());
        Ok(commitment)
    }

    async fn create_wkek_epoch(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut state = self.lock_state()?;
        if state.wkek_epochs.contains_key(&workspace_id) {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
        let epoch = WkekEpoch {
            epoch: 1,
            status: WkekEpochStatus::Active,
        };
        state.wkek_epochs.insert(workspace_id, epoch);
        Ok(epoch)
    }

    async fn get_wkek_epoch(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .wkek_epochs
            .get(&workspace_id)
            .copied()
            .ok_or_else(crate::store::not_found)
    }

    async fn rotate_wkek_epoch(&self, rotation: &WkekEpochRotation) -> Result<WkekEpoch> {
        // Strict Ed25519 verification of the WkekEpochCommitment runs BEFORE
        // any lock is acquired (identical pre-lock ordering to
        // put_authority_statement), so forged bytes can never hold the write
        // lock. The decoded wk_version is bound directly below — zero crypto
        // under the lock.
        let statement = verify_wkek_epoch_commitment(
            &rotation.commitment_raw_bytes,
            &rotation.expected_signer_pk,
        )?;
        if statement.workspace_id != rotation.workspace_id {
            return Err(crate::store::invalid_input());
        }
        if statement.authority_seq < 1 {
            return Err(crate::store::invalid_input());
        }
        crate::store::i64_bound(statement.wk_version)?;
        crate::store::i64_bound(statement.authority_seq)?;
        let mut state = self.lock_state()?;
        // Bind the commitment to this workspace's CURRENT epoch inside the
        // single atomic critical section: only wk_version == current_epoch + 1
        // may rotate; every envelope must address the new epoch; epoch
        // retirement, commitment persistence, and all envelope inserts commit
        // together or not at all.
        // RotationPolicy::RequireActive is enforced INSIDE this single atomic
        // critical section: an absent OR STALE current epoch fails closed with
        // WKEK_EPOCH_STALE (409) — never a caller-side pre-check that races
        // with mark_wkek_epoch_stale across .await points, and never a 404
        // for an unbootstrapped workspace. AllowStaleRecovery keeps the
        // recovery contract: an absent epoch is NOT_FOUND (nothing to recover).
        let current = match state.wkek_epochs.get(&rotation.workspace_id).copied() {
            Some(epoch) => {
                if rotation.policy() == RotationPolicy::RequireActive
                    && epoch_is_stale(epoch.status)
                {
                    return Err(crate::store::wkek_epoch_stale());
                }
                epoch
            }
            None if rotation.policy() == RotationPolicy::RequireActive => {
                return Err(crate::store::wkek_epoch_stale());
            }
            None => return Err(crate::store::not_found()),
        };
        let next_epoch = current
            .epoch
            .checked_add(1)
            .ok_or_else(crate::store::invalid_input)?;
        if statement.wk_version != next_epoch {
            return Err(crate::store::invalid_input());
        }
        validate_rotation_envelopes(rotation, next_epoch)?;
        if state
            .wkek_epoch_commitments
            .get(&rotation.workspace_id)
            .is_some_and(|entries| {
                entries.iter().any(|existing| {
                    decode_wkek_epoch_version(&existing.raw_bytes).ok()
                        == Some(statement.wk_version)
                })
            })
        {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
        // A STALE current epoch is accepted: rotation is the recovery path that
        // wraps WKEK(v+1) ACTIVE, so a stale workspace is never bricked.
        let next = WkekEpoch {
            epoch: next_epoch,
            status: WkekEpochStatus::Active,
        };
        state
            .wkek_epochs
            .insert(rotation.workspace_id.clone(), next);
        let entries = state
            .wkek_epoch_commitments
            .entry(rotation.workspace_id.clone())
            .or_default();
        entries.push(WkekEpochCommitmentRecord {
            workspace_id: rotation.workspace_id.clone(),
            raw_bytes: rotation.commitment_raw_bytes.clone(),
        });
        for envelope in &rotation.envelopes {
            let key = (
                envelope.workspace_id.clone(),
                envelope.epoch,
                envelope.device_id,
            );
            // Immutable, workspace-scoped WKEK rotation namespace: a replayed
            // (workspace, epoch, device) tuple fails closed with CONFLICT —
            // identical rule to the PostgreSQL backend's ON CONFLICT DO NOTHING.
            if state.envelopes.contains_key(&key) {
                return Err(crate::error::ServerError::new(ErrorCode::Conflict));
            }
            state.envelopes.insert(key, envelope.clone());
        }
        Ok(next)
    }

    async fn mark_wkek_epoch_stale(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut state = self.lock_state()?;
        let current = state
            .wkek_epochs
            .get(&workspace_id)
            .copied()
            .ok_or_else(crate::store::not_found)?;
        if epoch_is_stale(current.status) {
            // Idempotent: re-marking an already-stale epoch is a no-op that
            // returns the current STALE epoch (identical on both backends).
            return Ok(current);
        }
        let stale = WkekEpoch {
            epoch: current.epoch,
            status: WkekEpochStatus::Stale,
        };
        state.wkek_epochs.insert(workspace_id, stale);
        Ok(stale)
    }

    async fn put_wrapped_key_envelope(
        &self,
        envelope: &WrappedKeyEnvelope,
        resource_id: &ResourceId,
    ) -> Result<()> {
        let mut state = self.lock_state()?;
        // L4 first (strict L4 -> L5 order): fail closed when the workspace has
        // NO current epoch (never key-rotated) and reject envelopes addressed
        // to a superseded epoch with a distinct typed error — identical rule to
        // the PostgreSQL backend.
        crate::store::gate_workspace_epoch(
            state.wkek_epochs.get(&envelope.workspace_id).copied(),
            Some(envelope.epoch),
        )?;
        // L5 resource existence: the owning opaque resource row must be
        // registered before any resource-scoped DEK envelope is stored. An
        // unregistered resource fails closed with NOT_FOUND and NEVER mutates
        // any other namespace. Enforced atomically under the SAME single write
        // guard as the L4 gate above, in strict L4 -> L5 order.
        let existing = state
            .resources
            .get(&(envelope.workspace_id.clone(), resource_id.clone()))
            .ok_or_else(crate::store::not_found)?;
        // L5 one-way commitment ratchet: once the owning opaque resource row is
        // committed (revision > 0 or a head blob exists), further uncommitted
        // envelope writes are rejected with BLOB_COMMITMENT_REQUIRED.
        if existing.revision > 0 || existing.head_blob_sha256.is_some() {
            return Err(crate::store::blob_commitment_required());
        }
        // L5 immutable insert: the exact (workspace, resource, epoch, device)
        // tuple is stored exactly once — a replay fails closed with CONFLICT
        // (identical rule to the PostgreSQL backend's ON CONFLICT DO NOTHING).
        let key = (
            envelope.workspace_id.clone(),
            resource_id.clone(),
            envelope.epoch,
            envelope.device_id,
        );
        if state.resource_envelopes.contains_key(&key) {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
        state.resource_envelopes.insert(key, envelope.clone());
        Ok(())
    }

    async fn get_wrapped_key_envelope(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> Result<WrappedKeyEnvelope> {
        // Fail closed on the DB column domain identically to the PostgreSQL
        // backend (`i64_try(epoch)`): an epoch > i64::MAX can never exist in a
        // BIGINT column, so both backends return INVALID_INPUT.
        crate::store::i64_bound(epoch)?;
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .resource_envelopes
            .get(&(workspace_id, resource_id, epoch, *device_id))
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn get_wkek_envelope(
        &self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> Result<WrappedKeyEnvelope> {
        // Fail closed on the DB column domain identically to the PostgreSQL
        // backend (`i64_try(epoch)`): an epoch > i64::MAX can never exist in a
        // BIGINT column, so both backends return INVALID_INPUT.
        crate::store::i64_bound(epoch)?;
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .envelopes
            .get(&(workspace_id, epoch, *device_id))
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn put_authority_statement(
        &self,
        record: &AuthorityStatementRecord,
        expected_signer_pk: &[u8; 32],
    ) -> Result<AuthorityStatementRecord> {
        // Strict Ed25519 verification + workspace binding + seq/genesis
        // validation runs BEFORE the exclusive RwLock guard is acquired, so
        // untrusted/forged bytes can never hold the write lock (pre-verification
        // lock-contention DoS). Identical ordering to the PostgreSQL backend,
        // which verifies before `pool.begin()` / advisory locks. This is the
        // ONLY strict-verification point: no second decode of the raw bytes
        // happens under the lock.
        let statement = verify_authority_statement_input(
            &record.raw_bytes,
            expected_signer_pk,
            record.workspace_id.clone(),
        )?;
        let mut state = self.lock_state()?;
        // Enforce monotonicity + genesis immutability against the LIVE stored
        // statement under the exclusive guard — never against a stale
        // read-lock snapshot (TOCTOU governance-rollback race). No lock is
        // ever held across an `.await`.
        check_authority_transition(
            &statement,
            state.authority_statements.get(&record.workspace_id),
        )?;
        state.authority_statements.insert(
            record.workspace_id.clone(),
            AuthorityStatementRecord {
                workspace_id: record.workspace_id.clone(),
                raw_bytes: record.raw_bytes.clone(),
            },
        );
        let stored = state
            .authority_statements
            .get(&record.workspace_id)
            .cloned()
            .ok_or_else(crate::store::not_found)?;
        Ok(stored)
    }

    async fn get_authority_statement(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<AuthorityStatementRecord> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .authority_statements
            .get(&workspace_id)
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn has_verified_authority(&self, workspace_id: WorkspaceId) -> Result<bool> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        Ok(state.authority_statements.contains_key(&workspace_id))
    }

    async fn put_wkek_epoch_commitment(
        &self,
        commitment: &WkekEpochCommitmentRecord,
        expected_signer_pk: &[u8; 32],
    ) -> Result<WkekEpochCommitmentRecord> {
        let statement = verify_wkek_epoch_commitment(&commitment.raw_bytes, expected_signer_pk)?;
        if statement.workspace_id != commitment.workspace_id {
            return Err(crate::store::invalid_input());
        }
        if statement.authority_seq < 1 {
            return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
        }
        crate::store::i64_bound(statement.wk_version)?;
        crate::store::i64_bound(statement.authority_seq)?;
        let mut state = self.lock_state()?;
        // Bind to the workspace's CURRENT epoch: a commitment must always
        // reference the live WKEK version, never a stale or future one.
        // Staleness is checked BEFORE the wk_version comparison — identical
        // ordering to the PostgreSQL backend.
        let current = state
            .wkek_epochs
            .get(&commitment.workspace_id)
            .copied()
            .ok_or_else(crate::store::wkek_epoch_stale)?;
        if epoch_is_stale(current.status) {
            return Err(crate::store::wkek_epoch_stale());
        }
        if statement.wk_version != current.epoch {
            return Err(crate::store::invalid_input());
        }
        let entries = state
            .wkek_epoch_commitments
            .entry(commitment.workspace_id.clone())
            .or_default();
        if entries.iter().any(|existing| {
            decode_wkek_epoch_version(&existing.raw_bytes).ok() == Some(statement.wk_version)
        }) {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
        entries.push(WkekEpochCommitmentRecord {
            workspace_id: commitment.workspace_id.clone(),
            raw_bytes: commitment.raw_bytes.clone(),
        });
        Ok(commitment.clone())
    }

    async fn get_wkek_epoch_commitments(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<WkekEpochCommitmentRecord>> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        let mut rows = state
            .wkek_epoch_commitments
            .get(&workspace_id)
            .cloned()
            .unwrap_or_default();
        rows.sort_by_key(|record| decode_wkek_epoch_version(&record.raw_bytes).unwrap_or_default());
        Ok(rows)
    }

    async fn get_blob_freshness_commitments(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        limit: u32,
        after_revision: Option<u64>,
    ) -> Result<Vec<BlobFreshnessCommitment>> {
        let after = crate::store::validate_commitment_page(limit, after_revision)?;
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        let rows: Vec<BlobFreshnessCommitment> = state
            .blob_freshness_commitments
            .get(&(workspace_id, resource_id))
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|commitment| commitment.revision as i64 > after)
            .take(limit as usize)
            .collect();
        Ok(rows)
    }
}

/// In-memory [`crate::store::IdentityStore`] backend (main #91 user-scoped
/// surface: pinned identity root keys + strictly monotonic signed device
/// rosters keyed by [`UserId`]).
///
/// Uses the same `std::sync::RwLock` discipline as
/// [`InMemoryKeyVaultStore`]: strict Ed25519 verification runs BEFORE any lock
/// is acquired, and no lock is ever held across an `.await` point. Poisoned
/// locks are rejected fail-closed with [`ErrorCode::Internal`]; state is never
/// silently rebuilt from a fresh default.
#[derive(Default)]
pub struct InMemoryIdentityStore {
    state: RwLock<IdentityMemoryState>,
}

#[derive(Default)]
struct IdentityMemoryState {
    /// L1: pinned identity root keys keyed by (user, root_generation).
    roots: BTreeMap<(UserId, u64), IdentityRootKey>,
    /// L2: strictly monotonic signed device rosters keyed by user.
    rosters: BTreeMap<UserId, Vec<DeviceRosterRecord>>,
}

impl InMemoryIdentityStore {
    /// Construct an empty in-memory identity store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire the exclusive state guard for a compound read-modify-write
    /// critical section. Poisoned locks are rejected fail-closed with
    /// [`ErrorCode::Internal`]; state is NEVER silently rebuilt.
    fn lock_state(&self) -> Result<std::sync::RwLockWriteGuard<'_, IdentityMemoryState>> {
        self.state
            .write()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))
    }
}

impl crate::store::IdentityStore for InMemoryIdentityStore {
    async fn pin_identity_root(
        &self,
        user_id: &UserId,
        root_generation: u64,
        root_pk: &[u8; 32],
    ) -> Result<IdentityRootKey> {
        // Validate the root key BEFORE acquiring any lock — identical rule to
        // the PostgreSQL backend.
        validate_root_pk(root_pk)?;
        crate::store::i64_bound(root_generation)?;
        if root_generation < 1 {
            return Err(crate::store::invalid_input());
        }
        let mut state = self.lock_state()?;
        let key = (user_id.clone(), root_generation);
        // TOFU immutability: an identical re-pin is idempotent; a conflicting
        // root_pk for the same tuple is rejected fail-closed.
        if let Some(existing) = state.roots.get(&key) {
            if existing.root_pk != *root_pk {
                return Err(crate::store::identity_conflict());
            }
            return Ok(existing.clone());
        }
        let record = IdentityRootKey {
            user_id: user_id.clone(),
            root_generation,
            root_pk: *root_pk,
        };
        state.roots.insert(key, record.clone());
        Ok(record)
    }

    async fn get_identity_root(
        &self,
        user_id: &UserId,
        root_generation: u64,
    ) -> Result<IdentityRootKey> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .roots
            .get(&(user_id.clone(), root_generation))
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn get_latest_identity_root(&self, user_id: &UserId) -> Result<IdentityRootKey> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .roots
            .range((user_id.clone(), 1)..=(user_id.clone(), u64::MAX))
            .next_back()
            .map(|(_, record)| record.clone())
            .ok_or_else(crate::store::not_found)
    }

    async fn put_device_roster(
        &self,
        user_id: &UserId,
        raw_bytes: &[u8],
        expected_root_pk: &[u8; 32],
    ) -> Result<DeviceRosterRecord> {
        // Strict Ed25519 verification runs STRICTLY BEFORE any lock is
        // acquired: forged, truncated, trailing-byte, malleable, or wrong-key
        // statements never mutate state.
        let statement = verify_device_roster_input(raw_bytes, expected_root_pk)?;
        // The caller-supplied expected root key must equal the pinned root for
        // the statement's root generation (fail closed on unbound writes).
        validate_root_pk(expected_root_pk)?;
        // Shared monotonicity floor (identical to the PostgreSQL backend):
        // `roster_seq >= 1` and `root_generation >= 1` — generation 0 is
        // reserved for the "unpinned" state and can never anchor a real
        // identity chain.
        check_roster_monotonic(None, statement.roster_seq)?;
        if statement.root_generation < 1 {
            return Err(crate::store::invalid_input());
        }
        let mut state = self.lock_state()?;
        let pinned = state
            .roots
            .get(&(user_id.clone(), statement.root_generation))
            .map(|record| (record.root_generation, record.root_pk));
        let (pinned_pk_generation, pinned_pk) = pinned.ok_or_else(crate::store::not_found)?;
        if pinned_pk != *expected_root_pk {
            return Err(crate::store::identity_conflict());
        }
        let stored_max = state
            .rosters
            .get(user_id)
            .and_then(|rows| rows.iter().map(|record| record.roster_seq).max());
        check_roster_transition(&statement, user_id, Some(pinned_pk_generation), stored_max)?;
        let record = DeviceRosterRecord {
            user_id: user_id.clone(),
            root_generation: statement.root_generation,
            roster_seq: statement.roster_seq,
            statement_raw_bytes: raw_bytes.to_vec(),
        };
        state
            .rosters
            .entry(user_id.clone())
            .or_default()
            .push(record.clone());
        Ok(record)
    }

    async fn get_latest_device_roster(&self, user_id: &UserId) -> Result<DeviceRosterRecord> {
        let state = self
            .state
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        state
            .rosters
            .get(user_id)
            .and_then(|rows| rows.iter().max_by_key(|record| record.roster_seq).cloned())
            .ok_or_else(crate::store::not_found)
    }
}

// ---------------------------------------------------------------------------
// InMemory identity & session stores (story #94)
// ---------------------------------------------------------------------------

/// In-memory [`AccountIdentityStore`] backend (story #94 account-scoped
/// surface).
///
/// Shares its [`IdentitySessionState`] with the paired
/// [`InMemorySessionStore`] (constructed via
/// [`InMemoryAccountIdentityStore::new_with_state`]) so `revoke_device`
/// atomically revokes the device's sessions and `delete_device` sets
/// `sessions.device_id = None`, matching PostgreSQL's `ON DELETE SET NULL
/// (device_id)` FK exactly.
pub struct InMemoryAccountIdentityStore {
    state: Arc<RwLock<IdentitySessionState>>,
}

impl Default for InMemoryAccountIdentityStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAccountIdentityStore {
    /// Construct a standalone in-memory identity store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(IdentitySessionState::new())),
        }
    }

    /// Construct an in-memory identity store sharing an existing paired state
    /// (see [`IdentitySessionState::new_pair`]).
    #[must_use]
    pub fn new_with_state(state: Arc<RwLock<IdentitySessionState>>) -> Self {
        Self { state }
    }

    /// Borrow the shared state handle (used by conformance wiring).
    #[must_use]
    pub fn state(&self) -> &Arc<RwLock<IdentitySessionState>> {
        &self.state
    }
}

impl AccountIdentityStore for InMemoryAccountIdentityStore {
    async fn register_account(
        &self,
        registration: &AccountRegistration,
    ) -> Result<IdentityAccount> {
        // Normalize + validate BEFORE acquiring the lock so the critical
        // section only holds the guard for the map mutation.
        let handle = crate::store::validate_account_handle(&registration.handle)?;
        let mut state = lock_identity_state(&self.state)?;
        if state.accounts.contains_key(&handle) {
            return Err(conflict());
        }
        state.next_account_id += 1;
        let account = IdentityAccount {
            account_id: AccountId::new(state.next_account_id),
            handle: handle.clone(),
            password_hash: registration.password_hash.clone(),
            root_generation: 0,
            root_public_key: None,
        };
        // `BTreeMap::insert` returns `None` when the key was NEW (the success
        // path); the duplicate case was already rejected above via
        // `contains_key`, so no error mapping is needed here.
        state.accounts.insert(handle, account.clone());
        Ok(account)
    }

    async fn get_account_by_handle(&self, handle: &AccountHandle) -> Result<IdentityAccount> {
        let state = read_identity_state(&self.state)?;
        state.accounts.get(handle).cloned().ok_or_else(unauthorized)
    }

    async fn verify_password(
        &self,
        handle: &AccountHandle,
        password_hash: &crate::types::PasswordHash,
    ) -> Result<IdentityAccount> {
        let state = read_identity_state(&self.state)?;
        match state.accounts.get(handle) {
            Some(account) if account.password_hash.constant_time_eq(password_hash) => {
                Ok(account.clone())
            }
            // Unknown handle and mismatch both fail closed identically: no
            // existence oracle.
            _ => Err(unauthorized()),
        }
    }

    async fn put_device_roster(
        &self,
        account_id: AccountId,
        submission: &RosterSubmission,
    ) -> Result<DeviceRosterStatement> {
        // Strict Ed25519 verification runs BEFORE any lock is acquired.
        let handle = {
            let state = read_identity_state(&self.state)?;
            state
                .accounts
                .values()
                .find(|account| account.account_id == account_id)
                .map(|account| account.handle.clone())
                .ok_or_else(unauthorized)?
        };
        let statement = verify_roster_submission(submission, &handle)?;
        validate_roster_binding(&statement, &handle)?;

        // Ascending L1 -> L2 lock discipline in ONE atomic critical section:
        // the L1 account-existence check runs first, then the L2 monotonic
        // roster ratchet, both under the same write guard so the
        // check-then-write sequence is atomic.
        let mut state = lock_identity_state(&self.state)?;
        // L1: the account must exist and any pinned root public key must match
        // (checked BEFORE the L2 monotonic roster ratchet).
        let existing_pk = state
            .accounts
            .values()
            .find(|account| account.account_id == account_id)
            .ok_or_else(unauthorized)?
            .root_public_key
            .clone();
        if let Some(existing) = existing_pk {
            if existing.as_bytes() != &submission.expected_signer_pk {
                return Err(crate::store::verification_failed());
            }
        }
        // L2: monotonic roster ratchet.
        check_roster_monotonic(
            state.rosters.get(&account_id).map(|r| r.roster_seq),
            statement.roster_seq,
        )?;
        // L1 write: pin the root public key on first roster and enforce the
        // monotonic root_generation floor (a statement may never regress the
        // stored account generation).
        if let Some(account) = state
            .accounts
            .values_mut()
            .find(|account| account.account_id == account_id)
        {
            if account.root_public_key.is_none() {
                account.root_public_key = Some(crate::store::PublicKey32::new(
                    submission.expected_signer_pk,
                ));
            }
            if statement.root_generation < account.root_generation {
                return Err(conflict());
            }
            account.root_generation = statement.root_generation;
        } else {
            return Err(unauthorized());
        }
        // Store the RAW canonical wire bytes (not the decoded statement) so the
        // read path re-verifies the exact bytes against the pinned root key —
        // identical to PostgreSQL's `device_rosters.roster_bytes` column.
        state.rosters.insert(
            account_id,
            crate::store::StoredDeviceRoster {
                roster_seq: statement.roster_seq,
                raw_bytes: submission.raw_bytes.clone(),
            },
        );
        Ok(statement)
    }

    async fn get_device_roster(&self, account_id: AccountId) -> Result<DeviceRosterStatement> {
        // Resolve the owning account's normalized handle and pinned root public
        // key under the read guard first (UNAUTHORIZED when the account does not
        // exist — no existence oracle), then release the guard BEFORE any
        // cryptographic verification (identical to the PostgreSQL path).
        let (handle, pinned_pk, raw_bytes) = {
            let state = read_identity_state(&self.state)?;
            let account = state
                .accounts
                .values()
                .find(|account| account.account_id == account_id)
                .ok_or_else(unauthorized)?;
            let handle = account.handle.clone();
            let pinned_pk = account.root_public_key.clone();
            let raw_bytes = state
                .rosters
                .get(&account_id)
                .map(|stored| stored.raw_bytes.clone())
                .ok_or_else(crate::store::not_found)?;
            (handle, pinned_pk, raw_bytes)
        };
        // Fail closed when the account has no pinned root public key.
        let root_pk = pinned_pk.ok_or_else(crate::store::verification_failed)?;
        // Read-time strict Ed25519 re-verification of the stored raw canonical
        // bytes against the pinned signer key, then the normalized-handle
        // binding check — byte-for-byte parity with the PostgreSQL backend.
        let statement =
            crate::verify::verify_device_roster_statement(&raw_bytes, root_pk.as_bytes())?;
        validate_roster_binding(&statement, &handle)?;
        Ok(statement)
    }

    async fn put_device_public_key(
        &self,
        account_id: AccountId,
        record: &DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord> {
        validate_device_key(record)?;
        let mut state = lock_identity_state(&self.state)?;
        // L1 must exist before L2 is written.
        if !state
            .accounts
            .values()
            .any(|account| account.account_id == account_id)
        {
            return Err(unauthorized());
        }
        // Monotonic revocation: an incoming Revoked status is rejected outright
        // (revocation happens ONLY via `revoke_device`, which atomically
        // cascades L3 session revocation), and a stored Revoked row can never
        // be resurrected by an upsert.
        if record.status == DeviceStatus::Revoked {
            return Err(conflict());
        }
        if let Some(existing) = state
            .device_keys
            .get(&(account_id, record.device_id.clone()))
        {
            if existing.status == DeviceStatus::Revoked {
                return Err(conflict());
            }
        }
        // `BTreeMap::insert` returns `None` when the key was NEW; refreshing an
        // existing device row is an intentional upsert (returns `Some(prev)`),
        // which is NOT an error.
        state
            .device_keys
            .insert((account_id, record.device_id.clone()), record.clone());
        Ok(record.clone())
    }

    async fn get_device_public_key(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<DevicePublicKeyRecord> {
        let state = read_identity_state(&self.state)?;
        state
            .device_keys
            .get(&(account_id, device_id.clone()))
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn revoke_device(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<DevicePublicKeyRecord> {
        let mut state = lock_identity_state(&self.state)?;
        // L1: the owning account must exist (parity with Postgres UNAUTHORIZED).
        if !state
            .accounts
            .values()
            .any(|account| account.account_id == account_id)
        {
            return Err(unauthorized());
        }
        // L2: transition the device row to REVOKED; double revocation fails
        // closed with NOT_FOUND (matching Postgres `status <> 'revoked'`).
        let record = state
            .device_keys
            .get_mut(&(account_id, device_id.clone()))
            .ok_or_else(crate::store::not_found)?;
        if record.status == DeviceStatus::Revoked {
            return Err(crate::store::not_found());
        }
        record.status = DeviceStatus::Revoked;
        let revoked = record.clone();
        // L3: atomically revoke every live session bound to the device.
        for session in state.sessions.values_mut() {
            if session.account_id == account_id
                && session.device_id.as_ref() == Some(device_id)
                && session.revoked_at.is_none()
            {
                session.revoked_at = Some(now_epoch_seconds());
            }
        }
        Ok(revoked)
    }

    async fn delete_device(&self, account_id: AccountId, device_id: &DeviceId) -> Result<()> {
        let mut state = lock_identity_state(&self.state)?;
        // L1: the owning account must exist (parity with Postgres UNAUTHORIZED).
        if !state
            .accounts
            .values()
            .any(|account| account.account_id == account_id)
        {
            return Err(unauthorized());
        }
        state
            .device_keys
            .remove(&(account_id, device_id.clone()))
            .ok_or_else(crate::store::not_found)?;
        // Mirror PostgreSQL's ON DELETE SET NULL (device_id).
        for session in state.sessions.values_mut() {
            if session.account_id == account_id && session.device_id.as_ref() == Some(device_id) {
                session.device_id = None;
            }
        }
        Ok(())
    }
}

/// In-memory [`SessionStore`] backend sharing state with the paired
/// [`InMemoryAccountIdentityStore`].
pub struct InMemorySessionStore {
    state: Arc<RwLock<IdentitySessionState>>,
}

impl Default for InMemorySessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemorySessionStore {
    /// Construct a standalone in-memory session store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(IdentitySessionState::new())),
        }
    }

    /// Construct an in-memory session store sharing an existing paired state
    /// (see [`IdentitySessionState::new_pair`]).
    #[must_use]
    pub fn new_with_state(state: Arc<RwLock<IdentitySessionState>>) -> Self {
        Self { state }
    }

    /// Borrow the shared state handle (used by conformance wiring).
    #[must_use]
    pub fn state(&self) -> &Arc<RwLock<IdentitySessionState>> {
        &self.state
    }
}

impl SessionStore for InMemorySessionStore {
    async fn create_session(&self, creation: &SessionCreation) -> Result<SessionRecord> {
        validate_session_creation(creation, now_epoch_seconds())?;
        let mut state = lock_identity_state(&self.state)?;
        // L1: the account must exist.
        if !state
            .accounts
            .values()
            .any(|account| account.account_id == creation.account_id)
        {
            return Err(unauthorized());
        }
        // L2: a device-bound session requires an existing, ACTIVE device:
        // PendingApproval and Revoked devices can never mint sessions.
        if let Some(device_id) = creation.device_id.as_ref() {
            match state
                .device_keys
                .get(&(creation.account_id, device_id.clone()))
            {
                Some(record) if record.status == DeviceStatus::Active => {}
                _ => return Err(unauthorized()),
            }
        }
        // UNIQUE token_hash: duplicate hashes fail closed with Conflict.
        if state
            .sessions
            .contains_key(&SessionTokenKey::new(creation.token_hash.clone()))
        {
            return Err(conflict());
        }
        state.next_session_id += 1;
        let record = SessionRecord {
            session_id: SessionId::new(state.next_session_id),
            account_id: creation.account_id,
            device_id: creation.device_id.clone(),
            token_hash: creation.token_hash.clone(),
            expires_at: creation.expires_at,
            revoked_at: None,
        };
        // `BTreeMap::insert` returns `None` when the key was NEW; the duplicate
        // token-hash case was already rejected above via `contains_key`.
        state.sessions.insert(
            SessionTokenKey::new(creation.token_hash.clone()),
            record.clone(),
        );
        Ok(record)
    }

    async fn get_session(&self, token_hash: &SessionTokenHash) -> Result<SessionRecord> {
        let state = read_identity_state(&self.state)?;
        let now = now_epoch_seconds();
        crate::store::lookup_live_session(&state.sessions, token_hash, now)
    }

    async fn revoke_session(&self, token_hash: &SessionTokenHash) -> Result<SessionRecord> {
        let mut state = lock_identity_state(&self.state)?;
        let record = state
            .sessions
            .get_mut(&SessionTokenKey::new(token_hash.clone()))
            .ok_or_else(crate::store::not_found)?;
        if record.revoked_at.is_some() {
            return Err(crate::store::not_found());
        }
        record.revoked_at = Some(now_epoch_seconds());
        Ok(record.clone())
    }

    async fn revoke_device_sessions(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<u64> {
        let mut state = lock_identity_state(&self.state)?;
        let now = now_epoch_seconds();
        let mut count = 0u64;
        for record in state.sessions.values_mut() {
            if record.account_id == account_id
                && record.device_id.as_ref() == Some(device_id)
                && record.revoked_at.is_none()
            {
                record.revoked_at = Some(now);
                count += 1;
            }
        }
        Ok(count)
    }

    async fn detach_device_sessions(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<u64> {
        let mut state = lock_identity_state(&self.state)?;
        let mut count = 0u64;
        for record in state.sessions.values_mut() {
            if record.account_id == account_id && record.device_id.as_ref() == Some(device_id) {
                record.device_id = None;
                count += 1;
            }
        }
        Ok(count)
    }

    async fn prune_expired_sessions(&self, now: u64) -> Result<u64> {
        let mut state = lock_identity_state(&self.state)?;
        let before = state.sessions.len();
        state
            .sessions
            .retain(|_, record| crate::store::session_expiry_is_live(record.expires_at, now));
        Ok((before - state.sessions.len()) as u64)
    }
}

/// Construct a paired `(InMemoryAccountIdentityStore, InMemorySessionStore)`
/// sharing a
/// single [`IdentitySessionState`], so device revocation/detachment is atomic
/// across both stores exactly as the PostgreSQL backend does in one
/// transaction.
#[must_use]
pub fn in_memory_identity_session_pair() -> (InMemoryAccountIdentityStore, InMemorySessionStore) {
    let state = Arc::new(RwLock::new(IdentitySessionState::new()));
    (
        InMemoryAccountIdentityStore::new_with_state(Arc::clone(&state)),
        InMemorySessionStore::new_with_state(state),
    )
}

// ---------------------------------------------------------------------------
// InMemory TOTP & DPoP nonce stores (story #95)
// ---------------------------------------------------------------------------

/// In-memory [`TotpStore`] backend (story #95).
///
/// Shares its [`IdentitySessionState`] with the paired
/// [`InMemoryAccountIdentityStore`] so every TOTP operation enforces L1 account
/// existence parity with the PostgreSQL backend (`totp_enrollments.account_id`
/// FK `ON DELETE CASCADE`).
///
/// Lock discipline: each mutating method performs its entire check-then-write
/// sequence under a SINGLE `RwLock` write guard that is dropped before any
/// `.await` point — never held across an await. Poisoned locks fail closed with
/// [`ErrorCode::Internal`]; state is never silently rebuilt.
pub struct InMemoryTotpStore {
    state: Arc<RwLock<IdentitySessionState>>,
    /// TOTP enrollment rows keyed by account (L1-scoped).
    enrollments: RwLock<BTreeMap<AccountId, TotpEnrollment>>,
    /// Step-up token rows keyed by the zeroizing digest wrapper.
    step_up_tokens: RwLock<BTreeMap<StepUpTokenKey, StepUpTokenRecord>>,
}

impl Default for InMemoryTotpStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryTotpStore {
    /// Construct a standalone in-memory TOTP store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(IdentitySessionState::new())),
            enrollments: RwLock::new(BTreeMap::new()),
            step_up_tokens: RwLock::new(BTreeMap::new()),
        }
    }

    /// Construct an in-memory TOTP store sharing an existing paired identity
    /// state (see [`IdentitySessionState::new_pair`]).
    #[must_use]
    pub fn new_with_state(state: Arc<RwLock<IdentitySessionState>>) -> Self {
        Self {
            state,
            enrollments: RwLock::new(BTreeMap::new()),
            step_up_tokens: RwLock::new(BTreeMap::new()),
        }
    }

    /// Borrow the shared identity state handle (used by conformance wiring).
    #[must_use]
    pub fn state(&self) -> &Arc<RwLock<IdentitySessionState>> {
        &self.state
    }

    /// Acquire the exclusive enrollment guard. Poisoned locks fail closed with
    /// [`ErrorCode::Internal`].
    fn lock_enrollments(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, BTreeMap<AccountId, TotpEnrollment>>> {
        self.enrollments
            .write()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))
    }

    /// Acquire the exclusive step-up token guard. Poisoned locks fail closed
    /// with [`ErrorCode::Internal`].
    fn lock_step_up_tokens(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, BTreeMap<StepUpTokenKey, StepUpTokenRecord>>> {
        self.step_up_tokens
            .write()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))
    }

    /// L1 existence check against the shared identity state (parity with the
    /// PostgreSQL `totp_enrollments.account_id` FK).
    fn account_exists(&self, account_id: AccountId) -> Result<()> {
        let state = read_identity_state(&self.state)?;
        if state
            .accounts
            .values()
            .any(|account| account.account_id == account_id)
        {
            Ok(())
        } else {
            Err(unauthorized())
        }
    }
}

impl TotpStore for InMemoryTotpStore {
    async fn enroll(&self, account_id: AccountId, seed: &TotpSeed) -> Result<TotpEnrollment> {
        // L1: the account must exist (parity with the Postgres FK).
        self.account_exists(account_id)?;
        // The seed length floor is enforced by `TotpSeed::new`; re-check the
        // minimum here so a caller-constructed seed can never bypass it.
        if seed.as_bytes().len() < crate::types::MIN_TOTP_SEED_LEN {
            return Err(crate::store::invalid_input());
        }
        let mut enrollments = self.lock_enrollments()?;
        // Re-enrolment replaces the seed and resets the replay floor: a fresh
        // enrollment is unconfirmed with no accepted step yet.
        let enrollment = TotpEnrollment {
            account_id,
            seed: seed.clone(),
            confirmed: false,
            last_accepted_step: None,
        };
        enrollments.insert(account_id, enrollment.clone());
        Ok(enrollment)
    }

    async fn get_enrollment(&self, account_id: AccountId) -> Result<TotpEnrollment> {
        let enrollments = self
            .enrollments
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        enrollments
            .get(&account_id)
            .cloned()
            .ok_or_else(crate::store::not_found)
    }

    async fn compare_and_advance_step(
        &self,
        account_id: AccountId,
        seed: &TotpSeed,
        code: &str,
        time_seconds: u64,
    ) -> Result<TotpStepAdvance> {
        // Verify the 6-digit code (RFC 6238, ±1 window, constant-time) against
        // the PASSED seed BEFORE acquiring any lock — identical pre-verification
        // ordering to the PostgreSQL backend.
        crate::verify::verify_totp_code(seed.as_bytes(), code, time_seconds)?;
        // Persist the MATCHED RFC 6238 counter step as the replay floor, not the
        // wall-clock step: a +1 drift-window code accepted at t=59 carries
        // counter 2, and recording 1 would allow replay at t=60.
        let accepted_step =
            crate::verify::verify_totp_code_matched_step(seed.as_bytes(), code, time_seconds)?;

        // L1: the account must exist (parity with the Postgres FOR UPDATE check).
        self.account_exists(account_id)?;

        // SINGLE atomic critical section: the entire check-then-advance sequence
        // runs under one write guard, never held across an `.await`. This is
        // the InMemory analogue of the PostgreSQL single guarded UPDATE
        // (`WHERE last_accepted_step IS NULL OR last_accepted_step < $step`):
        // a same-window code can never be replayed, including concurrent
        // in-flight attempts.
        let mut enrollments = self.lock_enrollments()?;
        let enrollment = enrollments
            .get(&account_id)
            .ok_or_else(crate::store::not_found)?;
        // The caller-supplied seed must constant-time-equal the stored seed:
        // the stored seed is authoritative.
        if !enrollment.seed.constant_time_eq(seed) {
            return Err(crate::store::verification_failed());
        }
        // Atomic replay floor: a code whose time-step counter is at or below
        // the stored floor is a same-window replay and fails closed.
        if enrollment
            .last_accepted_step
            .is_some_and(|floor| floor >= accepted_step)
        {
            return Err(conflict());
        }
        let enrollment = enrollments
            .get_mut(&account_id)
            .ok_or_else(crate::store::not_found)?;
        enrollment.last_accepted_step = Some(accepted_step);
        enrollment.confirmed = true;
        Ok(TotpStepAdvance {
            account_id,
            accepted_step,
        })
    }

    async fn mint_step_up_token(
        &self,
        account_id: AccountId,
        token_hash: &StepUpTokenHash,
        ttl_seconds: u64,
    ) -> Result<StepUpTokenRecord> {
        // TTL hard cap (1..=300s) validated BEFORE any lock is acquired.
        validate_step_up_ttl(ttl_seconds)?;
        self.account_exists(account_id)?;
        let now = now_epoch_seconds();
        let mut step_up_tokens = self.lock_step_up_tokens()?;
        // Expired tokens never occupy an active slot: prune ONLY the calling
        // account's expired rows first so expiry always frees per-user capacity
        // (parity with PostgreSQL's `DELETE FROM totp_step_up_tokens WHERE
        // account_id = $1 AND expires_at <= now`). Other accounts' expired rows
        // are left untouched — global cleanup stays exclusively in
        // `prune_expired_step_up_tokens`. Unexpired consumed tokens remain
        // retained so duplicate token hashes still fail with Conflict.
        step_up_tokens
            .retain(|_, record| record.account_id != account_id || record.expires_at > now);
        // Bounded per-user active token count.
        let active = step_up_tokens
            .values()
            .filter(|record| record.account_id == account_id && record.consumed_at.is_none())
            .count();
        if active >= MAX_ACTIVE_STEP_UP_TOKENS_PER_USER {
            return Err(conflict());
        }
        // UNIQUE token_hash: a duplicate digest fails closed with Conflict.
        let key = StepUpTokenKey::new(token_hash.clone());
        if step_up_tokens.contains_key(&key) {
            return Err(conflict());
        }
        // The store hard-caps the TTL at the caller-requested value (already
        // validated <= 300s), so `expires_at` can never exceed the cap.
        let record = StepUpTokenRecord {
            account_id,
            token_hash: token_hash.clone(),
            expires_at: now.saturating_add(ttl_seconds),
            consumed_at: None,
        };
        step_up_tokens.insert(key, record.clone());
        Ok(record)
    }

    async fn consume_step_up_token(
        &self,
        account_id: AccountId,
        token_hash: &StepUpTokenHash,
    ) -> Result<StepUpTokenRecord> {
        let now = now_epoch_seconds();
        // SINGLE atomic critical section: the lookup + consume happen under one
        // write guard (the InMemory analogue of the PostgreSQL single guarded
        // UPDATE `WHERE consumed_at IS NULL AND expires_at > now` — never a
        // separate read + revoke).
        let mut step_up_tokens = self.lock_step_up_tokens()?;
        let key = StepUpTokenKey::new(token_hash.clone());
        let record = step_up_tokens
            .get_mut(&key)
            .ok_or_else(crate::store::not_found)?;
        if record.account_id != account_id {
            return Err(crate::store::not_found());
        }
        if record.consumed_at.is_some() {
            // Double consumption fails exactly once.
            return Err(crate::store::not_found());
        }
        if record.expires_at <= now {
            // Expired tokens are not consumable; prune frees the slot.
            step_up_tokens.remove(&key);
            return Err(crate::store::not_found());
        }
        let record = step_up_tokens
            .get_mut(&key)
            .ok_or_else(crate::store::not_found)?;
        record.consumed_at = Some(now);
        Ok(record.clone())
    }

    async fn prune_expired_step_up_tokens(&self, now: u64) -> Result<u64> {
        let mut step_up_tokens = self.lock_step_up_tokens()?;
        let before = step_up_tokens.len();
        step_up_tokens.retain(|_, record| record.expires_at > now);
        Ok((before - step_up_tokens.len()) as u64)
    }
}

/// In-memory [`DpopNonceStore`] backend (story #95).
///
/// Nonce rows are keyed by `(device_id, nonce)` with NO foreign key onto the
/// device roster (03 §1.2): revoked/deleted devices never block or orphan
/// nonce bookkeeping. Callers MUST invoke
/// [`crate::verify::verify_dpop_proof_strict`] STRICTLY BEFORE
/// [`DpopNonceStore::record_nonce`] (03 §2.4 critical order); a failed proof
/// must never consume or shadow a nonce.
#[derive(Default)]
pub struct InMemoryDpopNonceStore {
    /// Retained nonces keyed by (device, nonce) -> expiry instant.
    nonces: RwLock<BTreeMap<(DeviceId, String), u64>>,
}

impl InMemoryDpopNonceStore {
    /// Construct an empty in-memory DPoP nonce store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Acquire the exclusive state guard. Poisoned locks fail closed with
    /// [`ErrorCode::Internal`].
    fn lock_state(
        &self,
    ) -> Result<std::sync::RwLockWriteGuard<'_, BTreeMap<(DeviceId, String), u64>>> {
        self.nonces
            .write()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))
    }
}

impl DpopNonceStore for InMemoryDpopNonceStore {
    async fn record_nonce(&self, device_id: &DeviceId, nonce: &str, now: u64) -> Result<()> {
        // Shared nonce shape gate runs BEFORE any lock acquisition (parity with
        // the PostgreSQL backend).
        crate::store::validate_dpop_nonce(nonce)?;
        let mut state = self.lock_state()?;
        // Expired nonces never shadow a replay: prune first.
        state.retain(|_, expires_at| *expires_at > now);
        let key = (device_id.clone(), nonce.to_owned());
        if state.contains_key(&key) {
            // Replay of a still-retained nonce fails closed.
            return Err(conflict());
        }
        state.insert(key, dpop_nonce_expiry_seconds(now));
        Ok(())
    }

    async fn has_nonce(&self, device_id: &DeviceId, nonce: &str, now: u64) -> Result<bool> {
        // Shared nonce shape gate runs BEFORE any lock acquisition (parity with
        // the PostgreSQL backend).
        crate::store::validate_dpop_nonce(nonce)?;
        let state = self
            .nonces
            .read()
            .map_err(|_| crate::error::ServerError::new(ErrorCode::Internal))?;
        Ok(state
            .get(&(device_id.clone(), nonce.to_owned()))
            .is_some_and(|expires_at| *expires_at > now))
    }

    async fn prune_expired_nonces(&self, now: u64) -> Result<u64> {
        let mut state = self.lock_state()?;
        let before = state.len();
        state.retain(|_, expires_at| *expires_at > now);
        Ok((before - state.len()) as u64)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod totp_dpop_tests {
    use super::*;
    use crate::error::ErrorCode;
    use crate::store::{TotpStore, MAX_ACTIVE_STEP_UP_TOKENS_PER_USER};
    use crate::types::{StepUpTokenHash, TotpSeed};

    fn test_account_id() -> AccountId {
        AccountId::new(1)
    }

    fn test_seed() -> TotpSeed {
        TotpSeed::new(&[0xABu8; 16]).expect("16-byte seed is valid")
    }

    fn test_token_hash(seed_byte: u8) -> StepUpTokenHash {
        // 64 lowercase hex characters (32 byte-pairs).
        let raw: String = (0..32u8)
            .map(|i| format!("{:02x}", seed_byte.wrapping_add(i)))
            .collect();
        assert_eq!(raw.len(), 64);
        StepUpTokenHash::new(&raw).expect("64 hex chars is valid")
    }

    fn test_device_id() -> DeviceId {
        DeviceId::new("device-totp-1").expect("valid device id")
    }

    async fn registered_store() -> (InMemoryAccountIdentityStore, InMemoryTotpStore) {
        let (identity, _sessions) = in_memory_identity_session_pair();
        let account = identity
            .register_account(&AccountRegistration {
                handle: "tester@example.com".to_owned(),
                password_hash: crate::types::PasswordHash::new("hashed")
                    .expect("valid password hash"),
            })
            .await
            .expect("registration succeeds");
        let totp = InMemoryTotpStore::new_with_state(Arc::clone(identity.state()));
        // Rebind the store to the registered account id for the test body.
        let _ = account;
        (identity, totp)
    }

    #[tokio::test]
    async fn enroll_requires_existing_account() {
        let totp = InMemoryTotpStore::new();
        let err = totp
            .enroll(AccountId::new(999), &test_seed())
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unauthorized);
    }

    #[tokio::test]
    async fn same_window_replay_is_rejected_and_cross_window_advances() {
        let (_identity, totp) = registered_store().await;
        let seed = test_seed();
        totp.enroll(test_account_id(), &seed).await.expect("enroll");

        let time = 1_700_000_000u64;
        let code =
            String::from_utf8(crate::verify::compute_totp_code(seed.as_bytes(), time).to_vec())
                .expect("ascii digits");
        let advance = totp
            .compare_and_advance_step(test_account_id(), &seed, &code, time)
            .await
            .expect("first verification succeeds");
        assert_eq!(advance.accepted_step, time / 30);

        // Same-window replay fails closed.
        let err = totp
            .compare_and_advance_step(test_account_id(), &seed, &code, time)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict);

        // A later window advances the floor.
        let later = time + 30;
        let later_code =
            String::from_utf8(crate::verify::compute_totp_code(seed.as_bytes(), later).to_vec())
                .expect("ascii digits");
        totp.compare_and_advance_step(test_account_id(), &seed, &later_code, later)
            .await
            .expect("cross-window advance succeeds");

        // An earlier window is a replay of the past and fails closed.
        let err = totp
            .compare_and_advance_step(test_account_id(), &seed, &code, time)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict);
    }

    #[tokio::test]
    async fn invalid_code_and_wrong_seed_fail_closed() {
        let (_identity, totp) = registered_store().await;
        let seed = test_seed();
        totp.enroll(test_account_id(), &seed).await.expect("enroll");
        let time = 1_700_000_000u64;

        let err = totp
            .compare_and_advance_step(test_account_id(), &seed, "12345", time)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        let wrong_seed = TotpSeed::new(&[0xCDu8; 16]).expect("valid seed");
        let code = String::from_utf8(
            crate::verify::compute_totp_code(wrong_seed.as_bytes(), time).to_vec(),
        )
        .expect("ascii digits");
        let err = totp
            .compare_and_advance_step(test_account_id(), &wrong_seed, &code, time)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
    }

    #[tokio::test]
    async fn step_up_token_double_consume_and_ttl_cap() {
        let (_identity, totp) = registered_store().await;
        let hash = test_token_hash(b'a');

        // TTL hard cap: >300s is rejected.
        let err = totp
            .mint_step_up_token(test_account_id(), &hash, 301)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidInput);
        // TTL 0 is rejected.
        let err = totp
            .mint_step_up_token(test_account_id(), &hash, 0)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidInput);

        let record = totp
            .mint_step_up_token(test_account_id(), &hash, 60)
            .await
            .expect("mint succeeds");
        assert!(record.consumed_at.is_none());

        // First consume succeeds.
        totp.consume_step_up_token(test_account_id(), &hash)
            .await
            .expect("first consume succeeds");
        // Double consume fails exactly once.
        let err = totp
            .consume_step_up_token(test_account_id(), &hash)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn per_user_active_token_bound_and_expiry_frees_slots() {
        let (_identity, totp) = registered_store().await;
        for i in 0..MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u8 {
            let hash = test_token_hash(b'a' + i);
            totp.mint_step_up_token(test_account_id(), &hash, 60)
                .await
                .expect("within bound");
        }
        // Bound exceeded.
        let hash = test_token_hash(b'z');
        let err = totp
            .mint_step_up_token(test_account_id(), &hash, 60)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict);

        // Expiry pruning frees slots.
        let pruned = totp
            .prune_expired_step_up_tokens(u64::MAX)
            .await
            .expect("prune");
        assert_eq!(pruned, MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u64);
        totp.mint_step_up_token(test_account_id(), &hash, 60)
            .await
            .expect("slot freed after pruning");
    }

    #[tokio::test]
    async fn dyn_adapter_routes_to_inmemory_backend() {
        let (_identity, totp) = registered_store().await;
        let dyn_store: &dyn crate::store::DynTotpStore = &totp;
        dyn_store
            .enroll(test_account_id(), &test_seed())
            .await
            .expect("enroll");
        let enrollment = dyn_store
            .get_enrollment(test_account_id())
            .await
            .expect("get enrollment");
        assert!(enrollment.last_accepted_step.is_none());

        let dyn_dpop: &dyn crate::store::DynDpopNonceStore = &InMemoryDpopNonceStore::new();
        dyn_dpop
            .record_nonce(&test_device_id(), "nonce-1", 1000)
            .await
            .expect("record");
        assert!(dyn_dpop
            .has_nonce(&test_device_id(), "nonce-1", 1000)
            .await
            .expect("has"));
        // Replay fails.
        let err = dyn_dpop
            .record_nonce(&test_device_id(), "nonce-1", 1000)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Conflict);
    }

    #[test]
    fn dpop_clock_skew_boundary_is_exact() {
        assert!(crate::store::validate_dpop_clock_skew(1000, 1060).is_ok());
        assert!(crate::store::validate_dpop_clock_skew(1000, 940).is_ok());
        assert!(crate::store::validate_dpop_clock_skew(1000, 1061).is_err());
        assert!(crate::store::validate_dpop_clock_skew(1000, 939).is_err());
        // Skew helper retention window is 2 * 60s.
        assert_eq!(crate::store::dpop_nonce_expiry_seconds(1000), 1120);
    }
}
