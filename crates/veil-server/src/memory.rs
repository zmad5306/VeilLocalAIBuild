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
    check_roster_transition, conflict, epoch_is_stale, lock_identity_state, now_epoch_seconds,
    read_identity_state, unauthorized, validate_device_key, validate_root_pk,
    validate_roster_binding, validate_rotation_envelopes, validate_session_creation,
    verify_authority_statement_input, verify_blob_freshness_input, verify_device_roster_input,
    verify_roster_submission, AccountId, AccountIdentityStore, AccountRegistration,
    DevicePublicKeyRecord, DeviceStatus, IdentityAccount, IdentitySessionState, KeyVaultStore,
    RosterSubmission, SessionCreation, SessionId, SessionRecord, SessionStore, SessionTokenKey,
};
use crate::types::{
    AccountHandle, AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    DeviceRosterRecord, IdentityRootKey, OpaqueResource, RotationPolicy, SessionTokenHash,
    WkekEpoch, WkekEpochCommitmentRecord, WkekEpochRotation, WkekEpochStatus, WrappedKeyEnvelope,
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
        // `BTreeMap::insert` returns `None` when the key was NEW; the monotonic
        // ratchet above guarantees the sequence advanced, so the write always
        // succeeds here.
        state.rosters.insert(account_id, statement.clone());
        Ok(statement)
    }

    async fn get_device_roster(&self, account_id: AccountId) -> Result<DeviceRosterStatement> {
        let state = read_identity_state(&self.state)?;
        state
            .rosters
            .get(&account_id)
            .cloned()
            .ok_or_else(crate::store::not_found)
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
