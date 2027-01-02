//! PostgreSQL [`KeyVaultStore`] backend (SQLx, PostgreSQL 16).
//!
//! Every query uses bound parameters (`$1`, `$2`, ...) only — zero
//! string-interpolated SQL identifiers or values. Multi-table transactions
//! acquire row locks strictly in ascending L1..L5 order:
//!
//! 1. **L1** `accounts`
//! 2. **L2** `device_public_keys` / `device_rosters`
//! 3. **L3** `sessions`
//! 4. **L4** `workspace_roles` / `workspace_authority_statements` /
//!    `workspace_wkek_epochs`
//! 5. **L5** `opaque_resources` / `blob_freshness_commitments` /
//!    `wrapped_key_envelopes` / `document_edit_leases`
//!
//! SQL errors are mapped strictly by SQLSTATE through
//! [`crate::error::ErrorCode::from_sqlstate`]; raw SQL text, query
//! parameters, and connection strings never surface in errors.
//!
//! Lifecycle guards enforced here (mirrored 1:1 by `memory.rs`):
//! - `create_session` requires the bound device to be `DeviceStatus::Active`;
//!   `PendingApproval` and `Revoked` devices are rejected with `UNAUTHORIZED`.
//! - `put_device_public_key` rejects `Revoked` inbound status and refuses to
//!   resurrect a stored `Revoked` row with `CONFLICT`, so device revocation is
//!   strictly monotonic.
//! - `pin_identity_root` enforces the `root_generation >= 1` floor and strict
//!   monotonicity per user (regressing generations map to `CONFLICT`).

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use zeroize::Zeroizing;

use crate::error::{ErrorCode, Result, ServerError};
use crate::store::{
    check_authority_transition, check_blob_commitment, check_roster_monotonic,
    check_roster_transition, conflict, dpop_nonce_expiry_seconds, epoch_is_stale,
    gate_workspace_epoch, invalid_input, not_found, now_epoch_seconds, unauthorized,
    validate_device_key, validate_root_pk, validate_roster_binding, validate_session_creation,
    validate_step_up_ttl, verification_failed, verify_authority_statement_input,
    verify_blob_freshness_input, verify_device_roster_input, verify_roster_submission, AccountId,
    AccountIdentityStore, AccountRegistration, DevicePublicKeyRecord, DeviceStatus, DpopNonceStore,
    IdentityAccount, IdentityStore, KeyVaultStore, PublicKey32, RosterSubmission, SessionCreation,
    SessionId, SessionRecord, SessionStore, StepUpTokenRecord, TotpEnrollment, TotpStepAdvance,
    TotpStore,
};
use crate::types::{
    AccountHandle, AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    DeviceRosterRecord, IdentityRootKey, OpaqueResource, PasswordHash, RotationPolicy,
    SessionTokenHash, StepUpTokenHash, TotpSeed, WkekEpoch, WkekEpochCommitmentRecord,
    WkekEpochRotation, WkekEpochStatus, WrappedKeyEnvelope,
};
use crate::verify::{
    verify_totp_code, verify_totp_code_matched_step, verify_wkek_epoch_commitment,
};

/// Dedicated non-zero advisory-lock domain seed for workspace authority
/// governance serialization (`pg_advisory_xact_lock(hashtextextended(workspace_id, seed))`).
/// A non-zero seed keeps the governance lock namespace distinct from any other
/// advisory-lock domain in the deployment.
const AUTHORITY_LOCK_SEED: i64 = 0x5E1A0;

/// Map a SQLx error to the typed, SQLSTATE-safe [`ServerError`].
///
/// Only the PostgreSQL SQLSTATE class is inspected; raw SQL text, query
/// parameters, and connection strings are never propagated.
fn map_sqlx(err: sqlx::Error) -> ServerError {
    let code = err
        .as_database_error()
        .and_then(|db_err| db_err.code().map(|c| ErrorCode::from_sqlstate(&c)))
        .unwrap_or(ErrorCode::Internal);
    ServerError::new(code)
}

/// Map a SQLx migration error to a typed, SQLSTATE-safe [`ServerError`].
fn map_migrate(err: sqlx::migrate::MigrateError) -> ServerError {
    match err {
        sqlx::migrate::MigrateError::Execute(inner)
        | sqlx::migrate::MigrateError::ExecuteMigration(inner, _) => map_sqlx(inner),
        _ => ServerError::new(ErrorCode::Internal),
    }
}

/// Convert a `u64` to a non-negative DB `i64` via the shared
/// [`crate::store::i64_bound`] helper so `u64 > i64::MAX` fails identically
/// with `ErrorCode::InvalidInput` on BOTH backends.
fn i64_try(value: u64) -> Result<i64> {
    crate::store::i64_bound(value)
}

/// PostgreSQL [`KeyVaultStore`] backend.
#[derive(Clone)]
pub struct PostgresKeyVaultStore {
    pool: PgPool,
}

impl PostgresKeyVaultStore {
    /// Connect to PostgreSQL using `database_url`.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ServerError`] (SQLSTATE-mapped) when the pool cannot
    /// be established; the connection string is never surfaced.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await
            .map_err(map_sqlx)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(map_migrate)?;
        Ok(Self { pool })
    }

    /// Construct from an existing pool (used by tests and future wiring).
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The underlying pool (for future Axum route wiring, sibling #48).
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// Lock the workspace's current WKEK epoch (L4 anchor row) with `FOR UPDATE`,
/// returning the typed [`WkekEpoch`] when one exists.
///
/// The single-row-per-workspace `workspace_wkek_state` anchor table is locked
/// instead of scanning the append-only `workspace_wkek_epochs` history: under
/// READ COMMITTED, PostgreSQL's EvalPlanQual re-reads the LATEST committed
/// anchor row on contention, so two concurrent rotations can never observe a
/// phantom epoch (no `ORDER BY ... LIMIT 1 FOR UPDATE` on the history table).
async fn lock_current_epoch(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: &str,
) -> Result<Option<WkekEpoch>> {
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT current_epoch, wkek_epoch_status FROM workspace_wkek_state \
         WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx)?;
    match row {
        Some((epoch, status)) => Ok(Some(WkekEpoch {
            epoch: u64_try(epoch)?,
            status: status_from_db(&status)?,
        })),
        None => Ok(None),
    }
}

/// Gate a workspace mutation on the workspace's current WKEK epoch using the
/// shared [`gate_workspace_epoch`] helper, so a workspace with NO epoch row yet
/// is treated as stale identically on both backends (fail closed — key
/// material is never stored against an unversioned epoch, matching
/// [`crate::InMemoryKeyVaultStore`]).
fn gate_epoch(current_epoch: Option<WkekEpoch>, envelope_epoch: Option<u64>) -> Result<()> {
    gate_workspace_epoch(current_epoch, envelope_epoch)
}

/// Map the DB status string to the typed enum.
fn status_from_db(status: &str) -> Result<WkekEpochStatus> {
    match status {
        "ACTIVE" => Ok(WkekEpochStatus::Active),
        "STALE" => Ok(WkekEpochStatus::Stale),
        _ => Err(ServerError::new(ErrorCode::Internal)),
    }
}

/// Map a DB epoch row to the typed record.
fn row_to_epoch(row: Option<(i64, String)>) -> Result<WkekEpoch> {
    match row {
        Some((epoch, status)) => Ok(WkekEpoch {
            epoch: u64_try(epoch)?,
            status: status_from_db(&status)?,
        }),
        None => Err(crate::store::not_found()),
    }
}

impl KeyVaultStore for PostgresKeyVaultStore {
    async fn put_resource(&self, resource: &OpaqueResource) -> Result<OpaqueResource> {
        // Validate the resource is INITIAL (revision == 0, no head blob) BEFORE
        // opening a transaction or acquiring any lock — identical rule to the
        // in-memory backend. A caller-supplied head_blob_sha256 or non-zero
        // revision would bypass the commit_blob_freshness CAS chain and is
        // rejected fail-closed.
        crate::store::validate_initial_resource(resource)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4: gate mutations on the workspace WKEK epoch (fail closed when
        // absent or stale — identical rule to the in-memory backend).
        let current_epoch = lock_current_epoch(&mut tx, resource.workspace_id.as_str()).await?;
        gate_epoch(current_epoch, None)?;
        // L5: one-way ratchet — insert the opaque resource row exactly once.
        // A committed row (revision > 0 or a head blob exists) can NEVER be
        // re-registered through the generic put_resource path; only
        // commit_blob_freshness may advance it.
        let inserted = sqlx::query(
            "INSERT INTO opaque_resources (workspace_id, resource_id, head_blob_sha256, revision) \
             VALUES ($1, $2, NULL, 0) \
             ON CONFLICT (workspace_id, resource_id) DO NOTHING",
        )
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if inserted != 1 {
            return Err(crate::store::blob_commitment_required());
        }
        tx.commit().await.map_err(map_sqlx)?;
        // The row is fully known after validation (revision 0, no head blob):
        // no redundant SELECT round-trip is needed.
        Ok(OpaqueResource {
            workspace_id: resource.workspace_id.clone(),
            resource_id: resource.resource_id.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
    }

    async fn get_resource(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) -> Result<OpaqueResource> {
        let row: Option<(String, String, Option<Vec<u8>>, i64)> = sqlx::query_as(
            "SELECT workspace_id, resource_id, head_blob_sha256, revision \
             FROM opaque_resources WHERE workspace_id = $1 AND resource_id = $2",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        match row {
            Some(row) => row_to_resource(row),
            None => Err(crate::store::not_found()),
        }
    }

    async fn commit_blob_freshness(
        &self,
        input: &BlobFreshnessCommitmentInput,
    ) -> Result<BlobFreshnessCommitment> {
        // Strict Ed25519 verification, workspace/resource binding,
        // revision == expected_revision + 1, and key_version >= 1 /
        // authority_seq >= 1 bounds ALL run BEFORE any DB transaction or row
        // lock is acquired — identical rule to the in-memory backend.
        let statement = verify_blob_freshness_input(input)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4 first: stale (or absent) WKEK epochs reject writes with
        // WKEK_EPOCH_STALE — identical rule to the in-memory backend.
        let current_epoch = lock_current_epoch(&mut tx, input.workspace_id.as_str()).await?;
        // Pass the locked epoch NUMBER (not a pre-folded staleness boolean) so
        // the shared check enforces the fail-closed binding
        // statement.key_version == current epoch on top of the staleness gate.
        let current_epoch_number = current_epoch
            .filter(|epoch| !epoch_is_stale(epoch.status))
            .map(|epoch| epoch.epoch);
        // L5: lock the resource row and apply the CAS.
        let row: Option<(Option<Vec<u8>>, i64)> = sqlx::query_as(
            "SELECT head_blob_sha256, revision FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let stored: Option<OpaqueResource> = match row {
            Some((head, revision)) => Some(OpaqueResource {
                workspace_id: input.workspace_id.clone(),
                resource_id: input.resource_id.clone(),
                head_blob_sha256: head.map(to_sha256).transpose()?,
                revision: u64_try(revision)?,
            }),
            None => None,
        };
        // Epoch staleness is evaluated BEFORE the resource NotFound
        // short-circuit (identical rule to the in-memory backend): a stale or
        // absent epoch always yields WKEK_EPOCH_STALE regardless of the
        // resource row's existence.
        let commitment =
            check_blob_commitment(&statement, input, stored.as_ref(), current_epoch_number)?;
        let updated = sqlx::query(
            "UPDATE opaque_resources SET head_blob_sha256 = $3, revision = $4, updated_at = now() \
             WHERE workspace_id = $1 AND resource_id = $2 AND revision = $5",
        )
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .bind(&commitment.blob_sha256[..])
        .bind(i64_try(commitment.revision)?)
        .bind(i64_try(input.expected_revision)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if updated != 1 {
            return Err(crate::store::commitment_conflict());
        }
        // L5: persist the strictly verified canonical signed statement and its
        // bound metadata atomically in the SAME transaction, after the L4 epoch
        // gate and the L5 opaque_resources row lock (L4 -> L5 order preserved).
        sqlx::query(
            "INSERT INTO blob_freshness_commitments \
             (workspace_id, resource_id, opaque_blob_id, revision, key_version, \
              authority_seq, prev_blob_sha256, blob_sha256, statement_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .bind(&commitment.opaque_blob_id)
        .bind(i64_try(commitment.revision)?)
        .bind(i64_try(commitment.key_version)?)
        .bind(i64_try(commitment.authority_seq)?)
        .bind(&commitment.prev_blob_sha256[..])
        .bind(&commitment.blob_sha256[..])
        .bind(&commitment.statement_raw_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(commitment)
    }

    async fn create_wkek_epoch(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // Seed the single-row-per-workspace anchor (L4) with epoch 1 ACTIVE.
        // The partial unique index on workspace_wkek_epochs (WHERE ACTIVE)
        // fails closed with a unique violation on duplicate creation.
        let seeded = sqlx::query(
            "INSERT INTO workspace_wkek_state (workspace_id, current_epoch, wkek_epoch_status) \
             VALUES ($1, 1, 'ACTIVE') \
             ON CONFLICT (workspace_id) DO NOTHING",
        )
        .bind(workspace_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if seeded != 1 {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
        let inserted = sqlx::query(
            "INSERT INTO workspace_wkek_epochs (workspace_id, epoch, wkek_epoch_status) \
             VALUES ($1, 1, 'ACTIVE')",
        )
        .bind(workspace_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if inserted != 1 {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(WkekEpoch {
            epoch: 1,
            status: WkekEpochStatus::Active,
        })
    }

    async fn get_wkek_epoch(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let row: Option<(i64, String)> = sqlx::query_as(
            "SELECT epoch, wkek_epoch_status FROM workspace_wkek_epochs \
             WHERE workspace_id = $1 ORDER BY epoch DESC LIMIT 1",
        )
        .bind(workspace_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row_to_epoch(row)
    }

    async fn rotate_wkek_epoch(&self, rotation: &WkekEpochRotation) -> Result<WkekEpoch> {
        // Strict Ed25519 verification of the WkekEpochCommitment runs EXACTLY
        // ONCE, BEFORE opening the transaction or acquiring any lock, so
        // forged/truncated/malleable bytes can never hold DB locks
        // (pre-verification lock-contention DoS). The decoded wk_version is
        // bound directly below — zero crypto under DB locks.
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4: lock the workspace's current epoch anchor FOR UPDATE. A STALE
        // current epoch is accepted: rotation is the recovery path that wraps
        // WKEK(v+1) ACTIVE, so a stale workspace is never bricked. READ
        // COMMITTED EvalPlanQual always re-reads the latest committed anchor
        // row under contention.
        // RotationPolicy::RequireActive is enforced INSIDE this transaction,
        // strictly after the L4 `FOR UPDATE` anchor lock: an absent OR STALE
        // current epoch fails closed with WKEK_EPOCH_STALE (409) — never a
        // caller-side pre-check that races with mark_wkek_epoch_stale across
        // .await points, and never a 404 for an unbootstrapped workspace.
        // AllowStaleRecovery keeps the recovery contract: an absent epoch is
        // NOT_FOUND (nothing to recover).
        let current = match lock_current_epoch(&mut tx, rotation.workspace_id.as_str()).await? {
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
        // Bind the commitment to this workspace's CURRENT epoch inside the
        // single atomic critical section: only wk_version == current_epoch + 1
        // may rotate; every envelope must address the new epoch.
        if statement.wk_version != next_epoch {
            return Err(crate::store::invalid_input());
        }
        crate::store::validate_rotation_envelopes(rotation, next_epoch)?;
        // Retire epoch v (L4 history + anchor), then insert epoch v+1 ACTIVE,
        // the commitment row, and every envelope — all in ONE transaction
        // (L4 -> L5 order): commit together or not at all.
        sqlx::query(
            "UPDATE workspace_wkek_epochs SET wkek_epoch_status = 'STALE', retired_at = now() \
             WHERE workspace_id = $1 AND epoch = $2",
        )
        .bind(rotation.workspace_id.as_str())
        .bind(i64_try(current.epoch)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        sqlx::query(
            "INSERT INTO workspace_wkek_epochs (workspace_id, epoch, wkek_epoch_status) \
             VALUES ($1, $2, 'ACTIVE')",
        )
        .bind(rotation.workspace_id.as_str())
        .bind(i64_try(next_epoch)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        // Update the anchor row in place (single row per workspace, EPQ-safe).
        sqlx::query(
            "UPDATE workspace_wkek_state SET current_epoch = $2, wkek_epoch_status = 'ACTIVE' \
             WHERE workspace_id = $1",
        )
        .bind(rotation.workspace_id.as_str())
        .bind(i64_try(next_epoch)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        // Persist the verified commitment (L5) — identical rule to
        // put_wkek_epoch_commitment, inside the same critical section.
        sqlx::query(
            "INSERT INTO wkek_epoch_commitments \
                 (workspace_id, wk_version, authority_seq, wkek_key_commitment, recipient_devices_hash, statement_bytes) \
              VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(rotation.workspace_id.as_str())
        .bind(i64_try(statement.wk_version)?)
        .bind(i64_try(statement.authority_seq)?)
        .bind(&statement.wkek_key_commitment[..])
        .bind(&statement.recipient_devices_hash[..])
        .bind(&rotation.commitment_raw_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        // Store every WKEK(v+1) envelope (L5) in the same transaction. The
        // workspace-scoped WKEK rotation namespace is immutable: a replayed
        // (workspace, epoch, device) tuple fails closed with CONFLICT
        // (ON CONFLICT DO NOTHING — never DO UPDATE).
        for envelope in &rotation.envelopes {
            let rows_affected = sqlx::query(
                "INSERT INTO wrapped_key_envelopes (workspace_id, epoch, device_id, envelope_bytes) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (workspace_id, epoch, device_id) DO NOTHING",
            )
            .bind(envelope.workspace_id.as_str())
            .bind(i64_try(envelope.epoch)?)
            // `device_id` is a TEXT column (aligned with `veil_core::DeviceId`);
            // bind the hex string, never the raw 32-byte slice.
            .bind(hex::encode(envelope.device_id))
            .bind(&envelope.envelope_bytes[..])
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?
            .rows_affected();
            if rows_affected != 1 {
                return Err(crate::error::ServerError::new(ErrorCode::Conflict));
            }
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(WkekEpoch {
            epoch: next_epoch,
            status: WkekEpochStatus::Active,
        })
    }

    async fn mark_wkek_epoch_stale(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let epoch = lock_current_epoch(&mut tx, workspace_id.as_str())
            .await?
            .ok_or_else(crate::store::not_found)?;
        if !epoch_is_stale(epoch.status) {
            sqlx::query(
                "UPDATE workspace_wkek_epochs SET wkek_epoch_status = 'STALE' \
                 WHERE workspace_id = $1 AND epoch = $2",
            )
            .bind(workspace_id.as_str())
            .bind(i64_try(epoch.epoch)?)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            sqlx::query(
                "UPDATE workspace_wkek_state SET wkek_epoch_status = 'STALE' \
                 WHERE workspace_id = $1",
            )
            .bind(workspace_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        }
        // Idempotent: re-marking an already-stale epoch is a no-op that
        // returns the current STALE epoch (identical on both backends).
        tx.commit().await.map_err(map_sqlx)?;
        Ok(WkekEpoch {
            epoch: epoch.epoch,
            status: WkekEpochStatus::Stale,
        })
    }

    async fn put_wrapped_key_envelope(
        &self,
        envelope: &WrappedKeyEnvelope,
        resource_id: &ResourceId,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4 first (strict L4 -> L5 order): fail closed when the workspace has
        // no epoch row yet (identical to the in-memory backend) or when the
        // envelope targets a stale or superseded (non-current) epoch.
        let current_epoch = lock_current_epoch(&mut tx, envelope.workspace_id.as_str()).await?;
        gate_epoch(current_epoch, Some(envelope.epoch))?;
        // L5 resource existence, enforced atomically inside this same
        // transaction: lock the owning opaque resource row FOR UPDATE and fail
        // closed with NOT_FOUND when the resource is unregistered. An
        // unregistered resource NEVER mutates any envelope namespace.
        let committed: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT revision, head_blob_sha256 FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(envelope.workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let committed = committed.ok_or_else(crate::store::not_found)?;
        // L5 one-way commitment ratchet: reject uncommitted envelope writes once
        // the resource is committed (revision > 0 or a head blob exists).
        let revision = u64_try(committed.0)?;
        if revision > 0 || committed.1.is_some() {
            return Err(crate::store::blob_commitment_required());
        }
        // L5 immutable insert into the isolated resource-scoped DEK envelope
        // namespace: the exact (workspace, resource, epoch, device) tuple is
        // stored exactly once — a replay fails closed with CONFLICT
        // (ON CONFLICT DO NOTHING — never DO UPDATE).
        let rows_affected = sqlx::query(
            "INSERT INTO resource_dek_envelopes \
                 (workspace_id, resource_id, epoch, device_id, envelope_bytes) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (workspace_id, resource_id, epoch, device_id) DO NOTHING",
        )
        .bind(envelope.workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(i64_try(envelope.epoch)?)
        // `device_id` is a TEXT column (aligned with `veil_core::DeviceId`);
        // bind the hex string, never the raw 32-byte slice.
        .bind(hex::encode(envelope.device_id))
        .bind(&envelope.envelope_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if rows_affected != 1 {
            return Err(crate::error::ServerError::new(ErrorCode::Conflict));
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_wrapped_key_envelope(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> Result<WrappedKeyEnvelope> {
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT envelope_bytes FROM resource_dek_envelopes \
             WHERE workspace_id = $1 AND resource_id = $2 AND epoch = $3 AND device_id = $4",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(i64_try(epoch)?)
        // TEXT column: bind the hex string, matching the write path.
        .bind(hex::encode(device_id))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.map(|(bytes,)| WrappedKeyEnvelope {
            workspace_id,
            epoch,
            device_id: *device_id,
            envelope_bytes: bytes,
        })
        .ok_or_else(crate::store::not_found)
    }

    async fn get_wkek_envelope(
        &self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> Result<WrappedKeyEnvelope> {
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT envelope_bytes FROM wrapped_key_envelopes \
             WHERE workspace_id = $1 AND epoch = $2 AND device_id = $3",
        )
        .bind(workspace_id.as_str())
        .bind(i64_try(epoch)?)
        // TEXT column: bind the hex string, matching the write path.
        .bind(hex::encode(device_id))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.map(|(bytes,)| WrappedKeyEnvelope {
            workspace_id,
            epoch,
            device_id: *device_id,
            envelope_bytes: bytes,
        })
        .ok_or_else(crate::store::not_found)
    }

    async fn put_authority_statement(
        &self,
        record: &AuthorityStatementRecord,
        expected_signer_pk: &[u8; 32],
    ) -> Result<AuthorityStatementRecord> {
        // Strict Ed25519 verification + workspace binding + seq/genesis
        // validation runs EXACTLY ONCE, BEFORE opening the transaction or
        // taking any advisory / row lock, so untrusted/forged bytes can never
        // hold DB locks (pre-verification lock-contention DoS). The decoded
        // seq is bound directly below — zero crypto and zero re-decode of the
        // raw bytes under DB locks.
        let statement = verify_authority_statement_input(
            &record.raw_bytes,
            expected_signer_pk,
            record.workspace_id.clone(),
        )?;
        let seq = statement.authority_seq;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4 first: serialize concurrent governance mutations for this workspace
        // even before any workspace_wkek_state or authority row exists (prevents
        // READ COMMITTED EPQ rollback races where seq=3 commits before seq=2).
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, $2))")
            .bind(record.workspace_id.as_str())
            .bind(AUTHORITY_LOCK_SEED)
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        let _current_epoch = lock_current_epoch(&mut tx, record.workspace_id.as_str()).await?;
        let current: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT statement_bytes FROM workspace_authority_statements \
             WHERE workspace_id = $1 ORDER BY authority_seq DESC LIMIT 1 FOR UPDATE",
        )
        .bind(record.workspace_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if let Some((bytes,)) = current.as_ref() {
            // Enforce monotonicity + genesis immutability against the LIVE
            // stored row inside the critical section (single canonical decode,
            // zero Ed25519 crypto under DB locks).
            check_authority_transition(
                &statement,
                Some(&AuthorityStatementRecord {
                    workspace_id: record.workspace_id.clone(),
                    raw_bytes: bytes.clone(),
                }),
            )?;
        }
        // History is immutable: never ON CONFLICT DO UPDATE. The monotonic
        // seq check above plus the CHECK (authority_seq >= 1) constraint make
        // rollbacks and duplicate replays fail closed.
        let inserted = sqlx::query(
            "INSERT INTO workspace_authority_statements (workspace_id, authority_seq, statement_bytes) \
             VALUES ($1, $2, $3)",
        )
        .bind(record.workspace_id.as_str())
        .bind(i64_try(seq)?)
        .bind(&record.raw_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if inserted != 1 {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(AuthorityStatementRecord {
            workspace_id: record.workspace_id.clone(),
            raw_bytes: record.raw_bytes.clone(),
        })
    }

    async fn get_authority_statement(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<AuthorityStatementRecord> {
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT statement_bytes FROM workspace_authority_statements \
             WHERE workspace_id = $1 ORDER BY authority_seq DESC LIMIT 1",
        )
        .bind(workspace_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.map(|(bytes,)| AuthorityStatementRecord {
            workspace_id,
            raw_bytes: bytes,
        })
        .ok_or_else(crate::store::not_found)
    }

    async fn has_verified_authority(&self, workspace_id: WorkspaceId) -> Result<bool> {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM workspace_authority_statements WHERE workspace_id = $1)",
        )
        .bind(workspace_id.as_str())
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(exists)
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
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        // Fail closed on the DB column domain BEFORE opening the transaction:
        // u64 > i64::MAX can never be stored in a BIGINT column, and both
        // backends reject it identically.
        crate::store::i64_bound(statement.wk_version)?;
        crate::store::i64_bound(statement.authority_seq)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // Bind to the workspace's CURRENT epoch (anchor row locked FOR UPDATE):
        // a commitment must always reference the live WKEK version. Staleness
        // is checked BEFORE the wk_version comparison — identical ordering to
        // the in-memory backend.
        let current = lock_current_epoch(&mut tx, commitment.workspace_id.as_str())
            .await?
            .ok_or_else(crate::store::wkek_epoch_stale)?;
        if epoch_is_stale(current.status) {
            return Err(crate::store::wkek_epoch_stale());
        }
        if statement.wk_version != current.epoch {
            return Err(crate::store::invalid_input());
        }
        let inserted = sqlx::query(
            "INSERT INTO wkek_epoch_commitments \
                 (workspace_id, wk_version, authority_seq, wkek_key_commitment, recipient_devices_hash, statement_bytes) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(commitment.workspace_id.as_str())
        .bind(i64_try(statement.wk_version)?)
        .bind(i64_try(statement.authority_seq)?)
        .bind(&statement.wkek_key_commitment[..])
        .bind(&statement.recipient_devices_hash[..])
        .bind(&commitment.raw_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if inserted != 1 {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(commitment.clone())
    }

    async fn get_wkek_epoch_commitments(
        &self,
        workspace_id: WorkspaceId,
    ) -> Result<Vec<WkekEpochCommitmentRecord>> {
        let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
            "SELECT statement_bytes FROM wkek_epoch_commitments \
             WHERE workspace_id = $1 ORDER BY wk_version ASC",
        )
        .bind(workspace_id.as_str())
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.into_iter()
            .map(|(bytes,)| {
                let workspace_id = workspace_id.clone();
                Ok(WkekEpochCommitmentRecord {
                    workspace_id,
                    raw_bytes: bytes,
                })
            })
            .collect()
    }

    async fn get_blob_freshness_commitments(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        limit: u32,
        after_revision: Option<u64>,
    ) -> Result<Vec<BlobFreshnessCommitment>> {
        let after = crate::store::validate_commitment_page(limit, after_revision)?;
        type Row = (
            String,
            String,
            String,
            i64,
            i64,
            i64,
            Vec<u8>,
            Vec<u8>,
            Vec<u8>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT workspace_id, resource_id, opaque_blob_id, revision, key_version, \
             authority_seq, prev_blob_sha256, blob_sha256, statement_bytes \
             FROM blob_freshness_commitments \
             WHERE workspace_id = $1 AND resource_id = $2 AND revision > $3 \
             ORDER BY revision ASC LIMIT $4",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
        .bind(after)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx)?;
        rows.into_iter()
            .map(|row| {
                let row_workspace_id =
                    WorkspaceId::new(&row.0).map_err(|_| ServerError::new(ErrorCode::Internal))?;
                let row_resource_id =
                    ResourceId::new(&row.1).map_err(|_| ServerError::new(ErrorCode::Internal))?;
                Ok(BlobFreshnessCommitment {
                    workspace_id: row_workspace_id,
                    resource_id: row_resource_id,
                    revision: u64_try(row.3)?,
                    key_version: u64_try(row.4)?,
                    authority_seq: u64_try(row.5)?,
                    opaque_blob_id: row.2,
                    prev_blob_sha256: to_sha256(row.6)?,
                    blob_sha256: to_sha256(row.7)?,
                    statement_raw_bytes: row.8,
                })
            })
            .collect()
    }
}

/// Convert a DB byte vector to a fixed 32-byte SHA-256 digest.
fn to_sha256(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| ServerError::new(ErrorCode::Internal))
}

/// PostgreSQL [`IdentityStore`] backend.
///
/// Lock ordering (see `docs/architecture/03-server-api-and-storage-design.md`):
/// the identity root key table (`identity_root_keys`) is the **L1** anchor of
/// the identity chain; `identity_device_rosters` is **L2** and is only ever
/// written after the L1 root row is locked with `FOR UPDATE`. Every query uses
/// bound parameters (`$1`, `$2`, ...) only; SQL errors are mapped strictly by
/// SQLSTATE through [`crate::error::ErrorCode::from_sqlstate`].
#[derive(Clone)]
pub struct PostgresIdentityStore {
    pool: PgPool,
}

impl PostgresIdentityStore {
    /// Connect to PostgreSQL and run migrations, then construct the store.
    ///
    /// # Errors
    ///
    /// Returns a typed, SQLSTATE-mapped [`ServerError`] when the pool cannot
    /// be established or migrations fail; the connection string is never
    /// surfaced.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let store = PostgresKeyVaultStore::connect(database_url).await?;
        Ok(Self {
            pool: store.pool().clone(),
        })
    }

    /// Construct from an existing pool (used by tests and future wiring).
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl IdentityStore for PostgresIdentityStore {
    async fn pin_identity_root(
        &self,
        user_id: &UserId,
        root_generation: u64,
        root_pk: &[u8; 32],
    ) -> Result<IdentityRootKey> {
        // Validate the root key BEFORE opening a transaction — identical rule
        // to the in-memory backend.
        validate_root_pk(root_pk)?;
        let generation = i64_try(root_generation)?;
        if generation < 1 {
            return Err(crate::store::invalid_input());
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: lock the root-key row (if present) with FOR UPDATE, then apply
        // the TOFU immutability rule inside the same transaction.
        let existing: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT root_generation, root_pk FROM identity_root_keys \
             WHERE user_id = $1 AND root_generation = $2 FOR UPDATE",
        )
        .bind(user_id.as_str())
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if let Some((_, stored_pk)) = existing {
            let stored_pk = to_sha256(stored_pk)?;
            if stored_pk != *root_pk {
                // Conflicting re-pin of an immutable tuple: rollback, no write.
                return Err(crate::store::identity_conflict());
            }
            tx.commit().await.map_err(map_sqlx)?;
            return Ok(IdentityRootKey {
                user_id: user_id.clone(),
                root_generation,
                root_pk: *root_pk,
            });
        }
        // First pin wins (TOFU): insert exactly once; a concurrent insert of a
        // different key for the same tuple surfaces as a unique violation.
        let inserted = sqlx::query(
            "INSERT INTO identity_root_keys (user_id, root_generation, root_pk) \
             VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(user_id.as_str())
        .bind(generation)
        .bind(root_pk)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if inserted != 1 {
            // A concurrent transaction inserted the row between our initial
            // SELECT FOR UPDATE and INSERT. Re-read under FOR UPDATE to
            // preserve TOFU idempotency (identical root_pk -> Ok, differing
            // root_pk -> Conflict), matching `InMemoryIdentityStore`.
            let raced: Option<(i64, Vec<u8>)> = sqlx::query_as(
                "SELECT root_generation, root_pk FROM identity_root_keys \
                 WHERE user_id = $1 AND root_generation = $2 FOR UPDATE",
            )
            .bind(user_id.as_str())
            .bind(generation)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            let Some((_, stored_pk)) = raced else {
                return Err(crate::store::identity_conflict());
            };
            let stored_pk = to_sha256(stored_pk)?;
            if stored_pk != *root_pk {
                return Err(crate::store::identity_conflict());
            }
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(IdentityRootKey {
            user_id: user_id.clone(),
            root_generation,
            root_pk: *root_pk,
        })
    }

    async fn get_identity_root(
        &self,
        user_id: &UserId,
        root_generation: u64,
    ) -> Result<IdentityRootKey> {
        let generation = i64_try(root_generation)?;
        let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT root_generation, root_pk FROM identity_root_keys \
             WHERE user_id = $1 AND root_generation = $2",
        )
        .bind(user_id.as_str())
        .bind(generation)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        match row {
            Some((stored_generation, stored_pk)) => Ok(IdentityRootKey {
                user_id: user_id.clone(),
                root_generation: u64_try(stored_generation)?,
                root_pk: to_sha256(stored_pk)?,
            }),
            None => Err(crate::store::not_found()),
        }
    }

    async fn get_latest_identity_root(&self, user_id: &UserId) -> Result<IdentityRootKey> {
        let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT root_generation, root_pk FROM identity_root_keys \
             WHERE user_id = $1 ORDER BY root_generation DESC LIMIT 1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        match row {
            Some((stored_generation, stored_pk)) => Ok(IdentityRootKey {
                user_id: user_id.clone(),
                root_generation: u64_try(stored_generation)?,
                root_pk: to_sha256(stored_pk)?,
            }),
            None => Err(crate::store::not_found()),
        }
    }

    async fn put_device_roster(
        &self,
        user_id: &UserId,
        raw_bytes: &[u8],
        expected_root_pk: &[u8; 32],
    ) -> Result<DeviceRosterRecord> {
        // Strict Ed25519 verification runs STRICTLY BEFORE opening any
        // transaction: forged, truncated, trailing-byte, malleable, or
        // wrong-key statements never mutate state.
        let statement = verify_device_roster_input(raw_bytes, expected_root_pk)?;
        validate_root_pk(expected_root_pk)?;
        // Shared monotonicity floor (identical to the account-scoped
        // `validate_roster_binding` rule): generation 0 and sequence 0 are
        // reserved for the "unpinned" state and can never anchor a real
        // identity chain, so they are rejected BEFORE any transaction opens.
        check_roster_monotonic(None, statement.roster_seq)?;
        if statement.root_generation < 1 {
            return Err(crate::store::invalid_input());
        }
        let generation = i64_try(statement.root_generation)?;
        let roster_seq = i64_try(statement.roster_seq)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // Serialize all roster writes for this user with a transaction-scoped
        // advisory lock so the stored_max read-then-insert below is atomic
        // across DIFFERENT root_generation rows (the L1 FOR UPDATE row lock
        // alone only serializes writers targeting the same generation).
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(user_id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        // L1: lock the pinned root-key row with FOR UPDATE (fail closed when
        // the user has no pinned root for the statement's generation), then
        // verify the caller-supplied expected key matches the pinned key.
        let pinned: Option<(i64, Vec<u8>)> = sqlx::query_as(
            "SELECT root_generation, root_pk FROM identity_root_keys \
             WHERE user_id = $1 AND root_generation = $2 FOR UPDATE",
        )
        .bind(user_id.as_str())
        .bind(generation)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let (_, pinned_pk) = pinned.ok_or_else(crate::store::not_found)?;
        if to_sha256(pinned_pk)? != *expected_root_pk {
            return Err(crate::store::identity_conflict());
        }
        // L2: enforce strictly monotonic roster_seq across generations. The
        // per-user transaction-scoped advisory lock taken above serializes
        // concurrent writers for the same user regardless of root_generation,
        // so the stored_max read-then-insert below observes a consistent
        // sequence; the `identity_device_rosters_unique` UNIQUE
        // (user_id, roster_seq) constraint remains the exact-duplicate
        // backstop (a duplicate roster_seq insert returns
        // `rows_affected == 0` -> CONFLICT).
        let stored_max: Option<(i64,)> = sqlx::query_as(
            "SELECT roster_seq FROM identity_device_rosters WHERE user_id = $1 \
             ORDER BY roster_seq DESC LIMIT 1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let stored_max_seq = match stored_max {
            Some((value,)) => Some(u64_try(value)?),
            None => None,
        };
        check_roster_transition(
            &statement,
            user_id,
            Some(statement.root_generation),
            stored_max_seq,
        )?;
        let inserted = sqlx::query(
            "INSERT INTO identity_device_rosters \
                (user_id, root_generation, roster_seq, roster_bytes) \
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .bind(user_id.as_str())
        .bind(generation)
        .bind(roster_seq)
        .bind(raw_bytes)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if inserted != 1 {
            return Err(crate::store::identity_conflict());
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(DeviceRosterRecord {
            user_id: user_id.clone(),
            root_generation: statement.root_generation,
            roster_seq: statement.roster_seq,
            statement_raw_bytes: raw_bytes.to_vec(),
        })
    }

    async fn get_latest_device_roster(&self, user_id: &UserId) -> Result<DeviceRosterRecord> {
        let row: Option<(String, i64, i64, Vec<u8>)> = sqlx::query_as(
            "SELECT user_id, root_generation, roster_seq, roster_bytes \
             FROM identity_device_rosters WHERE user_id = $1 \
             ORDER BY roster_seq DESC LIMIT 1",
        )
        .bind(user_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        match row {
            Some((stored_user, stored_generation, stored_seq, raw_bytes)) => {
                let user_id =
                    UserId::new(&stored_user).map_err(|_| ServerError::new(ErrorCode::Internal))?;
                Ok(DeviceRosterRecord {
                    user_id,
                    root_generation: u64_try(stored_generation)?,
                    roster_seq: u64_try(stored_seq)?,
                    statement_raw_bytes: raw_bytes,
                })
            }
            None => Err(crate::store::not_found()),
        }
    }
}

/// Convert a DB `i64` to a validated `u64`.
fn u64_try(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| ServerError::new(ErrorCode::Internal))
}

/// Map a DB resource row to the typed record.
fn row_to_resource(row: (String, String, Option<Vec<u8>>, i64)) -> Result<OpaqueResource> {
    let workspace_id =
        WorkspaceId::new(&row.0).map_err(|_| ServerError::new(ErrorCode::Internal))?;
    let resource_id = ResourceId::new(&row.1).map_err(|_| ServerError::new(ErrorCode::Internal))?;
    let head = row.2.map(to_sha256).transpose()?;
    Ok(OpaqueResource {
        workspace_id,
        resource_id,
        head_blob_sha256: head,
        revision: u64_try(row.3)?,
    })
}

// ---------------------------------------------------------------------------
// Identity & session stores (L1 accounts -> L2 device keys/rosters -> L3
// sessions). Row locks are ALWAYS acquired in strictly ascending L1 -> L2 -> L3
// order; every query uses bound parameters only and errors are mapped by
// SQLSTATE through [`map_sqlx`].
// ---------------------------------------------------------------------------

/// Map a DB device-status string to the typed lifecycle enum.
fn device_status_from_db(status: &str) -> Result<DeviceStatus> {
    match status {
        "pending_approval" => Ok(DeviceStatus::PendingApproval),
        "active" => Ok(DeviceStatus::Active),
        "revoked" => Ok(DeviceStatus::Revoked),
        _ => Err(ServerError::new(ErrorCode::Internal)),
    }
}

/// Map a DB account row to the typed [`IdentityAccount`].
type AccountRow = (i64, String, String, i64, Option<Vec<u8>>);

fn row_to_identity_account(row: AccountRow) -> Result<IdentityAccount> {
    let root_public_key = match row.4 {
        Some(bytes) => Some(PublicKey32::new(to_sha256(bytes)?)),
        None => None,
    };
    Ok(IdentityAccount {
        account_id: AccountId::new(u64_try(row.0)?),
        handle: AccountHandle::normalize(&row.1)?,
        password_hash: PasswordHash::new(&row.2)?,
        root_generation: u64_try(row.3)?,
        root_public_key,
    })
}

/// Map a DB device-key row to the typed [`DevicePublicKeyRecord`].
type DeviceKeyRow = (String, Vec<u8>, Vec<u8>, Vec<u8>, String);

fn row_to_device_key(row: DeviceKeyRow) -> Result<DevicePublicKeyRecord> {
    let device_id = DeviceId::new(&row.0).map_err(|_| ServerError::new(ErrorCode::Internal))?;
    Ok(DevicePublicKeyRecord {
        device_id,
        ed25519_pk: PublicKey32::new(to_sha256(row.1)?),
        x25519_pk: PublicKey32::new(to_sha256(row.2)?),
        ml_kem_ek: Zeroizing::new(row.3),
        status: device_status_from_db(&row.4)?,
    })
}

/// Map a DB session row to the typed [`SessionRecord`].
type SessionRow = (i64, i64, Option<String>, String, i64, Option<i64>);

fn row_to_session_record(row: SessionRow) -> Result<SessionRecord> {
    Ok(SessionRecord {
        session_id: SessionId::new(u64_try(row.0)?),
        account_id: AccountId::new(u64_try(row.1)?),
        device_id: row
            .2
            .as_deref()
            .map(DeviceId::new)
            .transpose()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?,
        token_hash: SessionTokenHash::new(&row.3)?,
        expires_at: u64_try(row.4)?,
        revoked_at: row.5.map(u64_try).transpose()?,
    })
}

/// PostgreSQL [`AccountIdentityStore`] backend (L1 accounts / L2 device keys
/// & rosters).
#[derive(Clone)]
pub struct PostgresAccountIdentityStore {
    pool: PgPool,
}

impl PostgresAccountIdentityStore {
    /// Connect to PostgreSQL using `database_url`.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ServerError`] (SQLSTATE-mapped) when the pool cannot
    /// be established; the connection string is never surfaced.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await
            .map_err(map_sqlx)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(map_migrate)?;
        Ok(Self { pool })
    }

    /// Construct from an existing pool (used by tests and future wiring).
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AccountIdentityStore for PostgresAccountIdentityStore {
    async fn register_account(
        &self,
        registration: &AccountRegistration,
    ) -> Result<IdentityAccount> {
        // Normalize + validate BEFORE any DB round-trip so malformed input
        // never holds a connection.
        let handle = crate::store::validate_account_handle(&registration.handle)?;
        let row: AccountRow = sqlx::query_as(
            "INSERT INTO accounts (account_handle, account_handle_normalized, password_hash) \
             VALUES ($1, $2, $3) \
             RETURNING id, account_handle, password_hash, root_generation, root_public_key",
        )
        .bind(handle.as_str())
        .bind(handle.as_str())
        .bind(registration.password_hash.as_str())
        .fetch_one(&self.pool)
        .await
        // SQLSTATE 23505 (unique_violation) on the normalized-handle UNIQUE
        // constraint maps to CONFLICT; no SQL text is surfaced.
        .map_err(map_sqlx)?;
        row_to_identity_account(row)
    }

    async fn get_account_by_handle(&self, handle: &AccountHandle) -> Result<IdentityAccount> {
        let row: Option<AccountRow> = sqlx::query_as(
            "SELECT id, account_handle, password_hash, root_generation, root_public_key \
             FROM accounts WHERE account_handle_normalized = $1",
        )
        .bind(handle.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        // Unknown handles fail closed with UNAUTHORIZED (no existence oracle),
        // identical to the in-memory backend.
        row.map(row_to_identity_account)
            .transpose()?
            .ok_or_else(unauthorized)
    }

    async fn verify_password(
        &self,
        handle: &AccountHandle,
        password_hash: &crate::types::PasswordHash,
    ) -> Result<IdentityAccount> {
        let account = self.get_account_by_handle(handle).await?;
        // Constant-time comparison; unknown handles and mismatches both fail
        // closed identically (no existence oracle).
        if account.password_hash.constant_time_eq(password_hash) {
            Ok(account)
        } else {
            Err(unauthorized())
        }
    }

    async fn put_device_roster(
        &self,
        account_id: AccountId,
        submission: &RosterSubmission,
    ) -> Result<veil_crypto::signing::DeviceRosterStatement> {
        // Resolve the owning account's handle (and any pinned root key) first
        // so strict Ed25519 verification runs BEFORE any DB transaction or row
        // lock is acquired — forged/truncated bytes can never hold locks.
        let (raw_handle, pinned_pk) = self.account_handle_and_root_pk(account_id).await?;
        let handle = AccountHandle::normalize(&raw_handle)?;
        let statement = verify_roster_submission(submission, &handle)?;
        validate_roster_binding(&statement, &handle)?;
        if let Some(existing_pk) = pinned_pk {
            if existing_pk != submission.expected_signer_pk {
                return Err(crate::store::verification_failed());
            }
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: lock the owning account row FOR UPDATE (strict ascending order).
        let locked: Option<(Option<Vec<u8>>, i64)> = sqlx::query_as(
            "SELECT root_public_key, root_generation FROM accounts WHERE id = $1 FOR UPDATE",
        )
        .bind(i64_try(account_id.get())?)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let (locked_pk_bytes, locked_generation) = locked.ok_or_else(unauthorized)?;
        if let Some(bytes) = locked_pk_bytes {
            let existing_pk = to_sha256(bytes)?;
            if existing_pk != submission.expected_signer_pk {
                return Err(crate::store::verification_failed());
            }
        }
        // L1 ratchet: a signed roster may never regress the stored account
        // root_generation (identical fail-closed rule to the in-memory
        // backend).
        let stored_generation = u64_try(locked_generation)?;
        if statement.root_generation < stored_generation {
            return Err(conflict());
        }
        // L2: monotonic roster_seq ratchet, enforced inside the critical
        // section against the LIVE stored row (identical rule to the
        // in-memory backend).
        let current: Option<(i64,)> = sqlx::query_as(
            "SELECT roster_seq FROM device_rosters WHERE account_id = $1 \
             ORDER BY roster_seq DESC LIMIT 1 FOR UPDATE",
        )
        .bind(i64_try(account_id.get())?)
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        check_roster_monotonic(
            current.as_ref().map(|(seq,)| u64_try(*seq)).transpose()?,
            statement.roster_seq,
        )?;
        // L1 write: pin the root public key on first roster and advance the
        // root generation ratchet (we already hold the L1 row lock; the
        // regression check above guarantees `statement.root_generation >=
        // stored_generation`, so this write is monotonic).
        sqlx::query(
            "UPDATE accounts \
             SET root_public_key = COALESCE(root_public_key, $2), \
                 root_generation = GREATEST(root_generation, $3), \
                 updated_at = now() \
             WHERE id = $1",
        )
        .bind(i64_try(account_id.get())?)
        .bind(&submission.expected_signer_pk[..])
        .bind(i64_try(statement.root_generation)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        // L2 write: append the verified canonical roster bytes.
        sqlx::query(
            "INSERT INTO device_rosters (account_id, roster_seq, roster_bytes) \
             VALUES ($1, $2, $3)",
        )
        .bind(i64_try(account_id.get())?)
        .bind(i64_try(statement.roster_seq)?)
        .bind(&submission.raw_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(statement)
    }

    async fn get_device_roster(
        &self,
        account_id: AccountId,
    ) -> Result<veil_crypto::signing::DeviceRosterStatement> {
        // Resolve the owning account's handle and pinned root key first so the
        // stored roster is strictly verified against its pinned signer key
        // before returning it (fail closed, no existence oracle).
        let (raw_handle, pinned_pk) = self.account_handle_and_root_pk(account_id).await?;
        let handle = AccountHandle::normalize(&raw_handle)?;
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT roster_bytes FROM device_rosters WHERE account_id = $1 \
             ORDER BY roster_seq DESC LIMIT 1",
        )
        .bind(i64_try(account_id.get())?)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let (bytes,) = row.ok_or_else(crate::store::not_found)?;
        let root_pk = pinned_pk.ok_or_else(crate::store::verification_failed)?;
        let statement = crate::verify::verify_device_roster_statement(&bytes, &root_pk)?;
        validate_roster_binding(&statement, &handle)?;
        Ok(statement)
    }

    async fn put_device_public_key(
        &self,
        account_id: AccountId,
        record: &DevicePublicKeyRecord,
    ) -> Result<DevicePublicKeyRecord> {
        validate_device_key(record)?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: the owning account must exist (row locked FOR UPDATE) before any
        // L2 write — strict ascending L1 -> L2 order.
        let owned = sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(i64_try(account_id.get())?)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if owned.is_none() {
            return Err(unauthorized());
        }
        // Monotonic revocation: an incoming Revoked status is rejected outright
        // (revocation happens ONLY via `revoke_device`, which atomically
        // cascades L3 session revocation), and a stored Revoked row can never
        // be resurrected by an upsert — identical fail-closed rule to the
        // in-memory backend.
        if record.status == DeviceStatus::Revoked {
            return Err(conflict());
        }
        let existing_status: Option<(String,)> = sqlx::query_as(
            "SELECT status FROM device_public_keys WHERE account_id = $1 AND device_id = $2 \
             FOR SHARE",
        )
        .bind(i64_try(account_id.get())?)
        .bind(record.device_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if let Some((status,)) = existing_status {
            if device_status_from_db(&status)? == DeviceStatus::Revoked {
                return Err(conflict());
            }
        }
        // L2: enrol or refresh the device key row (upsert on the account/device
        // UNIQUE constraint).
        sqlx::query(
            "INSERT INTO device_public_keys \
                  (account_id, device_id, ed25519_pk, x25519_pk, ml_kem_ek, status) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (account_id, device_id) DO UPDATE \
                SET ed25519_pk = EXCLUDED.ed25519_pk, \
                    x25519_pk = EXCLUDED.x25519_pk, \
                    ml_kem_ek = EXCLUDED.ml_kem_ek, \
                    status = EXCLUDED.status, \
                    revoked_at = CASE WHEN EXCLUDED.status = 'revoked' \
                                      THEN COALESCE(device_public_keys.revoked_at, now()) \
                                      ELSE NULL END",
        )
        .bind(i64_try(account_id.get())?)
        .bind(record.device_id.as_str())
        .bind(&record.ed25519_pk.as_bytes()[..])
        .bind(&record.x25519_pk.as_bytes()[..])
        .bind(&record.ml_kem_ek[..])
        .bind(record.status.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(record.clone())
    }

    async fn get_device_public_key(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<DevicePublicKeyRecord> {
        let row: Option<DeviceKeyRow> = sqlx::query_as(
            "SELECT device_id, ed25519_pk, x25519_pk, ml_kem_ek, status \
             FROM device_public_keys WHERE account_id = $1 AND device_id = $2",
        )
        .bind(i64_try(account_id.get())?)
        .bind(device_id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.map(row_to_device_key)
            .transpose()?
            .ok_or_else(crate::store::not_found)
    }

    async fn revoke_device(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<DevicePublicKeyRecord> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: lock the owning account row FOR UPDATE first (strict order).
        let owned = sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(i64_try(account_id.get())?)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if owned.is_none() {
            return Err(unauthorized());
        }
        // L2: transition the device row to REVOKED.
        let updated = sqlx::query_as(
            "UPDATE device_public_keys SET status = 'revoked', revoked_at = now() \
             WHERE account_id = $1 AND device_id = $2 AND status <> 'revoked' \
             RETURNING device_id, ed25519_pk, x25519_pk, ml_kem_ek, status",
        )
        .bind(i64_try(account_id.get())?)
        .bind(device_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let revoked = updated.ok_or_else(crate::store::not_found)?;
        // L3: atomically revoke every live session bound to the device.
        sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE account_id = $1 AND device_id = $2 AND revoked_at IS NULL",
        )
        .bind(i64_try(account_id.get())?)
        .bind(device_id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        row_to_device_key(revoked)
    }

    async fn delete_device(&self, account_id: AccountId, device_id: &DeviceId) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: lock the owning account row FOR UPDATE before deleting L2 so the
        // ON DELETE SET NULL (device_id) cascade into L3 always obeys strict
        // ascending L1 -> L2 -> L3 lock ordering.
        let owned = sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(i64_try(account_id.get())?)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if owned.is_none() {
            return Err(unauthorized());
        }
        // L2 -> L3: deleting the device row triggers PostgreSQL's
        // ON DELETE SET NULL (device_id) FK on matching sessions atomically.
        let deleted =
            sqlx::query("DELETE FROM device_public_keys WHERE account_id = $1 AND device_id = $2")
                .bind(i64_try(account_id.get())?)
                .bind(device_id.as_str())
                .execute(&mut *tx)
                .await
                .map_err(map_sqlx)?
                .rows_affected();
        if deleted != 1 {
            return Err(crate::store::not_found());
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }
}

impl PostgresAccountIdentityStore {
    /// Resolve the normalized handle and optional pinned root public key for
    /// an account id (UNAUTHORIZED when the account does not exist — no
    /// existence oracle).
    async fn account_handle_and_root_pk(
        &self,
        account_id: AccountId,
    ) -> Result<(String, Option<[u8; 32]>)> {
        let row: Option<(String, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT account_handle_normalized, root_public_key FROM accounts WHERE id = $1",
        )
        .bind(i64_try(account_id.get())?)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let (handle, pk_bytes) = row.ok_or_else(unauthorized)?;
        let pk = pk_bytes.map(to_sha256).transpose()?;
        Ok((handle, pk))
    }
}

/// PostgreSQL [`SessionStore`] backend (L3 sessions).
#[derive(Clone)]
pub struct PostgresSessionStore {
    pool: PgPool,
}

impl PostgresSessionStore {
    /// Connect to PostgreSQL using `database_url`.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ServerError`] (SQLSTATE-mapped) when the pool cannot
    /// be established; the connection string is never surfaced.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await
            .map_err(map_sqlx)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(map_migrate)?;
        Ok(Self { pool })
    }

    /// Construct from an existing pool (used by tests and future wiring).
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SessionStore for PostgresSessionStore {
    async fn create_session(&self, creation: &SessionCreation) -> Result<SessionRecord> {
        validate_session_creation(creation, now_epoch_seconds())?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: the owning account must exist (row locked FOR UPDATE) before any
        // L2/L3 access — strict ascending lock order.
        let owned = sqlx::query("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
            .bind(i64_try(creation.account_id.get())?)
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
        if owned.is_none() {
            return Err(unauthorized());
        }
        // L2: a device-bound session requires an existing, non-revoked device.
        // The status is read under a shared lock (FOR SHARE) so concurrent
        // revocation serializes against session creation while still allowing
        // parallel readers — and so no write-intent lock is ever taken here
        // (preserving the strict ascending L1 -> L2 -> L3 lock order).
        if let Some(device_id) = creation.device_id.as_ref() {
            let device: Option<(String,)> = sqlx::query_as(
                "SELECT status FROM device_public_keys \
                 WHERE account_id = $1 AND device_id = $2 FOR SHARE",
            )
            .bind(i64_try(creation.account_id.get())?)
            .bind(device_id.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_sqlx)?;
            match device {
                Some((status,)) if device_status_from_db(&status)? == DeviceStatus::Active => {}
                _ => return Err(unauthorized()),
            }
        }
        // L3: insert the new session. Duplicate token hashes fail closed with
        // CONFLICT via the sessions_token_hash_unique constraint (SQLSTATE 23505).
        // Explicit `($4::bigint)::double precision` keeps SQLx binding `i64` as
        // INT8 while converting cleanly to PostgreSQL TIMESTAMPTZ.
        let row: SessionRow = sqlx::query_as(
            "INSERT INTO sessions (account_id, device_id, token_hash, expires_at) \
             VALUES ($1, $2, $3, to_timestamp(($4::bigint)::double precision)) \
             RETURNING id, account_id, device_id, token_hash, \
                       (EXTRACT(EPOCH FROM expires_at)::bigint), \
                       (EXTRACT(EPOCH FROM revoked_at)::bigint)",
        )
        .bind(i64_try(creation.account_id.get())?)
        .bind(creation.device_id.as_ref().map(DeviceId::as_str))
        .bind(creation.token_hash.as_str())
        .bind(i64_try(creation.expires_at)?)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        row_to_session_record(row)
    }

    async fn get_session(&self, token_hash: &SessionTokenHash) -> Result<SessionRecord> {
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT id, account_id, device_id, token_hash, \
                    (EXTRACT(EPOCH FROM expires_at)::bigint), \
                    (EXTRACT(EPOCH FROM revoked_at)::bigint) \
             FROM sessions WHERE token_hash = $1",
        )
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let record = row
            .map(row_to_session_record)
            .transpose()?
            .ok_or_else(unauthorized)?;
        // Expired or revoked sessions fail closed identically on both backends
        // (shared boundary predicate `expires_at > now` -> UNAUTHORIZED).
        if record.revoked_at.is_some()
            || !crate::store::session_expiry_is_live(record.expires_at, now_epoch_seconds())
        {
            return Err(unauthorized());
        }
        Ok(record)
    }

    async fn revoke_session(&self, token_hash: &SessionTokenHash) -> Result<SessionRecord> {
        let row: Option<SessionRow> = sqlx::query_as(
            "UPDATE sessions SET revoked_at = to_timestamp(extract(epoch from now())::bigint) \
             WHERE token_hash = $1 AND revoked_at IS NULL \
             RETURNING id, account_id, device_id, token_hash, \
                       (EXTRACT(EPOCH FROM expires_at)::bigint), \
                       (EXTRACT(EPOCH FROM revoked_at)::bigint)",
        )
        .bind(token_hash.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        row.map(row_to_session_record)
            .transpose()?
            .ok_or_else(crate::store::not_found)
    }

    async fn revoke_device_sessions(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<u64> {
        let revoked = sqlx::query(
            "UPDATE sessions SET revoked_at = now() \
             WHERE account_id = $1 AND device_id = $2 AND revoked_at IS NULL",
        )
        .bind(i64_try(account_id.get())?)
        .bind(device_id.as_str())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        Ok(revoked as u64)
    }

    async fn detach_device_sessions(
        &self,
        account_id: AccountId,
        device_id: &DeviceId,
    ) -> Result<u64> {
        // Mirrors ON DELETE SET NULL (device_id): detach the device binding
        // from every session of the deleted device.
        let detached = sqlx::query(
            "UPDATE sessions SET device_id = NULL \
             WHERE account_id = $1 AND device_id = $2",
        )
        .bind(i64_try(account_id.get())?)
        .bind(device_id.as_str())
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        Ok(detached as u64)
    }

    async fn prune_expired_sessions(&self, now: u64) -> Result<u64> {
        let pruned = sqlx::query(
            "DELETE FROM sessions WHERE expires_at <= to_timestamp(($1::bigint)::double precision)",
        )
        .bind(i64_try(now)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        Ok(pruned as u64)
    }
}

// ---------------------------------------------------------------------------
// TOTP MFA & DPoP nonce stores (story #95).
//
// Lock discipline (03 §1.2): every multi-table transaction locks the L1
// `accounts` row FOR UPDATE *before* touching `totp_enrollments` or
// `totp_step_up_tokens`, preserving the strict ascending L1 -> L2 -> L3 order
// used across the crate. `compare_and_advance_step` and
// `consume_step_up_token` are each a SINGLE atomic guarded `UPDATE ... WHERE`
// statement — never a separate read + write — so concurrent in-flight attempts
// serialize in the database and a same-window TOTP code can never be replayed.
//
// `dpop_seen_nonces` carries NO foreign key onto `device_public_keys`
// (03 §1.2): revoked/deleted devices never block nonce bookkeeping. Callers
// MUST invoke [`crate::verify::verify_dpop_proof_strict`] STRICTLY BEFORE
// [`crate::store::DpopNonceStore::record_nonce`] (03 §2.4 critical order).
// ---------------------------------------------------------------------------

/// A PostgreSQL [`TotpStore`] backend (L1 accounts -> TOTP tables).
#[derive(Clone)]
pub struct PostgresTotpStore {
    pool: PgPool,
}

impl PostgresTotpStore {
    /// Connect to PostgreSQL using `database_url` and apply embedded
    /// migrations.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ServerError`] (SQLSTATE-mapped) when the pool cannot
    /// be established or migrations fail; the connection string is never
    /// surfaced.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await
            .map_err(map_sqlx)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(map_migrate)?;
        Ok(Self { pool })
    }

    /// Construct from an existing pool (used by tests and future wiring).
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying connection pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

impl TotpStore for PostgresTotpStore {
    async fn enroll(&self, account_id: AccountId, seed: &TotpSeed) -> Result<TotpEnrollment> {
        // The seed length floor is enforced by `TotpSeed::new`; re-check the
        // minimum here so a caller-constructed seed can never bypass it.
        if seed.as_bytes().len() < crate::types::MIN_TOTP_SEED_LEN {
            return Err(invalid_input());
        }
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: the account must exist (parity with the FK). Lock it FOR UPDATE so
        // concurrent enrollment/re-enrollment for the same account serializes and
        // the replay floor can never be observed mid-write.
        let locked: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
                .bind(i64_try(account_id.get())?)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if locked.is_none() {
            return Err(unauthorized());
        }
        // Re-enrolment replaces the seed and resets the replay floor: a fresh
        // enrollment is unconfirmed with no accepted step yet.
        sqlx::query(
            "INSERT INTO totp_enrollments (account_id, seed, confirmed, last_accepted_step) \
             VALUES ($1, $2, FALSE, NULL) \
             ON CONFLICT (account_id) DO UPDATE SET \
                 seed = EXCLUDED.seed, confirmed = FALSE, last_accepted_step = NULL",
        )
        .bind(i64_try(account_id.get())?)
        .bind(seed.as_bytes())
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(TotpEnrollment {
            account_id,
            seed: seed.clone(),
            confirmed: false,
            last_accepted_step: None,
        })
    }

    async fn get_enrollment(&self, account_id: AccountId) -> Result<TotpEnrollment> {
        let row: Option<(Vec<u8>, bool, Option<i64>)> = sqlx::query_as(
            "SELECT seed, confirmed, last_accepted_step \
             FROM totp_enrollments WHERE account_id = $1",
        )
        .bind(i64_try(account_id.get())?)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let (seed, confirmed, last_accepted_step) = row.ok_or_else(not_found)?;
        Ok(TotpEnrollment {
            account_id,
            seed: TotpSeed::new(&seed).map_err(|_| ServerError::new(ErrorCode::Internal))?,
            confirmed,
            last_accepted_step: last_accepted_step.map(u64_try).transpose()?,
        })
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
        // ordering to the InMemory backend.
        verify_totp_code(seed.as_bytes(), code, time_seconds)?;
        // Persist the MATCHED RFC 6238 counter step as the replay floor, not the
        // wall-clock step: a +1 drift-window code accepted at t=59 carries
        // counter 2, and recording 1 would allow replay at t=60.
        let accepted_step = verify_totp_code_matched_step(seed.as_bytes(), code, time_seconds)?;
        let accepted_step_i64 = i64_try(accepted_step)?;

        // SINGLE atomic guarded UPDATE: the replay floor comparison and the
        // advance happen in one statement (`WHERE last_accepted_step IS NULL OR
        // last_accepted_step < $2`), so concurrent in-flight same-window
        // attempts serialize in the database and a replay fails exactly once.
        // The L1 `accounts` row is locked FOR UPDATE first (strict ascending
        // lock order) so the enrollment row's existence is stable.
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let locked: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
                .bind(i64_try(account_id.get())?)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if locked.is_none() {
            return Err(unauthorized());
        }
        let advanced: Option<(i64,)> = sqlx::query_as(
            "UPDATE totp_enrollments SET \
                 last_accepted_step = $2, confirmed = TRUE, updated_at = now() \
             WHERE account_id = $1 \
               AND seed = $3 \
               AND (last_accepted_step IS NULL OR last_accepted_step < $2) \
             RETURNING last_accepted_step",
        )
        .bind(i64_try(account_id.get())?)
        .bind(accepted_step_i64)
        .bind(seed.as_bytes())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if advanced.is_none() {
            // Still holding the L1 account lock, so this classification cannot
            // race another enrollment/advance for the same account. Matches
            // InMemoryTotpStore: NotFound when unenrolled, VerificationFailed
            // on seed mismatch (constant-time), Conflict on replay.
            let stored: Option<(Vec<u8>,)> =
                sqlx::query_as("SELECT seed FROM totp_enrollments WHERE account_id = $1")
                    .bind(i64_try(account_id.get())?)
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(map_sqlx)?;
            let (stored_seed,) = stored.ok_or_else(not_found)?;
            let stored_seed =
                TotpSeed::new(&stored_seed).map_err(|_| ServerError::new(ErrorCode::Internal))?;
            if !stored_seed.constant_time_eq(seed) {
                return Err(verification_failed());
            }
            return Err(conflict());
        }
        tx.commit().await.map_err(map_sqlx)?;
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
        // TTL hard cap (1..=300s) validated BEFORE any DB round-trip.
        validate_step_up_ttl(ttl_seconds)?;
        let now = now_epoch_seconds();
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L1: the account must exist; lock it FOR UPDATE so the per-user
        // active-token bound check and insert serialize per account.
        let locked: Option<(i64,)> =
            sqlx::query_as("SELECT id FROM accounts WHERE id = $1 FOR UPDATE")
                .bind(i64_try(account_id.get())?)
                .fetch_optional(&mut *tx)
                .await
                .map_err(map_sqlx)?;
        if locked.is_none() {
            return Err(unauthorized());
        }
        // Expired tokens never occupy an active slot: prune this account's
        // expired tokens first so expiry always frees per-user capacity. Global
        // cleanup of other accounts' expired rows is left to
        // `prune_expired_step_up_tokens`.
        sqlx::query(
            "DELETE FROM totp_step_up_tokens \
             WHERE account_id = $1 AND expires_at <= to_timestamp(($2::bigint)::double precision)",
        )
        .bind(i64_try(account_id.get())?)
        .bind(i64_try(now)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        // Bounded per-user active token count.
        let active: (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM totp_step_up_tokens \
             WHERE account_id = $1 AND consumed_at IS NULL",
        )
        .bind(i64_try(account_id.get())?)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if u64_try(active.0)? >= crate::store::MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u64 {
            return Err(conflict());
        }
        // UNIQUE token_hash: a duplicate digest fails closed with Conflict
        // (SQLSTATE 23505 mapped through `map_sqlx`).
        sqlx::query(
            "INSERT INTO totp_step_up_tokens \
                 (account_id, token_hash, expires_at, consumed_at, created_at) \
             VALUES ($1, $2, to_timestamp(($3::bigint)::double precision), NULL, \
                     to_timestamp(($4::bigint)::double precision))",
        )
        .bind(i64_try(account_id.get())?)
        .bind(token_hash.as_str())
        .bind(i64_try(now.saturating_add(ttl_seconds))?)
        .bind(i64_try(now)?)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(StepUpTokenRecord {
            account_id,
            token_hash: token_hash.clone(),
            expires_at: now.saturating_add(ttl_seconds),
            consumed_at: None,
        })
    }

    async fn consume_step_up_token(
        &self,
        account_id: AccountId,
        token_hash: &StepUpTokenHash,
    ) -> Result<StepUpTokenRecord> {
        let now = now_epoch_seconds();
        // SINGLE atomic guarded UPDATE: lookup + consume happen in one
        // statement (`WHERE consumed_at IS NULL AND expires_at > now`), never a
        // separate read + revoke. Double consumption fails exactly once.
        let row: Option<(i64, i64)> = sqlx::query_as(
            "UPDATE totp_step_up_tokens SET \
                 consumed_at = to_timestamp(($3::bigint)::double precision) \
             WHERE account_id = $1 AND token_hash = $2 \
               AND consumed_at IS NULL \
               AND expires_at > to_timestamp(($3::bigint)::double precision) \
             RETURNING \
                 (EXTRACT(EPOCH FROM expires_at)::bigint), \
                 (EXTRACT(EPOCH FROM consumed_at)::bigint)",
        )
        .bind(i64_try(account_id.get())?)
        .bind(token_hash.as_str())
        .bind(i64_try(now)?)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        let (expires_at, consumed_at) = row.ok_or_else(not_found)?;
        Ok(StepUpTokenRecord {
            account_id,
            token_hash: token_hash.clone(),
            expires_at: u64_try(expires_at)?,
            consumed_at: Some(u64_try(consumed_at)?),
        })
    }

    async fn prune_expired_step_up_tokens(&self, now: u64) -> Result<u64> {
        let pruned = sqlx::query(
            "DELETE FROM totp_step_up_tokens \
             WHERE expires_at <= to_timestamp(($1::bigint)::double precision)",
        )
        .bind(i64_try(now)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        Ok(pruned as u64)
    }
}

/// PostgreSQL [`DpopNonceStore`] backend.
///
/// Nonce rows are keyed by `(device_id, nonce)` with NO foreign key onto the
/// device roster (03 §1.2): revoked/deleted devices never block or orphan
/// nonce bookkeeping. Callers MUST invoke
/// [`crate::verify::verify_dpop_proof_strict`] STRICTLY BEFORE
/// [`DpopNonceStore::record_nonce`] (03 §2.4 critical order).
#[derive(Clone)]
pub struct PostgresDpopNonceStore {
    pool: PgPool,
}

impl PostgresDpopNonceStore {
    /// Connect to PostgreSQL using `database_url` and apply embedded
    /// migrations.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ServerError`] (SQLSTATE-mapped) when the pool cannot
    /// be established or migrations fail; the connection string is never
    /// surfaced.
    pub async fn connect(database_url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(database_url)
            .await
            .map_err(map_sqlx)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(map_migrate)?;
        Ok(Self { pool })
    }

    /// Construct from an existing pool (used by tests and future wiring).
    #[must_use]
    pub const fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Borrow the underlying connection pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }
}

impl DpopNonceStore for PostgresDpopNonceStore {
    async fn record_nonce(&self, device_id: &DeviceId, nonce: &str, now: u64) -> Result<()> {
        // Shared nonce shape gate runs BEFORE any SQL statement (parity with
        // the InMemory backend).
        crate::store::validate_dpop_nonce(nonce)?;
        let expires_at = dpop_nonce_expiry_seconds(now);
        // Atomic replay guard on PRIMARY KEY (device_id, nonce): a
        // still-retained (non-expired) row for the same key makes the guarded
        // DO UPDATE fire on ZERO rows, which is the typed Conflict signal
        // (parity with InMemoryDpopNonceStore). Expired rows are replaced
        // (1 row affected); fresh inserts affect 1 row.
        let rows = sqlx::query(
            "INSERT INTO dpop_seen_nonces (device_id, nonce, seen_at, expires_at) \
             VALUES ($1, $2, to_timestamp(($3::bigint)::double precision), \
                     to_timestamp(($4::bigint)::double precision)) \
             ON CONFLICT (device_id, nonce) DO UPDATE SET \
                 seen_at = EXCLUDED.seen_at, expires_at = EXCLUDED.expires_at \
             WHERE dpop_seen_nonces.expires_at <= to_timestamp(($3::bigint)::double precision)",
        )
        .bind(device_id.as_str())
        .bind(nonce)
        .bind(i64_try(now)?)
        .bind(i64_try(expires_at)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        if rows == 0 {
            return Err(crate::store::conflict());
        }
        Ok(())
    }

    async fn has_nonce(&self, device_id: &DeviceId, nonce: &str, now: u64) -> Result<bool> {
        // Shared nonce shape gate runs BEFORE any SQL statement (parity with
        // the InMemory backend).
        crate::store::validate_dpop_nonce(nonce)?;
        // `SELECT 1` is typed INT4 by PostgreSQL; decode it as `(i32,)` so the
        // sqlx column decode matches the wire type exactly (decoding it as
        // `(i64,)` raises a ColumnDecode error mapped to INTERNAL).
        let row: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM dpop_seen_nonces \
             WHERE device_id = $1 AND nonce = $2 \
               AND expires_at > to_timestamp(($3::bigint)::double precision)",
        )
        .bind(device_id.as_str())
        .bind(nonce)
        .bind(i64_try(now)?)
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx)?;
        Ok(row.is_some())
    }

    async fn prune_expired_nonces(&self, now: u64) -> Result<u64> {
        let pruned = sqlx::query(
            "DELETE FROM dpop_seen_nonces \
             WHERE expires_at <= to_timestamp(($1::bigint)::double precision)",
        )
        .bind(i64_try(now)?)
        .execute(&self.pool)
        .await
        .map_err(map_sqlx)?
        .rows_affected();
        Ok(pruned as u64)
    }
}
