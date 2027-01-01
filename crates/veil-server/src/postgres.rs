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

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};
use veil_core::{ResourceId, WorkspaceId};

use crate::error::{ErrorCode, Result, ServerError};
use crate::store::{
    check_authority_transition, check_blob_commitment, epoch_is_stale, gate_workspace_epoch,
    verify_authority_statement_input, verify_blob_freshness_input, KeyVaultStore,
};
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    OpaqueResource, RotationPolicy, WkekEpoch, WkekEpochCommitmentRecord, WkekEpochRotation,
    WkekEpochStatus, WrappedKeyEnvelope,
};
use crate::verify::verify_wkek_epoch_commitment;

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
        // Store every WKEK(v+1) envelope (L5) in the same transaction.
        // Immutable: ON CONFLICT DO NOTHING — a WKEK rotation envelope for
        // (workspace, epoch, device) is written EXACTLY ONCE and never
        // overwritten. A duplicate insert fails closed with 409 CONFLICT
        // BEFORE any state mutation (checked below via rows_affected before
        // commit). These rows land ONLY in the workspace-scoped
        // wrapped_key_envelopes table, never in resource_dek_envelopes.
        for envelope in &rotation.envelopes {
            let inserted = sqlx::query(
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
            if inserted != 1 {
                return Err(ServerError::new(ErrorCode::Conflict));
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
        // L5: resolve the owning opaque resource row (locked `FOR UPDATE` in
        // this same transaction, strictly AFTER the L4 epoch gate). An
        // UNREGISTERED resource fails closed with NOT_FOUND — envelope bytes
        // are NEVER accepted against a resource that was never registered. A
        // COMMITTED resource (revision > 0 or a head blob exists) fails
        // closed with BLOB_COMMITMENT_REQUIRED.
        let registered: Option<(i64, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT revision, head_blob_sha256 FROM opaque_resources \
             WHERE workspace_id = $1 AND resource_id = $2 FOR UPDATE",
        )
        .bind(envelope.workspace_id.as_str())
        .bind(resource_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        match registered {
            Some((revision, head_blob)) => {
                let revision = u64_try(revision)?;
                if revision > 0 || head_blob.is_some() {
                    return Err(crate::store::blob_commitment_required());
                }
            }
            None => return Err(crate::store::not_found()),
        }
        // L5 immutable insert: ON CONFLICT DO NOTHING — a DEK envelope for
        // (workspace, resource, epoch, device) is written EXACTLY ONCE and
        // never overwritten. A duplicate insert fails closed with 409
        // CONFLICT. Envelope bytes land ONLY in the isolated
        // resource_dek_envelopes table, never in wrapped_key_envelopes.
        let inserted = sqlx::query(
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
        if inserted != 1 {
            return Err(ServerError::new(ErrorCode::Conflict));
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_wrapped_key_envelope(
        &self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> Result<WrappedKeyEnvelope> {
        // Fail closed on the DB column domain BEFORE any query: an epoch >
        // i64::MAX can never exist in a BIGINT column (identical on both
        // backends).
        crate::store::i64_bound(epoch)?;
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
        // Reads SOLELY the workspace-scoped WKEK rotation envelope table —
        // resource DEK envelopes are isolated in `resource_dek_envelopes`.
        row.map(|(bytes,)| WrappedKeyEnvelope {
            workspace_id,
            epoch,
            device_id: *device_id,
            envelope_bytes: bytes,
        })
        .ok_or_else(crate::store::not_found)
    }

    async fn get_resource_dek_envelope(
        &self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        epoch: u64,
        device_id: &[u8; 32],
    ) -> Result<WrappedKeyEnvelope> {
        // Fail closed on the DB column domain BEFORE any query: an epoch >
        // i64::MAX can never exist in a BIGINT column (identical on both
        // backends).
        crate::store::i64_bound(epoch)?;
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
        // Reads SOLELY the isolated resource DEK envelope table — the
        // workspace-scoped WKEK rotation table is never consulted here.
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
    ) -> Result<Vec<BlobFreshnessCommitment>> {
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
             WHERE workspace_id = $1 AND resource_id = $2 ORDER BY revision ASC",
        )
        .bind(workspace_id.as_str())
        .bind(resource_id.as_str())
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

/// Convert a DB `i64` to a validated `u64`.
fn u64_try(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| ServerError::new(ErrorCode::Internal))
}

/// Convert a DB byte vector to a fixed 32-byte SHA-256 digest.
fn to_sha256(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| ServerError::new(ErrorCode::Internal))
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
