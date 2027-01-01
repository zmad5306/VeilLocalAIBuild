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
//! 5. **L5** `opaque_resources` / `wrapped_key_envelopes` /
//!    `document_edit_leases`
//!
//! SQL errors are mapped strictly by SQLSTATE through
//! [`crate::error::ErrorCode::from_sqlstate`]; raw SQL text, query
//! parameters, and connection strings never surface in errors.

use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::{Postgres, Transaction};
use veil_core::{ResourceId, WorkspaceId};

use crate::error::{ErrorCode, Result, ServerError};
use crate::store::{
    check_authority_statement, check_blob_commitment, epoch_is_stale, KeyVaultStore,
};
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    OpaqueResource, WkekEpoch, WkekEpochStatus, WrappedKeyEnvelope,
};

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

/// Lock the workspace's current WKEK epoch row (L4) with `FOR UPDATE`,
/// returning whether the epoch is stale. Missing epochs are treated as stale
/// for mutation gating (fail closed).
async fn lock_epoch_stale(tx: &mut Transaction<'_, Postgres>, workspace_id: &str) -> Result<bool> {
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT epoch, wkek_epoch_status FROM workspace_wkek_epochs \
         WHERE workspace_id = $1 ORDER BY epoch DESC LIMIT 1 FOR UPDATE",
    )
    .bind(workspace_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(map_sqlx)?;
    match row {
        Some((_, status)) => Ok(epoch_is_stale(status_from_db(&status)?)),
        None => Ok(true),
    }
}

/// Map the DB status string to the typed enum.
fn status_from_db(status: &str) -> Result<WkekEpochStatus> {
    match status {
        "ACTIVE" => Ok(WkekEpochStatus::Active),
        "STALE" => Ok(WkekEpochStatus::Stale),
        "RETIRED" => Ok(WkekEpochStatus::Retired),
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4: gate mutations on the workspace WKEK epoch (fail closed when
        // absent or stale).
        let epoch_stale = lock_epoch_stale(&mut tx, resource.workspace_id.as_str()).await?;
        if epoch_stale {
            return Err(crate::store::wkek_epoch_stale());
        }
        // L5: upsert the opaque resource row.
        let row: (i64,) = sqlx::query_as(
            "INSERT INTO opaque_resources (workspace_id, resource_id, head_blob_sha256, revision) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (workspace_id, resource_id) DO UPDATE \
             SET head_blob_sha256 = EXCLUDED.head_blob_sha256, \
                 revision = EXCLUDED.revision, \
                 updated_at = now() \
             RETURNING revision",
        )
        .bind(resource.workspace_id.as_str())
        .bind(resource.resource_id.as_str())
        .bind(resource.head_blob_sha256.as_ref())
        .bind(resource.revision as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(OpaqueResource {
            workspace_id: resource.workspace_id.clone(),
            resource_id: resource.resource_id.clone(),
            head_blob_sha256: resource.head_blob_sha256,
            revision: u64_try(row.0)?,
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
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // L4 first: stale WKEK epochs reject writes with WKEK_EPOCH_STALE.
        let epoch_stale = lock_epoch_stale(&mut tx, input.workspace_id.as_str()).await?;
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
        let stored: Result<OpaqueResource> = match row {
            Some((head, revision)) => Ok(OpaqueResource {
                workspace_id: input.workspace_id.clone(),
                resource_id: input.resource_id.clone(),
                head_blob_sha256: head.map(to_sha256).transpose()?,
                revision: u64_try(revision)?,
            }),
            None => Err(crate::store::not_found()),
        };
        let stored = stored?;
        let commitment = check_blob_commitment(input, Some(&stored), epoch_stale)?;
        let updated: i64 = sqlx::query_scalar(
            "UPDATE opaque_resources SET head_blob_sha256 = $3, revision = $4, updated_at = now() \
             WHERE workspace_id = $1 AND resource_id = $2 AND revision = $5",
        )
        .bind(input.workspace_id.as_str())
        .bind(input.resource_id.as_str())
        .bind(commitment.blob_sha256)
        .bind(commitment.revision as i64)
        .bind(input.expected_revision as i64)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if updated != 1 {
            return Err(crate::store::commitment_conflict());
        }
        tx.commit().await.map_err(map_sqlx)?;
        Ok(commitment)
    }

    async fn create_wkek_epoch(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let row: Option<(i64,)> = sqlx::query_as(
            "INSERT INTO workspace_wkek_epochs (workspace_id, epoch, wkek_epoch_status) \
             VALUES ($1, 1, 'ACTIVE') \
             ON CONFLICT (workspace_id, epoch) DO NOTHING RETURNING id",
        )
        .bind(workspace_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        if row.is_none() {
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

    async fn rotate_wkek_epoch(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let row: Option<(i64,)> = sqlx::query_as(
            "WITH current AS ( \
                 SELECT epoch FROM workspace_wkek_epochs \
                 WHERE workspace_id = $1 ORDER BY epoch DESC LIMIT 1 FOR UPDATE \
             ) \
             UPDATE workspace_wkek_epochs SET wkek_epoch_status = 'RETIRED', retired_at = now() \
             WHERE workspace_id = $1 \
               AND wkek_epoch_status = 'ACTIVE' AND epoch = (SELECT epoch FROM current) \
             RETURNING epoch",
        )
        .bind(workspace_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let current = match row {
            Some((epoch,)) => u64_try(epoch)?,
            None => return Err(crate::store::not_found()),
        };
        let next_epoch = current
            .checked_add(1)
            .ok_or_else(crate::store::invalid_input)?;
        sqlx::query(
            "INSERT INTO workspace_wkek_epochs (workspace_id, epoch, wkek_epoch_status) \
             VALUES ($1, $2, 'ACTIVE')",
        )
        .bind(workspace_id.as_str())
        .bind(next_epoch as i64)
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(WkekEpoch {
            epoch: next_epoch,
            status: WkekEpochStatus::Active,
        })
    }

    async fn mark_wkek_epoch_stale(&self, workspace_id: WorkspaceId) -> Result<WkekEpoch> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let row: Option<(i64,)> = sqlx::query_as(
            "UPDATE workspace_wkek_epochs SET wkek_epoch_status = 'STALE' \
             WHERE workspace_id = $1 AND wkek_epoch_status = 'ACTIVE' \
               AND epoch = (SELECT epoch FROM workspace_wkek_epochs \
                            WHERE workspace_id = $1 ORDER BY epoch DESC LIMIT 1 FOR UPDATE) \
             RETURNING epoch",
        )
        .bind(workspace_id.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        let epoch = match row {
            Some((epoch,)) => u64_try(epoch)?,
            None => return Err(crate::store::wkek_epoch_stale()),
        };
        tx.commit().await.map_err(map_sqlx)?;
        Ok(WkekEpoch {
            epoch,
            status: WkekEpochStatus::Stale,
        })
    }

    async fn put_wrapped_key_envelope(&self, envelope: &WrappedKeyEnvelope) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        let epoch_stale = lock_epoch_stale(&mut tx, envelope.workspace_id.as_str()).await?;
        if epoch_stale {
            return Err(crate::store::wkek_epoch_stale());
        }
        sqlx::query(
            "INSERT INTO wrapped_key_envelopes (workspace_id, epoch, device_id, envelope_bytes) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (workspace_id, epoch, device_id) DO UPDATE \
             SET envelope_bytes = EXCLUDED.envelope_bytes",
        )
        .bind(envelope.workspace_id.as_str())
        .bind(envelope.epoch as i64)
        .bind(&envelope.device_id[..])
        .bind(&envelope.envelope_bytes[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(())
    }

    async fn get_wrapped_key_envelope(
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
        .bind(epoch as i64)
        .bind(&device_id[..])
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
        let raw = check_authority_statement(
            &record.raw_bytes,
            expected_signer_pk,
            record.workspace_id.clone(),
        )?;
        let mut tx = self.pool.begin().await.map_err(map_sqlx)?;
        // Decode the authority_seq from the canonical statement bytes by
        // re-verifying and reading the decoded statement's seq is done in
        // verify; here we persist with a monotonic seq derived from the
        // statement itself.
        let seq = authority_seq_of(&raw)?;
        sqlx::query(
            "INSERT INTO workspace_authority_statements (workspace_id, authority_seq, statement_bytes) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (workspace_id, authority_seq) DO UPDATE \
             SET statement_bytes = EXCLUDED.statement_bytes",
        )
        .bind(record.workspace_id.as_str())
        .bind(seq as i64)
        .bind(&raw[..])
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx)?;
        tx.commit().await.map_err(map_sqlx)?;
        Ok(AuthorityStatementRecord {
            workspace_id: record.workspace_id.clone(),
            raw_bytes: raw,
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
}

/// Extract the authority sequence number from verified canonical statement
/// bytes by decoding through the shared strict verifier path.
fn authority_seq_of(raw: &[u8]) -> Result<u64> {
    use veil_crypto::signing::{SignedStatement, WorkspaceAuthorityStatement};
    let signed: SignedStatement<WorkspaceAuthorityStatement> = SignedStatement::decode(raw)
        .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
    Ok(signed.statement.authority_seq)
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
