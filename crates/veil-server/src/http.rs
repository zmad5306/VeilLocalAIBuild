//! Axum 0.8 HTTP surface for the KeyVault routes
//! (`docs/architecture/03-server-api-and-storage-design.md` §3).
//!
//! - [`DynKeyVaultStore`] is an object-safe adapter over the RPITIT
//!   [`crate::store::KeyVaultStore`] trait with a blanket impl, so
//!   [`AppState`] can hold an `Arc<dyn DynKeyVaultStore>` with zero
//!   `async-trait` dependencies.
//! - [`mounted_routes`] is the single canonical route table shared by the
//!   live router and the OpenAPI parity test.
//! - Every [`crate::error::ErrorCode`] maps deterministically to an HTTP
//!   status plus a machine-readable `{ "error": "CODE" }` JSON body with zero
//!   SQL text, query parameters, key material, filenames, or paths.
//! - The single `Authorization: Bearer` token is compared in constant time
//!   via `subtle::ConstantTimeEq` (401 on missing/malformed/duplicate
//!   headers, 403 on wrong token).
//! - Ed25519 statements are verified EXCLUSIVELY against the
//!   server-configured [`crate::config::ServerConfig::authority_signer_pk`].

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use veil_core::{ResourceId, WorkspaceId};

use crate::config::ServerConfig;
use crate::error::{ErrorCode, ServerError};
use crate::store::KeyVaultStore;
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    OpaqueResource, WkekEpoch, WkekEpochCommitmentRecord, WrappedKeyEnvelope,
};

/// Hard cap on a single request body (bytes). Oversized payloads are rejected
/// with `400 INVALID_INPUT` before any handler logic runs.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Object-safe adapter over the RPITIT [`KeyVaultStore`] trait.
///
/// The blanket impl keeps every backend usable as
/// `Arc<dyn DynKeyVaultStore>` without an `async-trait` dependency.
pub trait DynKeyVaultStore: Send + Sync + 'static {
    /// Register or update the opaque resource row (see [`KeyVaultStore`]).
    fn put_resource<'a>(
        &'a self,
        resource: &'a OpaqueResource,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<OpaqueResource>> + Send + 'a>,
    >;

    /// Fetch an opaque resource row (see [`KeyVaultStore`]).
    fn get_resource<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<OpaqueResource>> + Send + 'a>,
    >;

    /// Apply a `BlobFreshnessCommitment` CAS (see [`KeyVaultStore`]).
    fn commit_blob_freshness<'a>(
        &'a self,
        input: &'a BlobFreshnessCommitmentInput,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<BlobFreshnessCommitment>>
                + Send
                + 'a,
        >,
    >;

    /// Create the initial WKEK epoch (see [`KeyVaultStore`]).
    fn create_wkek_epoch<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    >;

    /// Fetch the current WKEK epoch (see [`KeyVaultStore`]).
    fn get_wkek_epoch<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    >;

    /// Rotate the workspace WKEK to `WKEK(v+1)` (see [`KeyVaultStore`]).
    fn rotate_wkek_epoch<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    >;

    /// Flip the current WKEK epoch to `STALE` (see [`KeyVaultStore`]).
    fn mark_wkek_epoch_stale<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    >;

    /// Store a wrapped key envelope (see [`KeyVaultStore`]).
    fn put_wrapped_key_envelope<'a>(
        &'a self,
        envelope: &'a WrappedKeyEnvelope,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<()>> + Send + 'a>>;

    /// Fetch a wrapped key envelope (see [`KeyVaultStore`]).
    fn get_wrapped_key_envelope<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WrappedKeyEnvelope>> + Send + 'a>,
    >;

    /// Persist a strictly verified `WorkspaceAuthorityStatement`
    /// (see [`KeyVaultStore`]).
    fn put_authority_statement<'a>(
        &'a self,
        record: &'a AuthorityStatementRecord,
        expected_signer_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<AuthorityStatementRecord>>
                + Send
                + 'a,
        >,
    >;

    /// Fetch the latest authority statement (see [`KeyVaultStore`]).
    fn get_authority_statement<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<AuthorityStatementRecord>>
                + Send
                + 'a,
        >,
    >;

    /// Whether the workspace has a verified authority statement
    /// (see [`KeyVaultStore`]).
    fn has_verified_authority<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<bool>> + Send + 'a>>;

    /// Persist a strictly verified `WkekEpochCommitment`
    /// (see [`KeyVaultStore`]).
    fn put_wkek_epoch_commitment<'a>(
        &'a self,
        commitment: &'a WkekEpochCommitmentRecord,
        expected_signer_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<WkekEpochCommitmentRecord>>
                + Send
                + 'a,
        >,
    >;

    /// Fetch every persisted `WkekEpochCommitment` (see [`KeyVaultStore`]).
    fn get_wkek_epoch_commitments<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<Vec<WkekEpochCommitmentRecord>>>
                + Send
                + 'a,
        >,
    >;
}

/// Blanket object-safe adapter: every [`KeyVaultStore`] implementation is
/// usable as `Arc<dyn DynKeyVaultStore>`.
///
/// Each method boxes the trait's RPITIT future directly — no `async move`
/// block wrapping — so the returned future forwards the borrow of `&self`
/// with the exact lifetime the trait declares.
impl<T: KeyVaultStore + 'static> DynKeyVaultStore for T {
    fn put_resource<'a>(
        &'a self,
        resource: &'a OpaqueResource,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<OpaqueResource>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::put_resource(self, resource))
    }

    fn get_resource<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<OpaqueResource>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::get_resource(self, workspace_id, resource_id))
    }

    fn commit_blob_freshness<'a>(
        &'a self,
        input: &'a BlobFreshnessCommitmentInput,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<BlobFreshnessCommitment>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(KeyVaultStore::commit_blob_freshness(self, input))
    }

    fn create_wkek_epoch<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::create_wkek_epoch(self, workspace_id))
    }

    fn get_wkek_epoch<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::get_wkek_epoch(self, workspace_id))
    }

    fn rotate_wkek_epoch<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::rotate_wkek_epoch(self, workspace_id))
    }

    fn mark_wkek_epoch_stale<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::mark_wkek_epoch_stale(self, workspace_id))
    }

    fn put_wrapped_key_envelope<'a>(
        &'a self,
        envelope: &'a WrappedKeyEnvelope,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<()>> + Send + 'a>>
    {
        Box::pin(KeyVaultStore::put_wrapped_key_envelope(self, envelope))
    }

    fn get_wrapped_key_envelope<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WrappedKeyEnvelope>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::get_wrapped_key_envelope(
            self,
            workspace_id,
            epoch,
            device_id,
        ))
    }

    fn put_authority_statement<'a>(
        &'a self,
        record: &'a AuthorityStatementRecord,
        expected_signer_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<AuthorityStatementRecord>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(KeyVaultStore::put_authority_statement(
            self,
            record,
            expected_signer_pk,
        ))
    }

    fn get_authority_statement<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<AuthorityStatementRecord>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(KeyVaultStore::get_authority_statement(self, workspace_id))
    }

    fn has_verified_authority<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<bool>> + Send + 'a>>
    {
        Box::pin(KeyVaultStore::has_verified_authority(self, workspace_id))
    }

    fn put_wkek_epoch_commitment<'a>(
        &'a self,
        commitment: &'a WkekEpochCommitmentRecord,
        expected_signer_pk: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<WkekEpochCommitmentRecord>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(KeyVaultStore::put_wkek_epoch_commitment(
            self,
            commitment,
            expected_signer_pk,
        ))
    }

    fn get_wkek_epoch_commitments<'a>(
        &'a self,
        workspace_id: WorkspaceId,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<Vec<WkekEpochCommitmentRecord>>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(KeyVaultStore::get_wkek_epoch_commitments(
            self,
            workspace_id,
        ))
    }
}

/// Shared application state: the object-safe store plus validated config.
#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn DynKeyVaultStore>,
    bearer_token: Arc<zeroize::Zeroizing<String>>,
    authority_signer_pk: Arc<zeroize::Zeroizing<[u8; 32]>>,
}

impl AppState {
    /// Construct the shared state from a store and validated config.
    pub fn new(
        store: Arc<dyn DynKeyVaultStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        Ok(Self {
            store,
            bearer_token: Arc::new(config.bearer_token.clone()),
            authority_signer_pk: Arc::new(config.authority_signer_pk.clone()),
        })
    }

    /// The object-safe KeyVault store.
    #[must_use]
    pub fn store(&self) -> Arc<dyn DynKeyVaultStore> {
        Arc::clone(&self.store)
    }

    fn bearer_token(&self) -> &str {
        self.bearer_token.as_str()
    }

    fn authority_signer_pk(&self) -> &[u8; 32] {
        &self.authority_signer_pk
    }
}

/// Deterministic [`ErrorCode`] -> HTTP status mapping (zero SQL/leakage).
#[must_use]
pub const fn http_status(code: ErrorCode) -> StatusCode {
    match code {
        ErrorCode::CommitmentConflict
        | ErrorCode::BlobCommitmentRequired
        | ErrorCode::WkekEpochStale
        | ErrorCode::SignedAuthorityRequired
        | ErrorCode::Conflict
        | ErrorCode::SerializationFailure
        | ErrorCode::DeadlockDetected => StatusCode::CONFLICT,
        ErrorCode::ForeignKeyViolation | ErrorCode::InvalidInput => StatusCode::BAD_REQUEST,
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::Unauthorized => StatusCode::UNAUTHORIZED,
        ErrorCode::VerificationFailed => StatusCode::FORBIDDEN,
        ErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

/// Machine-readable JSON error body: `{ "error": "CODE" }` — never SQL text,
/// query parameters, key material, filenames, or paths.
#[derive(Serialize)]
pub struct ErrorBody {
    /// Stable machine-readable error code.
    pub error: &'static str,
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let status = http_status(self.code());
        (
            status,
            Json(ErrorBody {
                error: self.code().as_str(),
            }),
        )
            .into_response()
    }
}

/// Constant-time bearer-token comparison.
fn token_matches(expected: &str, provided: &str) -> bool {
    expected.as_bytes().ct_eq(provided.as_bytes()).into()
}

/// Extract and authenticate the single `Authorization: Bearer` header.
///
/// # Errors
///
/// - `401 UNAUTHORIZED` on missing, malformed, or duplicate headers.
/// - `403 FORBIDDEN` on a wrong token.
fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<(), ServerError> {
    let values: Vec<_> = headers
        .get_all(axum::http::header::AUTHORIZATION)
        .into_iter()
        .collect();
    if values.len() != 1 {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    let provided = values[0]
        .to_str()
        .map_err(|_| ServerError::new(ErrorCode::Unauthorized))?;
    let token = provided
        .strip_prefix("Bearer ")
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    if !token_matches(state.bearer_token(), token) {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }
    Ok(())
}

/// Validate a `{id}` path segment as a [`WorkspaceId`].
fn workspace_id(raw: &str) -> Result<WorkspaceId, ServerError> {
    WorkspaceId::new(raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))
}

/// Validate a `{res}` path segment as a [`ResourceId`].
fn resource_id(raw: &str) -> Result<ResourceId, ServerError> {
    ResourceId::new(raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))
}

/// Read at most [`MAX_BODY_BYTES`] from the request body; oversized payloads
/// fail closed with `400 INVALID_INPUT` (never echoed in the error body).
async fn read_bounded_body(mut body: axum::body::Body) -> Result<Vec<u8>, ServerError> {
    use http_body_util::BodyExt as _;
    let mut buf = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        if frame.is_trailers() {
            break;
        }
        let chunk = frame
            .into_data()
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        if buf
            .len()
            .checked_add(chunk.len())
            .is_none_or(|len| len > MAX_BODY_BYTES)
        {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Decode a bounded `text/plain` hex-encoded canonical statement body.
fn decode_hex_body(raw: &[u8]) -> Result<Vec<u8>, ServerError> {
    let text = std::str::from_utf8(raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    hex::decode(text.trim()).map_err(|_| ServerError::new(ErrorCode::InvalidInput))
}

/// `POST /v1/workspaces/{id}/authority` — persist a strictly verified
/// `WorkspaceAuthorityStatement` against the server-configured signer key.
async fn post_authority(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: axum::extract::Path<String>,
    body: axum::body::Body,
) -> Result<Json<AuthorityStatementResponse>, ServerError> {
    authenticate(&state, &headers)?;
    let workspace_id = workspace_id(&path.0)?;
    let raw = read_bounded_body(body).await?;
    let statement_bytes = decode_hex_body(&raw)?;
    // Verify EXCLUSIVELY against the server-configured authority signer pk
    // inside `put_authority_statement` (before any lock is acquired).
    let record = state
        .store()
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id,
                raw_bytes: statement_bytes,
            },
            state.authority_signer_pk(),
        )
        .await?;
    Ok(Json(AuthorityStatementResponse {
        workspace_id: record.workspace_id,
        raw_bytes_hex: hex::encode(record.raw_bytes),
    }))
}

/// `POST /v1/workspaces/{id}/wkek-commitment` — persist a strictly verified
/// `WkekEpochCommitment` bound to the current epoch.
async fn post_wkek_commitment(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: axum::extract::Path<String>,
    body: axum::body::Body,
) -> Result<Json<WkekEpochCommitmentResponse>, ServerError> {
    authenticate(&state, &headers)?;
    let workspace_id = workspace_id(&path.0)?;
    let raw = read_bounded_body(body).await?;
    let commitment_bytes = decode_hex_body(&raw)?;
    // Verify EXCLUSIVELY against the server-configured authority signer pk
    // inside `put_wkek_epoch_commitment` (before any lock is acquired).
    let record = state
        .store()
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id,
                raw_bytes: commitment_bytes,
            },
            state.authority_signer_pk(),
        )
        .await?;
    Ok(Json(WkekEpochCommitmentResponse {
        workspace_id: record.workspace_id,
        raw_bytes_hex: hex::encode(record.raw_bytes),
    }))
}

/// `POST /v1/workspaces/{id}/rotate-wkek` — rotate the workspace WKEK to
/// `WKEK(v+1)`.
async fn post_rotate_wkek(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: axum::extract::Path<String>,
) -> Result<Json<WkekEpochResponse>, ServerError> {
    authenticate(&state, &headers)?;
    let workspace_id = workspace_id(&path.0)?;
    let epoch = state.store().rotate_wkek_epoch(workspace_id).await?;
    Ok(Json(WkekEpochResponse {
        epoch: epoch.epoch,
        status: epoch.status,
    }))
}

/// `GET /v1/workspaces/{id}/roles` — fetch the latest verified authority
/// statement locking legacy unsigned role mutations.
async fn get_roles(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: axum::extract::Path<String>,
) -> Result<Json<AuthorityStatementResponse>, ServerError> {
    authenticate(&state, &headers)?;
    let workspace_id = workspace_id(&path.0)?;
    let record = state.store().get_authority_statement(workspace_id).await?;
    Ok(Json(AuthorityStatementResponse {
        workspace_id: record.workspace_id,
        raw_bytes_hex: hex::encode(record.raw_bytes),
    }))
}

/// `POST /v1/workspaces/{id}/resources/{res}/envelopes` — store a wrapped
/// key envelope for the current epoch.
#[derive(Deserialize)]
struct EnvelopeRequest {
    /// WKEK epoch the wrapped key belongs to.
    epoch: u64,
    /// Hex-encoded 32-byte device public key.
    device_id_hex: String,
    /// Hex-encoded canonical hybrid key-wrap envelope bytes.
    envelope_bytes_hex: String,
}

async fn post_envelope(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: axum::extract::Path<(String, String)>,
    body: axum::body::Body,
) -> Result<StatusCode, ServerError> {
    authenticate(&state, &headers)?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let _resource_id = resource_id(&resource_raw)?;
    let raw = read_bounded_body(body).await?;
    let request: EnvelopeRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    let device_id = hex::decode(request.device_id_hex.trim())
        .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    if device_id.len() != 32 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let mut device_key = [0u8; 32];
    device_key.copy_from_slice(&device_id);
    let envelope_bytes = hex::decode(request.envelope_bytes_hex.trim())
        .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    state
        .store()
        .put_wrapped_key_envelope(&WrappedKeyEnvelope {
            workspace_id,
            epoch: request.epoch,
            device_id: device_key,
            envelope_bytes,
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/workspaces/{id}/resources/{res}/commitment` — apply a
/// `BlobFreshnessCommitment` CAS.
#[derive(Deserialize)]
struct CommitmentRequest {
    /// Revision the client believes is current (CAS precondition).
    expected_revision: u64,
    /// Hex-encoded SHA-256 of the previous committed blob.
    prev_blob_sha256_hex: String,
    /// Hex-encoded SHA-256 of the newly committed blob.
    new_blob_sha256_hex: String,
}

async fn post_commitment(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: axum::extract::Path<(String, String)>,
    body: axum::body::Body,
) -> Result<Json<CommitmentResponse>, ServerError> {
    authenticate(&state, &headers)?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
    let raw = read_bounded_body(body).await?;
    let request: CommitmentRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    let prev = hex::decode(request.prev_blob_sha256_hex.trim())
        .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    if prev.len() != 32 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let mut prev_sha = [0u8; 32];
    prev_sha.copy_from_slice(&prev);
    let new = hex::decode(request.new_blob_sha256_hex.trim())
        .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    if new.len() != 32 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let mut new_sha = [0u8; 32];
    new_sha.copy_from_slice(&new);
    let commitment = state
        .store()
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            expected_revision: request.expected_revision,
            prev_blob_sha256: prev_sha,
            new_blob_sha256: new_sha,
        })
        .await?;
    Ok(Json(CommitmentResponse {
        workspace_id: commitment.workspace_id,
        resource_id: commitment.resource_id,
        revision: commitment.revision,
    }))
}

/// Response body for authority statement routes.
#[derive(Serialize)]
pub struct AuthorityStatementResponse {
    /// Workspace the statement governs.
    pub workspace_id: WorkspaceId,
    /// Hex-encoded canonical signed-statement bytes.
    pub raw_bytes_hex: String,
}

/// Response body for WKEK epoch commitment routes.
#[derive(Serialize)]
pub struct WkekEpochCommitmentResponse {
    /// Workspace the commitment governs.
    pub workspace_id: WorkspaceId,
    /// Hex-encoded canonical signed-statement bytes.
    pub raw_bytes_hex: String,
}

/// Response body for WKEK epoch routes.
#[derive(Serialize)]
pub struct WkekEpochResponse {
    /// Monotonic epoch number.
    pub epoch: u64,
    /// Lifecycle status of this epoch.
    pub status: crate::types::WkekEpochStatus,
}

/// Response body for blob freshness commitment routes.
#[derive(Serialize)]
pub struct CommitmentResponse {
    /// Workspace the commitment belongs to.
    pub workspace_id: WorkspaceId,
    /// Resource the commitment belongs to.
    pub resource_id: ResourceId,
    /// Committed revision (`expected_revision + 1` on success).
    pub revision: u64,
}

/// The canonical mounted route table: exactly the six
/// `docs/architecture/03` §3 KeyVault routes, shared by the live router and
/// the OpenAPI parity test.
///
/// Returns `(method, path)` pairs with Axum 0.8 `{id}`/`{res}` syntax.
#[must_use]
pub fn mounted_routes() -> Vec<(&'static str, &'static str)> {
    vec![
        ("POST", "/v1/workspaces/{id}/authority"),
        ("POST", "/v1/workspaces/{id}/wkek-commitment"),
        ("POST", "/v1/workspaces/{id}/rotate-wkek"),
        ("GET", "/v1/workspaces/{id}/roles"),
        ("POST", "/v1/workspaces/{id}/resources/{res}/envelopes"),
        ("POST", "/v1/workspaces/{id}/resources/{res}/commitment"),
    ]
}

/// Build the Axum router from the canonical [`mounted_routes`] table.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/v1/workspaces/{id}/authority", post(post_authority))
        .route(
            "/v1/workspaces/{id}/wkek-commitment",
            post(post_wkek_commitment),
        )
        .route("/v1/workspaces/{id}/rotate-wkek", post(post_rotate_wkek))
        .route("/v1/workspaces/{id}/roles", get(get_roles))
        .route(
            "/v1/workspaces/{id}/resources/{res}/envelopes",
            post(post_envelope),
        )
        .route(
            "/v1/workspaces/{id}/resources/{res}/commitment",
            post(post_commitment),
        )
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::{http_status, mounted_routes, token_matches};
    use crate::error::ErrorCode;
    use axum::http::StatusCode;

    #[test]
    fn error_codes_map_deterministically_to_http_statuses() {
        assert_eq!(
            http_status(ErrorCode::CommitmentConflict),
            StatusCode::CONFLICT
        );
        assert_eq!(
            http_status(ErrorCode::BlobCommitmentRequired),
            StatusCode::CONFLICT
        );
        assert_eq!(http_status(ErrorCode::WkekEpochStale), StatusCode::CONFLICT);
        assert_eq!(
            http_status(ErrorCode::SignedAuthorityRequired),
            StatusCode::CONFLICT
        );
        assert_eq!(http_status(ErrorCode::Conflict), StatusCode::CONFLICT);
        assert_eq!(
            http_status(ErrorCode::SerializationFailure),
            StatusCode::CONFLICT
        );
        assert_eq!(
            http_status(ErrorCode::DeadlockDetected),
            StatusCode::CONFLICT
        );
        assert_eq!(
            http_status(ErrorCode::ForeignKeyViolation),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            http_status(ErrorCode::InvalidInput),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(http_status(ErrorCode::NotFound), StatusCode::NOT_FOUND);
        assert_eq!(
            http_status(ErrorCode::Unauthorized),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http_status(ErrorCode::VerificationFailed),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            http_status(ErrorCode::Unavailable),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            http_status(ErrorCode::Internal),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mounted_routes_match_the_documented_key_vault_surface() {
        let routes = mounted_routes();
        assert_eq!(routes.len(), 6);
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/authority")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/wkek-commitment")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/rotate-wkek")));
        assert!(routes.contains(&("GET", "/v1/workspaces/{id}/roles")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/resources/{res}/envelopes")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/resources/{res}/commitment")));
    }

    #[test]
    fn token_comparison_is_exact() {
        assert!(token_matches("secret-token", "secret-token"));
        assert!(!token_matches("secret-token", "wrong-token"));
        assert!(!token_matches("secret-token", ""));
        assert!(!token_matches("", "x"));
    }
}
