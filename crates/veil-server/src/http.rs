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
//!   via fixed-width SHA-256 digest comparison (`subtle::ConstantTimeEq`),
//!   which removes both the length timing leak and the empty-token accept
//!   (401 on missing/malformed/duplicate headers, 403 on wrong token).
//! - Bearer authentication runs in an Axum middleware layer BEFORE any
//!   `Path`/body extractor, and `PathRejection` is mapped to a JSON
//!   `400 {"error":"INVALID_INPUT"}` body — never Axum's plaintext rejection.
//! - Ed25519 statements are verified EXCLUSIVELY against the
//!   server-configured [`crate::config::ServerConfig::authority_signer_pk`].

use std::sync::Arc;

use axum::extract::rejection::PathRejection;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put, MethodRouter};
use axum::{middleware, Json, Router};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use veil_core::{ResourceId, UserId, WorkspaceId};

use crate::config::ServerConfig;
use crate::error::{ErrorCode, ServerError};
use crate::store::{DynAccountIdentityStore, DynIdentityStore, KeyVaultStore};
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    OpaqueResource, WkekEpoch, WkekEpochCommitmentRecord, WkekEpochRotation, WrappedKeyEnvelope,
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

    /// Rotate the workspace WKEK to `WKEK(v+1)` with the mandatory
    /// [`WkekEpochRotation`] payload (see [`KeyVaultStore`]).
    fn rotate_wkek_epoch<'a>(
        &'a self,
        rotation: &'a WkekEpochRotation,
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

    /// Store a resource-scoped DEK envelope (see [`KeyVaultStore`]).
    fn put_wrapped_key_envelope<'a>(
        &'a self,
        envelope: &'a WrappedKeyEnvelope,
        resource_id: &'a ResourceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<()>> + Send + 'a>>;

    /// Fetch a resource-scoped DEK envelope (see [`KeyVaultStore`]).
    fn get_wrapped_key_envelope<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        epoch: u64,
        device_id: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WrappedKeyEnvelope>> + Send + 'a>,
    >;

    /// Fetch a workspace-scoped WKEK rotation envelope (see
    /// [`KeyVaultStore`]).
    fn get_wkek_envelope<'a>(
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

    /// Fetch persisted `BlobFreshnessCommitment` rows for a resource in bounded
    /// pages, ordered by ascending revision (see [`KeyVaultStore`]).
    fn get_blob_freshness_commitments<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        limit: u32,
        after_revision: Option<u64>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<Vec<BlobFreshnessCommitment>>>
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
        rotation: &'a WkekEpochRotation,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WkekEpoch>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::rotate_wkek_epoch(self, rotation))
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
        resource_id: &'a ResourceId,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = crate::error::Result<()>> + Send + 'a>>
    {
        Box::pin(KeyVaultStore::put_wrapped_key_envelope(
            self,
            envelope,
            resource_id,
        ))
    }

    fn get_wrapped_key_envelope<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        epoch: u64,
        device_id: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WrappedKeyEnvelope>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::get_wrapped_key_envelope(
            self,
            workspace_id,
            resource_id,
            epoch,
            device_id,
        ))
    }

    fn get_wkek_envelope<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        epoch: u64,
        device_id: &'a [u8; 32],
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = crate::error::Result<WrappedKeyEnvelope>> + Send + 'a>,
    > {
        Box::pin(KeyVaultStore::get_wkek_envelope(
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

    fn get_blob_freshness_commitments<'a>(
        &'a self,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        limit: u32,
        after_revision: Option<u64>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = crate::error::Result<Vec<BlobFreshnessCommitment>>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(KeyVaultStore::get_blob_freshness_commitments(
            self,
            workspace_id,
            resource_id,
            limit,
            after_revision,
        ))
    }
}

/// Shared application state: the object-safe store plus validated config.
///
/// `Debug` is implemented manually and renders `[REDACTED]` for the bearer
/// token and signer key so a `{state:?}` in logs can never leak secrets.
#[derive(Clone)]
pub struct AppState {
    store: Arc<dyn DynKeyVaultStore>,
    /// User-scoped TOFU identity root-key / roster authority (story #91).
    identity_store: Arc<dyn DynIdentityStore>,
    /// Account-scoped binding mirror for the account/session flow (story #94).
    account_identity_store: Arc<dyn DynAccountIdentityStore>,
    /// SHA-256 digest of the expected bearer token (fixed width — token
    /// comparison never leaks length or plaintext).
    token_digest: Arc<zeroize::Zeroizing<[u8; 32]>>,
    authority_signer_pk: Arc<zeroize::Zeroizing<[u8; 32]>>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted Debug: secret values are NEVER rendered.
        f.debug_struct("AppState")
            .field("token_digest", &"[REDACTED]")
            .field("authority_signer_pk", &"[REDACTED]")
            .finish()
    }
}

/// SHA-256 digest of a secret value — the fixed-width unit of comparison for
/// the bearer token (constant-time, length-independent).
fn sha256_digest(value: &str) -> zeroize::Zeroizing<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(value.as_bytes());
    zeroize::Zeroizing::new(hasher.finalize().into())
}

impl AppState {
    /// Construct the shared state from a store and config, re-validating the
    /// config invariants fail-closed: an empty/whitespace bearer token or an
    /// invalid/weak authority signer key is rejected even when the
    /// [`ServerConfig`] was constructed programmatically.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the bearer token is
    /// empty/whitespace-only or the signer key is not a valid, non-weak
    /// Ed25519 verifying key.
    pub fn new(
        store: Arc<dyn DynKeyVaultStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        Self::with_identity_store(
            store,
            Arc::new(crate::InMemoryIdentityStore::new()),
            Arc::new(crate::InMemoryAccountIdentityStore::new()),
            config,
        )
    }

    /// Construct the shared state with an explicit identity store, re-validating
    /// the config invariants fail-closed exactly like [`AppState::new`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the bearer token is
    /// empty/whitespace-only or the signer key is not a valid, non-weak
    /// Ed25519 verifying key.
    pub fn with_identity_store(
        store: Arc<dyn DynKeyVaultStore>,
        identity_store: Arc<dyn DynIdentityStore>,
        account_identity_store: Arc<dyn DynAccountIdentityStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        // Re-validate at the state seam so programmatic ServerConfig
        // construction cannot enable empty-token auth or a weak signer key.
        let bearer_token = crate::config::validate_secret(&config.bearer_token)?;
        let authority_signer_pk =
            crate::config::validate_signer_pk(&hex::encode(&config.authority_signer_pk))?;
        let token_digest = sha256_digest(&bearer_token);
        Ok(Self {
            store,
            identity_store,
            account_identity_store,
            token_digest: Arc::new(token_digest),
            authority_signer_pk: Arc::new(authority_signer_pk),
        })
    }

    /// The object-safe KeyVault store.
    #[must_use]
    pub fn store(&self) -> Arc<dyn DynKeyVaultStore> {
        Arc::clone(&self.store)
    }

    /// The object-safe user-scoped identity store (root keys + rosters).
    /// The object-safe identity store.
    #[must_use]
    pub fn identity_store(&self) -> Arc<dyn DynIdentityStore> {
        Arc::clone(&self.identity_store)
    }

    /// The object-safe account-scoped identity store (accounts/devices).
    #[must_use]
    pub fn account_identity_store(&self) -> Arc<dyn DynAccountIdentityStore> {
        Arc::clone(&self.account_identity_store)
    }

    fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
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

/// Constant-time bearer-token comparison over fixed-width 32-byte SHA-256
/// digests: the digest length is constant regardless of token length, so
/// neither length nor content leaks through timing. An empty expected token
/// (all-zero digest input is never produced by [`AppState::new`] because
/// construction rejects empty tokens) can never match a provided token here.
fn token_matches(expected_digest: &[u8; 32], provided: &str) -> bool {
    let provided_digest = sha256_digest(provided);
    expected_digest.ct_eq(provided_digest.as_slice()).into()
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
    if !token_matches(state.token_digest(), token) {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }
    Ok(())
}

/// Router-level bearer authentication middleware: runs BEFORE any
/// `Path`/body extractor so unauthenticated requests never reach path
/// parsing (no Axum plaintext `PathRejection` bodies for unauthenticated
/// clients, and no work done on unauthenticated input).
async fn require_bearer(
    State(state): State<AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Result<Response, ServerError> {
    authenticate(&state, request.headers())?;
    Ok(next.run(request).await)
}

/// Validate a `{id}` path segment as a [`WorkspaceId`].
fn workspace_id(raw: &str) -> Result<WorkspaceId, ServerError> {
    WorkspaceId::new(raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))
}

/// Validate a `{user}` path segment as a [`UserId`].
fn user_id(raw: &str) -> Result<UserId, ServerError> {
    UserId::new(raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))
}

/// Validate a `{res}` path segment as a [`ResourceId`].
fn resource_id(raw: &str) -> Result<ResourceId, ServerError> {
    ResourceId::new(raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))
}

impl From<PathRejection> for ServerError {
    /// Map Axum's `PathRejection` (including invalid-UTF-8 path segments like
    /// `%FF`) to a typed `400 INVALID_INPUT` server error so the response is
    /// always the JSON `{ "error": "INVALID_INPUT" }` body — never Axum's
    /// plaintext rejection body.
    fn from(_rejection: PathRejection) -> Self {
        ServerError::new(ErrorCode::InvalidInput)
    }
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
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
    body: axum::body::Body,
) -> Result<Json<AuthorityStatementResponse>, ServerError> {
    let path = path?;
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
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
    body: axum::body::Body,
) -> Result<Json<WkekEpochCommitmentResponse>, ServerError> {
    let path = path?;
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
/// `WKEK(v+1)`. Rotation REQUIRES a strict JSON body: the hex-encoded signed
/// `WkekEpochCommitment` plus a non-empty list of unique-device
/// `WKEK(v+1)` wrapped key envelopes. Empty/malformed bodies are rejected
/// with `400 INVALID_INPUT` before the store is touched; the store then
/// verifies the commitment (strict Ed25519) BEFORE any lock and commits the
/// epoch retirement, new epoch, commitment, and all envelopes atomically.
#[derive(Deserialize)]
struct RotateWkekRequest {
    /// Hex-encoded canonical signed `WkekEpochCommitment` bytes.
    commitment_hex: String,
    /// Non-empty list of unique-device `WKEK(v+1)` wrapped key envelopes.
    envelopes: Vec<RotateWkekEnvelopeRequest>,
}

/// One `WKEK(v+1)` wrapped key envelope inside a rotation payload.
#[derive(Deserialize)]
struct RotateWkekEnvelopeRequest {
    /// Target WKEK epoch (`current_epoch + 1`).
    epoch: u64,
    /// Hex-encoded 32-byte device public key.
    device_id_hex: String,
    /// Hex-encoded canonical hybrid key-wrap envelope bytes (non-empty).
    envelope_bytes_hex: String,
}

/// Decode the shared rotation envelope list: non-empty, every envelope bound to
/// a strictly positive epoch, a 32-byte device key, and non-empty envelope
/// bytes. Shared by `POST /v1/workspaces/{id}/rotate-wkek` (recovery path,
/// accepts `STALE` epochs) and `POST /v1/keys/rotate` (staleness-enforced).
fn parse_rotate_envelopes(
    workspace_id: &WorkspaceId,
    envelopes: &[RotateWkekEnvelopeRequest],
) -> Result<Vec<WrappedKeyEnvelope>, ServerError> {
    if envelopes.is_empty() {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let mut parsed = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        if envelope.epoch == 0 {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        let device_id = hex::decode(envelope.device_id_hex.trim())
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        if device_id.len() != 32 {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        let mut device_key = [0u8; 32];
        device_key.copy_from_slice(&device_id);
        let envelope_bytes = hex::decode(envelope.envelope_bytes_hex.trim())
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        if envelope_bytes.is_empty() {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        parsed.push(WrappedKeyEnvelope {
            workspace_id: workspace_id.clone(),
            epoch: envelope.epoch,
            device_id: device_key,
            envelope_bytes,
        });
    }
    Ok(parsed)
}

async fn post_rotate_wkek(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
    body: axum::body::Body,
) -> Result<Json<WkekEpochResponse>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let raw = read_bounded_body(body).await?;
    let request: RotateWkekRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    let commitment_raw_bytes = decode_hex_body(request.commitment_hex.as_bytes())?;
    let envelopes = parse_rotate_envelopes(&workspace_id, &request.envelopes)?;
    // Epoch binding, strict Ed25519 commitment verification, atomic epoch
    // retirement + activation, commitment persistence, and envelope inserts
    // all happen inside the store's single critical section.
    let epoch = state
        .store()
        .rotate_wkek_epoch(&WkekEpochRotation::new(
            workspace_id,
            commitment_raw_bytes,
            *state.authority_signer_pk(),
            envelopes,
        ))
        .await?;
    Ok(Json(WkekEpochResponse {
        epoch: epoch.epoch,
        status: epoch.status,
    }))
}

/// `GET /v1/workspaces/{id}/roles` — fetch the latest verified authority
/// statement locking legacy unsigned role mutations.
async fn get_roles(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<Json<AuthorityStatementResponse>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let record = state.store().get_authority_statement(workspace_id).await?;
    Ok(Json(AuthorityStatementResponse {
        workspace_id: record.workspace_id,
        raw_bytes_hex: hex::encode(record.raw_bytes),
    }))
}

/// `PUT /v1/workspaces/{id}/roles` — legacy unsigned role mutation surface.
/// Once a verified `WorkspaceAuthorityStatement` exists for the workspace,
/// unsigned role mutations are locked with `409 SIGNED_AUTHORITY_REQUIRED`
/// (fail closed). Before authority bootstrap the legacy mutation surface is
/// unavailable with `404 NOT_FOUND` — the full signed role store is a sibling
/// task, so this route never accepts an unsigned mutation.
async fn put_roles(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<StatusCode, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    if state.store().has_verified_authority(workspace_id).await? {
        return Err(crate::store::signed_authority_required());
    }
    Err(crate::store::not_found())
}

/// `POST /v1/workspaces/{id}/resources/{res}/envelopes` — store a wrapped
/// key envelope for the current epoch.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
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
    path: std::result::Result<axum::extract::Path<(String, String)>, PathRejection>,
    body: axum::body::Body,
) -> Result<StatusCode, ServerError> {
    let path = path?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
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
    // Fail closed on degenerate epochs and empty envelopes: epoch numbers are
    // strictly monotonic from 1, and an empty wrapped-key envelope is never a
    // valid canonical hybrid key-wrap output.
    if request.epoch == 0 || envelope_bytes.is_empty() {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    // L4 (WKEK epoch gate) and L5 (blob commitment ratchet) are enforced
    // atomically INSIDE the store's single critical section (strict L4 -> L5
    // order) — no handler-side pre-checks that race across .await points. An
    // absent epoch fails closed with the SAME typed 409 WKEK_EPOCH_STALE as a
    // STALE epoch; this route never leaks a 404 for an unbootstrapped
    // workspace.
    state
        .store()
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace_id.clone(),
                epoch: request.epoch,
                device_id: device_key,
                envelope_bytes,
            },
            &resource_id,
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/workspaces/{id}/resources/{res}/commitment` — apply a
/// `BlobFreshnessCommitment` CAS.
///
/// The request carries ONLY the CAS precondition (`expected_revision`) and the
/// exact canonical signed statement (`statement_hex`); every commitment field
/// (revision chaining, blob digests, key version, authority sequence, opaque
/// blob id) comes strictly from the strictly verified signed transcript.
/// Legacy unsigned JSON bodies (e.g. `prev_blob_sha256_hex`) are rejected
/// with `400 INVALID_INPUT`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitmentRequest {
    /// Revision the client believes is current (CAS precondition).
    expected_revision: u64,
    /// Hex-encoded canonical signed `BlobFreshnessCommitment` wire bytes.
    statement_hex: String,
}

async fn post_commitment(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<(String, String)>, PathRejection>,
    body: axum::body::Body,
) -> Result<Json<CommitmentResponse>, ServerError> {
    let path = path?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
    let raw = read_bounded_body(body).await?;
    let request: CommitmentRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    let statement_raw_bytes = decode_hex_body(request.statement_hex.as_bytes())?;
    let commitment = state
        .store()
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            expected_revision: request.expected_revision,
            statement_raw_bytes,
            expected_signer_pk: *state.authority_signer_pk(),
        })
        .await?;
    Ok(Json(CommitmentResponse {
        workspace_id: commitment.workspace_id,
        resource_id: commitment.resource_id,
        revision: commitment.revision,
        raw_bytes_hex: hex::encode(commitment.statement_raw_bytes),
        opaque_blob_id: commitment.opaque_blob_id,
        blob_sha256_hex: hex::encode(commitment.blob_sha256),
        prev_blob_sha256_hex: hex::encode(commitment.prev_blob_sha256),
        key_version: commitment.key_version,
        authority_seq: commitment.authority_seq,
    }))
}

/// `POST /v1/keys/rotate` — staleness-enforced WKEK rotation entry point.
///
/// Unlike the recovery route `POST /v1/workspaces/{id}/rotate-wkek` (which
/// accepts `STALE` epochs so a revoked device can recover), this route fails
/// closed: a workspace with no current epoch, or with a `STALE` epoch, is
/// rejected with `409 WKEK_EPOCH_STALE` before the store is touched.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeysRotateRequest {
    /// Workspace whose WKEK rotates to `WKEK(v+1)`.
    workspace_id: WorkspaceId,
    /// Hex-encoded canonical signed `WkekEpochCommitment` bytes.
    commitment_hex: String,
    /// Non-empty list of unique-device `WKEK(v+1)` wrapped key envelopes.
    envelopes: Vec<RotateWkekEnvelopeRequest>,
}

async fn post_keys_rotate(
    State(state): State<AppState>,
    body: axum::body::Body,
) -> Result<Json<WkekEpochResponse>, ServerError> {
    let raw = read_bounded_body(body).await?;
    let request: KeysRotateRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    let commitment_raw_bytes = decode_hex_body(request.commitment_hex.as_bytes())?;
    let envelopes = parse_rotate_envelopes(&request.workspace_id, &request.envelopes)?;
    // Fail closed on absent/stale epochs INSIDE the store's single atomic
    // critical section via `RotationPolicy::RequireActive` — never by a
    // handler-side pre-check that races with mark_wkek_epoch_stale across
    // .await points. An ABSENT epoch maps to the SAME typed 409
    // WKEK_EPOCH_STALE as a STALE epoch — this route never leaks a 404 for
    // an unbootstrapped workspace.
    let epoch = state
        .store()
        .rotate_wkek_epoch(
            &WkekEpochRotation::new(
                request.workspace_id,
                commitment_raw_bytes,
                *state.authority_signer_pk(),
                envelopes,
            )
            .with_policy(crate::types::RotationPolicy::RequireActive),
        )
        .await?;
    Ok(Json(WkekEpochResponse {
        epoch: epoch.epoch,
        status: epoch.status,
    }))
}

/// `POST /v1/workspaces/{id}/wkek-epoch` — bootstrap the initial WKEK epoch
/// (`epoch = 1`, `ACTIVE`) for a workspace.
async fn post_wkek_epoch(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<(StatusCode, Json<WkekEpochResponse>), ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let epoch = state.store().create_wkek_epoch(workspace_id).await?;
    Ok((
        StatusCode::CREATED,
        Json(WkekEpochResponse {
            epoch: epoch.epoch,
            status: epoch.status,
        }),
    ))
}

/// `GET /v1/workspaces/{id}/wkek-epoch` — fetch the current WKEK epoch.
async fn get_wkek_epoch(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<Json<WkekEpochResponse>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let epoch = state.store().get_wkek_epoch(workspace_id).await?;
    Ok(Json(WkekEpochResponse {
        epoch: epoch.epoch,
        status: epoch.status,
    }))
}

/// `POST /v1/workspaces/{id}/wkek-epoch/stale` — flip the current WKEK epoch
/// to `STALE` (device revocation / verified-survivor change). Idempotent.
async fn post_wkek_epoch_stale(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<Json<WkekEpochResponse>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let epoch = state.store().mark_wkek_epoch_stale(workspace_id).await?;
    Ok(Json(WkekEpochResponse {
        epoch: epoch.epoch,
        status: epoch.status,
    }))
}

/// `GET /v1/workspaces/{id}/wkek-commitment` — list the persisted, strictly
/// verified `WkekEpochCommitment` rows for a workspace.
async fn get_wkek_commitments(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<Json<Vec<WkekEpochCommitmentResponse>>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let commitments = state
        .store()
        .get_wkek_epoch_commitments(workspace_id)
        .await?;
    Ok(Json(
        commitments
            .into_iter()
            .map(|record| WkekEpochCommitmentResponse {
                workspace_id: record.workspace_id,
                raw_bytes_hex: hex::encode(record.raw_bytes),
            })
            .collect(),
    ))
}

/// `PUT /v1/workspaces/{id}/resources/{res}` — register or refresh an opaque
/// resource row.
///
/// Fails closed with `409 WKEK_EPOCH_STALE` when the workspace has no current
/// epoch or the epoch is `STALE`, and with `409 BLOB_COMMITMENT_REQUIRED`
/// once the resource row already exists (the store's one-way ratchet admits
/// each opaque resource row exactly once — only `commit_blob_freshness` may
/// advance it). The FIRST registration of a resource returns `201 CREATED`;
/// every subsequent `PUT` of the same resource returns `409`.
async fn put_resource_route(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<(String, String)>, PathRejection>,
) -> Result<(StatusCode, Json<ResourceResponse>), ServerError> {
    let path = path?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
    // L4 (WKEK epoch gate) and L5 (one-way commitment ratchet) are enforced
    // atomically INSIDE the store's single critical section — no handler-side
    // pre-checks that race across .await points. An absent epoch fails closed
    // with the SAME typed 409 WKEK_EPOCH_STALE as a STALE epoch; this route
    // never leaks a 404 for an unbootstrapped workspace.
    let resource = state
        .store()
        .put_resource(&OpaqueResource {
            workspace_id,
            resource_id,
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ResourceResponse {
            workspace_id: resource.workspace_id,
            resource_id: resource.resource_id,
            revision: resource.revision,
            head_blob_sha256_hex: resource
                .head_blob_sha256
                .map(hex::encode)
                .unwrap_or_default(),
        }),
    ))
}

/// `GET /v1/workspaces/{id}/resources/{res}` — fetch an opaque resource row.
async fn get_resource_route(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<(String, String)>, PathRejection>,
) -> Result<Json<ResourceResponse>, ServerError> {
    let path = path?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
    let resource = state
        .store()
        .get_resource(workspace_id, resource_id)
        .await?;
    Ok(Json(ResourceResponse {
        workspace_id: resource.workspace_id,
        resource_id: resource.resource_id,
        revision: resource.revision,
        head_blob_sha256_hex: resource
            .head_blob_sha256
            .map(hex::encode)
            .unwrap_or_default(),
    }))
}

/// `GET /v1/workspaces/{id}/resources/{res}/envelopes/{epoch}/{device_id}` —
/// fetch one wrapped key envelope by epoch and 32-byte device key.
async fn get_envelope(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<(String, String, String, String)>, PathRejection>,
) -> Result<Json<EnvelopeResponse>, ServerError> {
    let path = path?;
    let (workspace_raw, resource_raw, epoch_raw, device_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
    let epoch: u64 = epoch_raw
        .parse()
        .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    if epoch == 0 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let device_id =
        hex::decode(device_raw.trim()).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    if device_id.len() != 32 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let mut device_key = [0u8; 32];
    device_key.copy_from_slice(&device_id);
    // The envelope is addressed by the exact (workspace, resource, epoch,
    // device) tuple: the store reads ONLY the resource-scoped DEK envelope
    // namespace and fails closed with 404 NOT_FOUND when the resource or
    // envelope is missing. Workspace WKEK rotation envelopes live in a
    // separate namespace and are never returned here.
    let envelope = state
        .store()
        .get_wrapped_key_envelope(workspace_id, resource_id, epoch, &device_key)
        .await?;
    Ok(Json(EnvelopeResponse {
        workspace_id: envelope.workspace_id,
        epoch: envelope.epoch,
        device_id_hex: hex::encode(envelope.device_id),
        envelope_bytes_hex: hex::encode(envelope.envelope_bytes),
    }))
}

/// `GET /v1/workspaces/{id}/resources/{res}/commitment` — list the persisted
/// `BlobFreshnessCommitment` chain for one resource.
async fn get_commitments(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<(String, String)>, PathRejection>,
    uri: axum::http::Uri,
) -> Result<Json<Vec<CommitmentResponse>>, ServerError> {
    let path = path?;
    let (workspace_raw, resource_raw) = path.0;
    let workspace_id = workspace_id(&workspace_raw)?;
    let resource_id = resource_id(&resource_raw)?;
    let (limit, after_revision) = parse_commitment_page_query(uri.query())?;
    let commitments = state
        .store()
        .get_blob_freshness_commitments(workspace_id, resource_id, limit, after_revision)
        .await?;
    Ok(Json(
        commitments
            .into_iter()
            .map(|commitment| CommitmentResponse {
                workspace_id: commitment.workspace_id,
                resource_id: commitment.resource_id,
                revision: commitment.revision,
                raw_bytes_hex: hex::encode(commitment.statement_raw_bytes),
                opaque_blob_id: commitment.opaque_blob_id,
                blob_sha256_hex: hex::encode(commitment.blob_sha256),
                prev_blob_sha256_hex: hex::encode(commitment.prev_blob_sha256),
                key_version: commitment.key_version,
                authority_seq: commitment.authority_seq,
            })
            .collect(),
    ))
}

/// Strictly parse the optional bounded-pagination query string of the
/// commitment listing route.
///
/// Only `limit` and `after_revision` are accepted, each at most once, with a
/// non-empty value consisting purely of ASCII digits (no leading `+`, no
/// sign, no whitespace). `after_revision` must additionally be `>= 1`;
/// `limit` must be `>= 1` and `<= [crate::store::MAX_COMMITMENT_PAGE_LIMIT]`.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] (mapped to HTTP 400) for any
/// malformed, duplicate, unknown, empty, zero, negative, or out-of-range
/// value — before any store call is performed.
fn parse_commitment_page_query(query: Option<&str>) -> crate::error::Result<(u32, Option<u64>)> {
    let mut limit: Option<u32> = None;
    let mut after_revision: Option<u64> = None;
    if let Some(query) = query {
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
            };
            match key {
                "limit" => {
                    if limit.is_some() {
                        return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
                    }
                    limit = Some(parse_positive_u32(value)?);
                }
                "after_revision" => {
                    if after_revision.is_some() {
                        return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
                    }
                    let parsed = parse_positive_u64(value)?;
                    if parsed == 0 {
                        return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
                    }
                    after_revision = Some(parsed);
                }
                _ => {
                    return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
                }
            }
        }
    }
    let Some(limit) = limit else {
        return Ok((crate::store::DEFAULT_COMMITMENT_PAGE_LIMIT, after_revision));
    };
    crate::store::validate_commitment_page(limit, after_revision)?;
    Ok((limit, after_revision))
}

/// Parse a strictly non-empty string of ASCII digits into a `u32`.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] on empty, non-digit, sign-prefixed,
/// or out-of-range values.
fn parse_positive_u32(value: &str) -> crate::error::Result<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
    }
    value
        .parse::<u32>()
        .map_err(|_| crate::error::ServerError::new(ErrorCode::InvalidInput))
}

/// Parse a strictly non-empty string of ASCII digits into a `u64`.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] on empty, non-digit, sign-prefixed,
/// or out-of-range values.
fn parse_positive_u64(value: &str) -> crate::error::Result<u64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(crate::error::ServerError::new(ErrorCode::InvalidInput));
    }
    value
        .parse::<u64>()
        .map_err(|_| crate::error::ServerError::new(ErrorCode::InvalidInput))
}

/// Response body for opaque resource routes.
#[derive(Serialize)]
pub struct ResourceResponse {
    /// Workspace the resource belongs to.
    pub workspace_id: WorkspaceId,
    /// Opaque resource identifier.
    pub resource_id: ResourceId,
    /// Current committed revision.
    pub revision: u64,
    /// Hex-encoded SHA-256 of the current committed blob (empty before the
    /// first `BlobFreshnessCommitment` lands).
    pub head_blob_sha256_hex: String,
}

/// Response body for wrapped key envelope routes.
#[derive(Serialize)]
pub struct EnvelopeResponse {
    /// Workspace the envelope belongs to.
    pub workspace_id: WorkspaceId,
    /// WKEK epoch the wrapped key belongs to.
    pub epoch: u64,
    /// Hex-encoded 32-byte device public key.
    pub device_id_hex: String,
    /// Hex-encoded canonical hybrid key-wrap envelope bytes.
    pub envelope_bytes_hex: String,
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
    /// Hex-encoded canonical signed-statement bytes.
    pub raw_bytes_hex: String,
    /// Opaque storage blob identifier from the signed transcript.
    pub opaque_blob_id: String,
    /// Hex-encoded SHA-256 digest of the committed blob (64 lowercase hex
    /// characters).
    pub blob_sha256_hex: String,
    /// Hex-encoded SHA-256 digest of the previous committed blob (64
    /// lowercase hex characters; zero-filled before revision 1).
    pub prev_blob_sha256_hex: String,
    /// WKEK key version the commitment is bound to.
    pub key_version: u64,
    /// Authority sequence of the signing statement.
    pub authority_seq: u64,
}

/// `POST /v1/identity/root` — pin a user identity root key (`RSK_u`) TOFU
/// immutably for one `(user_id, root_generation)` tuple. Identical re-pins are
/// idempotent; a conflicting root key for the same tuple is rejected with
/// `409 CONFLICT`. Malformed inputs return `400 INVALID_INPUT`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRootRequest {
    /// Identifier of the root key owner.
    user_id: UserId,
    /// Monotonic root key generation (>= 1).
    root_generation: u64,
    /// Hex-encoded 32-byte Ed25519 identity root public key.
    root_pk_hex: String,
}

/// `POST /v1/identity/roster` request body.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityRosterRequest {
    /// Identifier of the roster owner.
    user_id: UserId,
    /// Root key generation the statement is bound to (>= 1).
    root_generation: u64,
    /// Hex-encoded canonical signed `DeviceRosterStatement` bytes.
    raw_bytes_hex: String,
}

/// Response body for identity root pinning.
#[derive(Serialize)]
pub struct IdentityRootResponse {
    /// Identifier of the root key owner.
    pub user_id: UserId,
    /// Monotonic root key generation.
    pub root_generation: u64,
    /// Hex-encoded 32-byte identity root public key.
    pub root_pk_hex: String,
}

/// Response body for signed device roster persistence.
#[derive(Serialize)]
pub struct DeviceRosterResponse {
    /// Identifier of the roster owner.
    pub user_id: UserId,
    /// Root key generation the roster was signed under.
    pub root_generation: u64,
    /// Strictly monotonic roster sequence number.
    pub roster_seq: u64,
    /// Hex-encoded canonical signed-statement bytes.
    pub raw_bytes_hex: String,
}

/// Decode a hex-encoded 32-byte identity root public key. Shares the exact
/// trim + hex-decode semantics of [`decode_hex_body`] so both identity
/// endpoints reject identical malformed shapes with `400 INVALID_INPUT`.
fn decode_root_pk(hex_str: &str) -> Result<[u8; 32], ServerError> {
    let decoded = decode_hex_body(hex_str.as_bytes())?;
    if decoded.len() != 32 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let mut root_pk = [0u8; 32];
    root_pk.copy_from_slice(&decoded);
    Ok(root_pk)
}

/// `POST /v1/identity/root` handler.
async fn post_identity_root(
    State(state): State<AppState>,
    body: axum::body::Body,
) -> Result<(StatusCode, Json<IdentityRootResponse>), ServerError> {
    let raw = read_bounded_body(body).await?;
    let request: IdentityRootRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    let root_pk = decode_root_pk(&request.root_pk_hex)?;
    crate::store::validate_root_pk(&root_pk)?;
    crate::store::i64_bound(request.root_generation)?;
    if request.root_generation < 1 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    // Strict validation runs inside the store BEFORE any lock is acquired;
    // TOFU immutability is enforced by the store backend.
    let record = state
        .identity_store()
        .pin_identity_root(&request.user_id, request.root_generation, &root_pk)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(IdentityRootResponse {
            user_id: record.user_id,
            root_generation: record.root_generation,
            root_pk_hex: hex::encode(record.root_pk),
        }),
    ))
}

/// `POST /v1/identity/roster` handler: pre-lock root lookup (`404` when
/// unpinned) followed by strict Ed25519 verification strictly before any lock
/// is acquired inside the store.
async fn post_identity_roster(
    State(state): State<AppState>,
    body: axum::body::Body,
) -> Result<(StatusCode, Json<DeviceRosterResponse>), ServerError> {
    let raw = read_bounded_body(body).await?;
    let request: IdentityRosterRequest =
        serde_json::from_slice(&raw).map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    // `user_id` is a typed `UserId` validated by serde (identical shape to
    // `IdentityRootRequest`); no extra string re-validation needed.
    let user_id = request.user_id;
    // Upfront generation validation mirrors `post_identity_root`: reject
    // `root_generation < 1` and i64-overflowing generations with 400
    // INVALID_INPUT before any lookup or verification runs.
    crate::store::i64_bound(request.root_generation)?;
    if request.root_generation < 1 {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let statement_bytes = decode_hex_body(request.raw_bytes_hex.as_bytes())?;
    // Pre-lock root lookup: an unpinned user fails closed with 404 before any
    // statement bytes are verified or persisted.
    let pinned = state
        .identity_store()
        .get_identity_root(&user_id, request.root_generation)
        .await?;
    // Defense-in-depth: the store keys by the statement's own generation, so a
    // mismatch between the requested and resolved generation can never occur;
    // fail closed anyway so the handler contract is self-enforcing.
    if pinned.root_generation != request.root_generation {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    crate::store::validate_root_pk(&pinned.root_pk)?;
    // Strict Ed25519 verification runs strictly BEFORE any lock is acquired
    // (inside the store); failed verification returns 403 VERIFICATION_FAILED.
    let record = state
        .identity_store()
        .put_device_roster(&user_id, &statement_bytes, &pinned.root_pk)
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(DeviceRosterResponse {
            user_id: record.user_id,
            root_generation: record.root_generation,
            roster_seq: record.roster_seq,
            raw_bytes_hex: hex::encode(record.statement_raw_bytes),
        }),
    ))
}

/// `GET /v1/identity/roster/{user}` handler: latest persisted, strictly
/// verified signed roster (`404 NOT_FOUND` when unknown).
async fn get_identity_roster(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
) -> Result<Json<DeviceRosterResponse>, ServerError> {
    let path = path?;
    let user_id = user_id(&path.0)?;
    let record = state
        .identity_store()
        .get_latest_device_roster(&user_id)
        .await?;
    Ok(Json(DeviceRosterResponse {
        user_id: record.user_id,
        root_generation: record.root_generation,
        roster_seq: record.roster_seq,
        raw_bytes_hex: hex::encode(record.statement_raw_bytes),
    }))
}

/// The canonical route-registration table: exactly the documented
/// `docs/architecture/03` §3 KeyVault routes. This single table is consumed
/// by BOTH [`build_router`] (live Axum router) and [`mounted_routes`]
/// (OpenAPI parity test), so the two can never drift.
///
/// Paths use Axum 0.8 `{id}`/`{res}` syntax.
type RouteFactory = fn(AppState) -> MethodRouter<()>;

const ROUTE_TABLE: &[(&str, &str, RouteFactory)] = &[
    ("POST", "/v1/keys/rotate", |state: AppState| {
        post(post_keys_rotate).with_state(state)
    }),
    (
        "POST",
        "/v1/workspaces/{id}/authority",
        |state: AppState| post(post_authority).with_state(state),
    ),
    (
        "POST",
        "/v1/workspaces/{id}/wkek-commitment",
        |state: AppState| post(post_wkek_commitment).with_state(state),
    ),
    (
        "GET",
        "/v1/workspaces/{id}/wkek-commitment",
        |state: AppState| get(get_wkek_commitments).with_state(state),
    ),
    (
        "POST",
        "/v1/workspaces/{id}/rotate-wkek",
        |state: AppState| post(post_rotate_wkek).with_state(state),
    ),
    (
        "POST",
        "/v1/workspaces/{id}/wkek-epoch",
        |state: AppState| post(post_wkek_epoch).with_state(state),
    ),
    (
        "GET",
        "/v1/workspaces/{id}/wkek-epoch",
        |state: AppState| get(get_wkek_epoch).with_state(state),
    ),
    (
        "POST",
        "/v1/workspaces/{id}/wkek-epoch/stale",
        |state: AppState| post(post_wkek_epoch_stale).with_state(state),
    ),
    ("GET", "/v1/workspaces/{id}/roles", |state: AppState| {
        get(get_roles).with_state(state)
    }),
    ("PUT", "/v1/workspaces/{id}/roles", |state: AppState| {
        put(put_roles).with_state(state)
    }),
    (
        "PUT",
        "/v1/workspaces/{id}/resources/{res}",
        |state: AppState| put(put_resource_route).with_state(state),
    ),
    (
        "GET",
        "/v1/workspaces/{id}/resources/{res}",
        |state: AppState| get(get_resource_route).with_state(state),
    ),
    (
        "POST",
        "/v1/workspaces/{id}/resources/{res}/envelopes",
        |state: AppState| post(post_envelope).with_state(state),
    ),
    (
        "GET",
        "/v1/workspaces/{id}/resources/{res}/envelopes/{epoch}/{device_id}",
        |state: AppState| get(get_envelope).with_state(state),
    ),
    (
        "POST",
        "/v1/workspaces/{id}/resources/{res}/commitment",
        |state: AppState| post(post_commitment).with_state(state),
    ),
    (
        "GET",
        "/v1/workspaces/{id}/resources/{res}/commitment",
        |state: AppState| get(get_commitments).with_state(state),
    ),
    ("POST", "/v1/identity/root", |state: AppState| {
        post(post_identity_root).with_state(state)
    }),
    ("POST", "/v1/identity/roster", |state: AppState| {
        post(post_identity_roster).with_state(state)
    }),
    ("GET", "/v1/identity/roster/{user}", |state: AppState| {
        get(get_identity_roster).with_state(state)
    }),
];

/// The canonical mounted route table: exactly the documented
/// `docs/architecture/03` §3 KeyVault routes, derived from the SAME
/// registration table ([`ROUTE_TABLE`]) that mounts the live router.
///
/// Returns `(method, path)` pairs with Axum 0.8 `{id}`/`{res}` syntax.
#[must_use]
pub fn mounted_routes() -> Vec<(&'static str, &'static str)> {
    ROUTE_TABLE
        .iter()
        .map(|(method, path, _)| (*method, *path))
        .collect()
}

/// Build the Axum router from the canonical [`ROUTE_TABLE`].
///
/// Bearer authentication runs as a router-level middleware layer BEFORE any
/// `Path`/body extractor, so unauthenticated requests are rejected with a
/// JSON `401` before path parsing can emit Axum's plaintext rejections.
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new();
    for (_, path, route) in ROUTE_TABLE {
        router = router.route(path, route(state.clone()));
    }
    router.layer(middleware::from_fn_with_state(state, require_bearer))
}

#[cfg(test)]
mod tests {
    use super::{http_status, mounted_routes, sha256_digest, token_matches, AppState};
    use crate::error::ErrorCode;
    use crate::http::DynKeyVaultStore;
    use axum::http::StatusCode;
    use std::sync::Arc;
    use zeroize::Zeroizing;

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
        assert_eq!(routes.len(), 19);
        assert!(routes.contains(&("POST", "/v1/keys/rotate")));
        assert!(routes.contains(&("POST", "/v1/identity/root")));
        assert!(routes.contains(&("POST", "/v1/identity/roster")));
        assert!(routes.contains(&("GET", "/v1/identity/roster/{user}")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/authority")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/wkek-commitment")));
        assert!(routes.contains(&("GET", "/v1/workspaces/{id}/wkek-commitment")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/rotate-wkek")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/wkek-epoch")));
        assert!(routes.contains(&("GET", "/v1/workspaces/{id}/wkek-epoch")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/wkek-epoch/stale")));
        assert!(routes.contains(&("GET", "/v1/workspaces/{id}/roles")));
        assert!(routes.contains(&("PUT", "/v1/workspaces/{id}/roles")));
        assert!(routes.contains(&("PUT", "/v1/workspaces/{id}/resources/{res}")));
        assert!(routes.contains(&("GET", "/v1/workspaces/{id}/resources/{res}")));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/resources/{res}/envelopes")));
        assert!(routes.contains(&(
            "GET",
            "/v1/workspaces/{id}/resources/{res}/envelopes/{epoch}/{device_id}"
        )));
        assert!(routes.contains(&("POST", "/v1/workspaces/{id}/resources/{res}/commitment")));
        assert!(routes.contains(&("GET", "/v1/workspaces/{id}/resources/{res}/commitment")));
    }

    #[test]
    fn token_comparison_is_exact() {
        let expected = sha256_digest("secret-token");
        assert!(token_matches(&expected, "secret-token"));
        assert!(!token_matches(&expected, "wrong-token"));
        assert!(!token_matches(&expected, ""));
        // Empty expected token can never match: AppState::new rejects empty
        // tokens at construction, and an all-zero digest never equals the
        // SHA-256 of any provided value.
        assert!(!token_matches(&[0u8; 32], "x"));
        assert!(!token_matches(&[0u8; 32], ""));
    }

    #[test]
    fn app_state_rejects_empty_bearer_token() {
        let store = Arc::new(crate::InMemoryKeyVaultStore::new());
        let mut config = crate::ServerConfig {
            database_url: None,
            bearer_token: Zeroizing::new(String::new()),
            authority_signer_pk: Zeroizing::new([0x11u8; 32]),
            allow_in_memory: true,
            bind_addr: "127.0.0.1:0".to_owned(),
        };
        check_state_rejected(store.clone(), &config);
        config.bearer_token = Zeroizing::new("   ".to_owned());
        check_state_rejected(store, &config);
    }

    #[test]
    fn app_state_rejects_invalid_signer_pk() {
        let store = Arc::new(crate::InMemoryKeyVaultStore::new());
        // Identity/small-order torsion point must be rejected even when the
        // config is constructed programmatically.
        let mut weak = [0u8; 32];
        weak[0] = 0x01;
        let config = crate::ServerConfig {
            database_url: None,
            bearer_token: Zeroizing::new("token".to_owned()),
            authority_signer_pk: Zeroizing::new(weak),
            allow_in_memory: true,
            bind_addr: "127.0.0.1:0".to_owned(),
        };
        check_state_rejected(store, &config);
    }

    #[test]
    fn app_state_debug_is_redacted() -> Result<(), crate::error::ServerError> {
        let store = Arc::new(crate::InMemoryKeyVaultStore::new());
        let config = crate::ServerConfig {
            database_url: Some(Zeroizing::new("postgres://secret-db".to_owned())),
            bearer_token: Zeroizing::new("super-secret-token".to_owned()),
            authority_signer_pk: Zeroizing::new([0x11u8; 32]),
            allow_in_memory: true,
            bind_addr: "127.0.0.1:0".to_owned(),
        };
        // Fail closed: the redaction check can never be silently skipped.
        let state = AppState::new(store, &config)?;
        let rendered = format!("{state:?}");
        for secret in ["super-secret-token", "postgres://secret-db"] {
            assert!(
                !rendered.contains(secret),
                "AppState Debug leaked {secret:?}: {rendered}"
            );
        }
        let rendered = format!("{config:?}");
        for secret in ["super-secret-token", "postgres://secret-db"] {
            assert!(
                !rendered.contains(secret),
                "ServerConfig Debug leaked {secret:?}: {rendered}"
            );
        }
        Ok(())
    }

    fn check_state_rejected(store: Arc<dyn DynKeyVaultStore>, config: &crate::ServerConfig) {
        assert!(
            AppState::new(store, config).is_err(),
            "AppState::new accepted an invalid config"
        );
    }
}
