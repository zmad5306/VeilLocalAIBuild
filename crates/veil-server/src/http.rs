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
//! - Ed25519 statements are verified per-role strictly before any write lock
//!   or DB transaction (`docs/architecture/02-cryptography-and-key-lifecycle.md`
//!   §5.2): `WorkspaceAuthorityStatement` against the workspace Owner's pinned
//!   root key (`RSK_u`), `WkekEpochCommitment` / rotation routes against an
//!   active `Owner|Admin` rotator device key (`DPK_d`), and
//!   `BlobFreshnessCommitment` against the active write-capable writer device
//!   key (`DPK_d`) named in the signed transcript.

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

use crate::auth::{client_ip_from_extensions, Argon2idHasher, AuthConfig, AuthRateLimiter};
use crate::config::ServerConfig;
use crate::error::{ErrorCode, ServerError};
use crate::store::{
    DynAccountIdentityStore, DynDpopNonceStore, DynIdentityStore, DynSessionStore, DynTotpStore,
    KeyVaultStore,
};
use crate::types::{
    AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    OpaqueResource, SessionTokenHash, WkekEpoch, WkekEpochCommitmentRecord, WkekEpochRotation,
    WrappedKeyEnvelope,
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
/// token digest so a `{state:?}` in logs can never leak secrets.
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
    /// Auth session store (story #76).
    session_store: Arc<dyn DynSessionStore>,
    /// TOTP MFA store (story #76).
    totp_store: Arc<dyn DynTotpStore>,
    /// DPoP nonce replay store (story #76).
    dpop_nonce_store: Arc<dyn DynDpopNonceStore>,
    /// Auth rate limiter (bounded TTL + LRU).
    auth_rate_limiter: Arc<AuthRateLimiter>,
    /// Bounded-concurrency Argon2id hasher.
    argon2_hasher: Arc<Argon2idHasher>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redacted Debug: secret values are NEVER rendered.
        f.debug_struct("AppState")
            .field("token_digest", &"[REDACTED]")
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
    /// config invariants fail-closed: an empty/whitespace bearer token is
    /// rejected even when the [`ServerConfig`] was constructed
    /// programmatically.
    ///
    /// Per-role statement verification keys are resolved from the
    /// [`DynIdentityStore`] and the verified `WorkspaceAuthorityStatement`
    /// inside the HTTP handlers — no process-global signer key exists.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the bearer token is
    /// empty/whitespace-only.
    pub fn new(
        store: Arc<dyn DynKeyVaultStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        Self::with_stores(store, Arc::new(crate::InMemoryIdentityStore::new()), config)
    }

    /// Construct the shared state from explicit KeyVault and user-identity
    /// stores (wiring paired in-memory account/session/TOTP/DPoP stores),
    /// re-validating the config invariants fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the bearer token is
    /// empty/whitespace-only.
    pub fn with_stores(
        store: Arc<dyn DynKeyVaultStore>,
        identity_store: Arc<dyn DynIdentityStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        let (account_identity_store, session_store) = crate::in_memory_identity_session_pair();
        let totp_store =
            crate::InMemoryTotpStore::new_with_state(Arc::clone(account_identity_store.state()));
        Self::with_auth_stores(
            store,
            identity_store,
            Arc::new(account_identity_store),
            Arc::new(session_store),
            Arc::new(totp_store),
            Arc::new(crate::InMemoryDpopNonceStore::new()),
            config,
        )
    }

    /// Construct the shared state with an explicit identity store, re-validating
    /// the config invariants fail-closed exactly like [`AppState::new`].
    ///
    /// The auth stores (session, TOTP, DPoP nonce) are created here WITHOUT a
    /// shared backing state, so this constructor is only suitable for tests and
    /// single-process dev harnesses; production entry points wire shared stores
    /// through [`AppState::with_auth_stores`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the bearer token is
    /// empty/whitespace-only.
    #[cfg(test)]
    pub fn with_identity_store(
        store: Arc<dyn DynKeyVaultStore>,
        identity_store: Arc<dyn DynIdentityStore>,
        account_identity_store: Arc<dyn DynAccountIdentityStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        Self::with_auth_stores(
            store,
            identity_store,
            account_identity_store,
            Arc::new(crate::InMemorySessionStore::new()),
            Arc::new(crate::InMemoryTotpStore::new()),
            Arc::new(crate::InMemoryDpopNonceStore::new()),
            config,
        )
    }

    /// Construct the shared state with explicit auth stores (session, TOTP,
    /// DPoP nonce), re-validating the config invariants fail-closed exactly
    /// like [`AppState::new`].
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the bearer token is
    /// empty/whitespace-only.
    #[allow(clippy::too_many_arguments)]
    pub fn with_auth_stores(
        store: Arc<dyn DynKeyVaultStore>,
        identity_store: Arc<dyn DynIdentityStore>,
        account_identity_store: Arc<dyn DynAccountIdentityStore>,
        session_store: Arc<dyn DynSessionStore>,
        totp_store: Arc<dyn DynTotpStore>,
        dpop_nonce_store: Arc<dyn DynDpopNonceStore>,
        config: &ServerConfig,
    ) -> Result<Self, ServerError> {
        // Re-validate at the state seam so programmatic ServerConfig
        // construction cannot enable empty-token auth.
        let bearer_token = crate::config::validate_secret(&config.bearer_token)?;
        let token_digest = sha256_digest(&bearer_token);
        let auth_config = AuthConfig::default();
        let argon2_hasher = Arc::new(
            Argon2idHasher::new(auth_config.argon2_params, auth_config.max_concurrent_hashes)?
                // Fail closed with 503 when the hashing queue is saturated beyond
                // the configured wait — never block indefinitely.
                .with_queue_timeout(auth_config.hash_queue_timeout),
        );
        Ok(Self {
            store,
            identity_store,
            account_identity_store,
            token_digest: Arc::new(token_digest),
            session_store,
            totp_store,
            dpop_nonce_store,
            auth_rate_limiter: Arc::new(AuthRateLimiter::from_config(&auth_config)),
            argon2_hasher,
        })
    }

    /// The object-safe KeyVault store.
    #[must_use]
    pub fn store(&self) -> Arc<dyn DynKeyVaultStore> {
        Arc::clone(&self.store)
    }

    /// The object-safe user-scoped identity store (root keys + rosters).
    #[must_use]
    pub fn identity_store(&self) -> Arc<dyn DynIdentityStore> {
        Arc::clone(&self.identity_store)
    }

    /// The object-safe account-scoped identity store (accounts/devices).
    #[must_use]
    pub fn account_identity_store(&self) -> Arc<dyn DynAccountIdentityStore> {
        Arc::clone(&self.account_identity_store)
    }

    /// The object-safe session store.
    #[must_use]
    pub fn session_store(&self) -> Arc<dyn DynSessionStore> {
        Arc::clone(&self.session_store)
    }

    /// The object-safe TOTP store.
    #[must_use]
    pub fn totp_store(&self) -> Arc<dyn DynTotpStore> {
        Arc::clone(&self.totp_store)
    }

    /// The object-safe DPoP nonce store.
    #[must_use]
    pub fn dpop_nonce_store(&self) -> Arc<dyn DynDpopNonceStore> {
        Arc::clone(&self.dpop_nonce_store)
    }

    /// The auth rate limiter.
    #[must_use]
    pub fn auth_rate_limiter(&self) -> Arc<AuthRateLimiter> {
        Arc::clone(&self.auth_rate_limiter)
    }

    /// The Argon2id hasher.
    #[must_use]
    pub fn argon2_hasher(&self) -> Arc<Argon2idHasher> {
        Arc::clone(&self.argon2_hasher)
    }

    fn token_digest(&self) -> &[u8; 32] {
        &self.token_digest
    }
}

/// Build the dev-only in-memory [`AppState`] from a validated config.
///
/// The account-identity, session, and TOTP stores share ONE backing
/// [`IdentitySessionState`] (mirroring [`AppState::new`]) so a session can
/// always resolve its account + ACTIVE device row. This is the single
/// startup-wiring seam used by both the `VEIL_ALLOW_IN_MEMORY=true` branch in
/// `main.rs` and integration tests.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] when the bearer token is
/// empty/whitespace-only (fail-closed re-validation in
/// [`AppState::with_auth_stores`]).
pub fn build_in_memory_state(config: &ServerConfig) -> Result<AppState, ServerError> {
    let (account_identity_store, session_store) = crate::in_memory_identity_session_pair();
    let totp_store =
        crate::InMemoryTotpStore::new_with_state(Arc::clone(account_identity_store.state()));
    let account_identity_store: Arc<dyn DynAccountIdentityStore> = Arc::new(account_identity_store);
    AppState::with_auth_stores(
        Arc::new(crate::InMemoryKeyVaultStore::new()),
        Arc::new(crate::InMemoryIdentityStore::new()),
        Arc::clone(&account_identity_store),
        Arc::new(session_store),
        Arc::new(totp_store),
        Arc::new(crate::InMemoryDpopNonceStore::new()),
        config,
    )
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
        ErrorCode::DpopDeviceMismatch => StatusCode::FORBIDDEN,
        ErrorCode::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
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

/// Returns whether `path` authenticates with a per-session Bearer token
/// (validated against `session_store` inside the handler) rather than the
/// server-wide static Bearer token.
fn is_session_auth_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth/refresh"
            | "/v1/auth/logout"
            | "/v1/auth/totp/enroll"
            | "/v1/auth/totp/confirm"
            | "/v1/auth/totp/step-up"
    )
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
    if is_session_auth_path(request.uri().path()) {
        // Still reject missing, malformed, empty, or duplicate Authorization
        // headers with 401 UNAUTHORIZED before any extractor/handler runs; the
        // session token itself is validated against `session_store` inside the
        // handler (and bound by `require_dpop` when `X-Veil-DPoP` is present).
        extract_bearer_token(request.headers())?;
        return Ok(next.run(request).await);
    }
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
pub(crate) async fn read_bounded_body(mut body: axum::body::Body) -> Result<Vec<u8>, ServerError> {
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

/// Verify that a member list has no duplicate `user_id` entries.
fn check_unique_authority_members(
    members: &[veil_crypto::signing::WorkspaceMember],
) -> Result<(), ServerError> {
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for member in members {
        if !seen.insert(member.user_id.as_str()) {
            return Err(ServerError::new(ErrorCode::VerificationFailed));
        }
    }
    Ok(())
}

/// Verify that a device roster has no duplicate `device_id` entries.
fn check_unique_roster_devices(
    devices: &[veil_crypto::signing::DeviceRecord],
) -> Result<(), ServerError> {
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for device in devices {
        if !seen.insert(device.device_id.as_str()) {
            return Err(ServerError::new(ErrorCode::VerificationFailed));
        }
    }
    Ok(())
}

/// Load and strictly verify a user's latest persisted `DeviceRosterStatement`
/// against that user's pinned identity root key (`RSK_u`) for the roster's
/// `root_generation`.
async fn load_verified_latest_roster(
    state: &AppState,
    user_id: &UserId,
) -> Result<Option<veil_crypto::signing::DeviceRosterStatement>, ServerError> {
    let roster_record = match state
        .identity_store()
        .get_latest_device_roster(user_id)
        .await
    {
        Ok(record) => record,
        Err(err) if err.code() == ErrorCode::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    let pinned_root = state
        .identity_store()
        .get_identity_root(user_id, roster_record.root_generation)
        .await
        .map_err(|err| match err.code() {
            ErrorCode::NotFound => ServerError::new(ErrorCode::VerificationFailed),
            _ => err,
        })?;
    let roster = crate::verify::verify_device_roster_statement(
        &roster_record.statement_raw_bytes,
        &pinned_root.root_pk,
    )?;
    if roster.user_id != *user_id {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }
    check_unique_roster_devices(&roster.devices)?;
    Ok(Some(roster))
}

/// Resolve and strictly verify the workspace Owner root public key (`RSK_u`)
/// for a submitted `WorkspaceAuthorityStatement` strictly BEFORE any write
/// lock or DB transaction is acquired.
///
/// - When the workspace already has a verified authority statement, the
///   authorized Owner set comes strictly from the EXISTING verified statement
///   (preventing an attacker from replacing the workspace Owner with their own
///   pinned `RSK_u`).
/// - During initial workspace bootstrap (no existing authority statement), the
///   authorized Owner set comes from the incoming statement's
///   `WorkspaceRole::Owner` members, each resolved against their latest pinned
///   `RSK_u` in [`crate::store::IdentityStore`].
/// - Device keys (`DPK_d`), non-Owner roles (`Admin`/`Editor`/`Viewer`),
///   unpinned identities, duplicate members, ownerless statements, and
///   forged/malleable/truncated statements all fail closed with
///   `403 VERIFICATION_FAILED`.
async fn resolve_authority_signer_pk(
    state: &AppState,
    workspace_id: &WorkspaceId,
    statement_bytes: &[u8],
) -> Result<[u8; 32], ServerError> {
    let incoming: veil_crypto::signing::SignedStatement<
        veil_crypto::signing::WorkspaceAuthorityStatement,
    > = veil_crypto::signing::SignedStatement::decode(statement_bytes)
        .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
    check_unique_authority_members(&incoming.statement.members)?;
    let incoming_has_owner = incoming
        .statement
        .members
        .iter()
        .any(|m| m.role == veil_crypto::signing::WorkspaceRole::Owner);
    if !incoming_has_owner {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }

    let existing_authority = match state
        .store()
        .get_authority_statement(workspace_id.clone())
        .await
    {
        Ok(record) => {
            let signed: veil_crypto::signing::SignedStatement<
                veil_crypto::signing::WorkspaceAuthorityStatement,
            > = veil_crypto::signing::SignedStatement::decode(&record.raw_bytes)
                .map_err(|_| ServerError::new(ErrorCode::Internal))?;
            check_unique_authority_members(&signed.statement.members)?;
            Some(signed.statement)
        }
        Err(err) if err.code() == ErrorCode::NotFound => None,
        Err(err) => return Err(err),
    };

    let owner_members = match &existing_authority {
        Some(existing) => &existing.members,
        None => &incoming.statement.members,
    };

    let mut matched_pk: Option<[u8; 32]> = None;
    for member in owner_members
        .iter()
        .filter(|m| m.role == veil_crypto::signing::WorkspaceRole::Owner)
    {
        let root = match state
            .identity_store()
            .get_latest_identity_root(&member.user_id)
            .await
        {
            Ok(root) => root,
            Err(err) if err.code() == ErrorCode::NotFound => continue,
            Err(err) => return Err(err),
        };
        if crate::verify::verify_workspace_authority_statement(statement_bytes, &root.root_pk)
            .is_ok()
        {
            if matched_pk.is_some() {
                return Err(ServerError::new(ErrorCode::VerificationFailed));
            }
            matched_pk = Some(root.root_pk);
        }
    }
    matched_pk.ok_or_else(|| ServerError::new(ErrorCode::VerificationFailed))
}

/// Resolve and strictly verify the active `Owner|Admin` rotator device public
/// key (`DPK_d`) for a submitted `WkekEpochCommitment` strictly BEFORE any
/// write lock or DB transaction is acquired.
///
/// Mirrors `veil_cli::pre_decrypt::rotator_epoch_dpk`:
/// - Requires a persisted verified `WorkspaceAuthorityStatement` for the
///   workspace; checks `commitment.authority_seq <= authority.authority_seq`
///   and `commitment.wk_version >= authority.genesis_wk_version`.
/// - Inspects only `Owner|Admin` members' latest verified
///   `DeviceRosterStatement` (never `Editor`, `Viewer`, non-members, or raw
///   root keys `RSK_u`).
/// - Requires a UNIQUE `Active` device whose `ed25519_dpk` strictly verifies
///   the commitment; a `Revoked` device match or ambiguous match fails closed
///   with `403 VERIFICATION_FAILED`.
async fn resolve_rotator_dpk(
    state: &AppState,
    workspace_id: &WorkspaceId,
    commitment_bytes: &[u8],
) -> Result<[u8; 32], ServerError> {
    let parsed: veil_crypto::signing::SignedStatement<veil_crypto::signing::WkekEpochCommitment> =
        veil_crypto::signing::SignedStatement::decode(commitment_bytes)
            .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
    let authority_record = state
        .store()
        .get_authority_statement(workspace_id.clone())
        .await
        .map_err(|err| match err.code() {
            ErrorCode::NotFound => ServerError::new(ErrorCode::VerificationFailed),
            _ => err,
        })?;
    let authority_signed: veil_crypto::signing::SignedStatement<
        veil_crypto::signing::WorkspaceAuthorityStatement,
    > = veil_crypto::signing::SignedStatement::decode(&authority_record.raw_bytes)
        .map_err(|_| ServerError::new(ErrorCode::Internal))?;
    let authority = authority_signed.statement;
    check_unique_authority_members(&authority.members)?;
    if parsed.statement.authority_seq > authority.authority_seq
        || parsed.statement.wk_version < authority.genesis_wk_version
    {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }

    let mut matched_dpk: Option<[u8; 32]> = None;
    for member in authority.members.iter().filter(|m| {
        matches!(
            m.role,
            veil_crypto::signing::WorkspaceRole::Owner | veil_crypto::signing::WorkspaceRole::Admin
        )
    }) {
        let Some(roster) = load_verified_latest_roster(state, &member.user_id).await? else {
            continue;
        };
        for device in &roster.devices {
            if crate::verify::verify_wkek_epoch_commitment(commitment_bytes, &device.ed25519_dpk)
                .is_ok()
            {
                if device.status != veil_crypto::signing::DeviceStatus::Active {
                    return Err(ServerError::new(ErrorCode::VerificationFailed));
                }
                if matched_dpk.is_some() {
                    return Err(ServerError::new(ErrorCode::VerificationFailed));
                }
                matched_dpk = Some(device.ed25519_dpk);
            }
        }
    }
    matched_dpk.ok_or_else(|| ServerError::new(ErrorCode::VerificationFailed))
}

/// Resolve and strictly verify the active write-capable writer device public
/// key (`DPK_d`) named in a submitted `BlobFreshnessCommitment` strictly
/// BEFORE any write lock or DB transaction is acquired.
///
/// - Requires a persisted verified `WorkspaceAuthorityStatement` in which
///   `signer_user_id` holds `Owner|Admin|Editor` (never `Viewer` or
///   non-member) and `commitment.authority_seq <= authority.authority_seq`.
/// - Requires the writer's latest verified `DeviceRosterStatement` to list
///   `signer_device_id` as `Active` (never `Revoked` or unrostered) with
///   `1 <= signer_root_generation <= roster.root_generation` and
///   `1 <= signer_roster_seq <= roster.roster_seq`.
/// - Strictly verifies the Ed25519 signature against that device's
///   `ed25519_dpk` before returning.
async fn resolve_writer_dpk(
    state: &AppState,
    workspace_id: &WorkspaceId,
    statement_bytes: &[u8],
) -> Result<[u8; 32], ServerError> {
    let parsed: veil_crypto::signing::SignedStatement<
        veil_crypto::signing::BlobFreshnessCommitment,
    > = veil_crypto::signing::SignedStatement::decode(statement_bytes)
        .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
    let commitment = &parsed.statement;
    let authority_record = state
        .store()
        .get_authority_statement(workspace_id.clone())
        .await
        .map_err(|err| match err.code() {
            ErrorCode::NotFound => ServerError::new(ErrorCode::VerificationFailed),
            _ => err,
        })?;
    let authority_signed: veil_crypto::signing::SignedStatement<
        veil_crypto::signing::WorkspaceAuthorityStatement,
    > = veil_crypto::signing::SignedStatement::decode(&authority_record.raw_bytes)
        .map_err(|_| ServerError::new(ErrorCode::Internal))?;
    let authority = authority_signed.statement;
    check_unique_authority_members(&authority.members)?;
    if commitment.authority_seq > authority.authority_seq {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }
    let writer_role = authority
        .members
        .iter()
        .find(|m| m.user_id == commitment.signer_user_id)
        .map(|m| m.role);
    if !matches!(
        writer_role,
        Some(
            veil_crypto::signing::WorkspaceRole::Owner
                | veil_crypto::signing::WorkspaceRole::Admin
                | veil_crypto::signing::WorkspaceRole::Editor
        )
    ) {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }

    let roster = load_verified_latest_roster(state, &commitment.signer_user_id)
        .await?
        .ok_or_else(|| ServerError::new(ErrorCode::VerificationFailed))?;
    if commitment.signer_root_generation < 1
        || commitment.signer_roster_seq < 1
        || commitment.signer_root_generation > roster.root_generation
        || commitment.signer_roster_seq > roster.roster_seq
    {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }
    let device = roster
        .devices
        .iter()
        .find(|d| d.device_id == commitment.signer_device_id)
        .ok_or_else(|| ServerError::new(ErrorCode::VerificationFailed))?;
    if device.status != veil_crypto::signing::DeviceStatus::Active {
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }
    crate::verify::verify_blob_freshness_commitment(statement_bytes, &device.ed25519_dpk)?;
    Ok(device.ed25519_dpk)
}

/// `POST /v1/workspaces/{id}/authority` — persist a strictly verified
/// `POST /v1/workspaces/{id}/authority` — persist a strictly verified
/// `WorkspaceAuthorityStatement` against the workspace Owner's pinned root
/// key (`RSK_u`).
async fn post_authority(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
    body: axum::body::Body,
) -> Result<Json<AuthorityStatementResponse>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let raw = read_bounded_body(body).await?;
    let statement_bytes = decode_hex_body(&raw)?;
    // Resolve and strictly verify against the workspace Owner's pinned RSK_u
    // strictly BEFORE acquiring any write lock or DB transaction.
    let owner_root_pk =
        resolve_authority_signer_pk(&state, &workspace_id, &statement_bytes).await?;
    let record = state
        .store()
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id,
                raw_bytes: statement_bytes,
            },
            &owner_root_pk,
        )
        .await?;
    Ok(Json(AuthorityStatementResponse {
        workspace_id: record.workspace_id,
        raw_bytes_hex: hex::encode(record.raw_bytes),
    }))
}

/// `POST /v1/workspaces/{id}/wkek-commitment` — persist a strictly verified
/// `POST /v1/workspaces/{id}/wkek-commitment` — persist a strictly verified
/// `WkekEpochCommitment` signed by an active `Owner|Admin` rotator device
/// key (`DPK_d`) and bound to the current epoch.
async fn post_wkek_commitment(
    State(state): State<AppState>,
    path: std::result::Result<axum::extract::Path<String>, PathRejection>,
    body: axum::body::Body,
) -> Result<Json<WkekEpochCommitmentResponse>, ServerError> {
    let path = path?;
    let workspace_id = workspace_id(&path.0)?;
    let raw = read_bounded_body(body).await?;
    let commitment_bytes = decode_hex_body(&raw)?;
    // Resolve and strictly verify against an active Owner/Admin rotator DPK_d
    // strictly BEFORE acquiring any write lock or DB transaction.
    let rotator_dpk = resolve_rotator_dpk(&state, &workspace_id, &commitment_bytes).await?;
    let record = state
        .store()
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id,
                raw_bytes: commitment_bytes,
            },
            &rotator_dpk,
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
    // Resolve and strictly verify against an active Owner/Admin rotator DPK_d
    // strictly BEFORE acquiring any write lock or DB transaction.
    let rotator_dpk = resolve_rotator_dpk(&state, &workspace_id, &commitment_raw_bytes).await?;
    // Epoch binding, strict Ed25519 commitment verification, atomic epoch
    // retirement + activation, commitment persistence, and envelope inserts
    // all happen inside the store's single critical section.
    let epoch = state
        .store()
        .rotate_wkek_epoch(&WkekEpochRotation::new(
            workspace_id,
            commitment_raw_bytes,
            rotator_dpk,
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
    // Resolve and strictly verify against the active write-capable writer
    // device key (DPK_d) strictly BEFORE acquiring any write lock or DB tx.
    let writer_dpk = resolve_writer_dpk(&state, &workspace_id, &statement_raw_bytes).await?;
    let commitment = state
        .store()
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            expected_revision: request.expected_revision,
            statement_raw_bytes,
            expected_signer_pk: writer_dpk,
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
    // Resolve and strictly verify against an active Owner/Admin rotator DPK_d
    // strictly BEFORE acquiring any write lock or DB transaction.
    let rotator_dpk =
        resolve_rotator_dpk(&state, &request.workspace_id, &commitment_raw_bytes).await?;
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
                rotator_dpk,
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
    // ---- Story #76: Argon2id auth, mandatory TOTP MFA & DPoP device binding.
    ("POST", "/v1/auth/register", |state: AppState| {
        post(post_auth_register).with_state(state)
    }),
    ("POST", "/v1/auth/login", |state: AppState| {
        post(post_auth_login).with_state(state)
    }),
    ("POST", "/v1/auth/refresh", |state: AppState| {
        post(post_auth_refresh).with_state(state)
    }),
    ("POST", "/v1/auth/logout", |state: AppState| {
        post(post_auth_logout).with_state(state)
    }),
    ("POST", "/v1/auth/totp/enroll", |state: AppState| {
        post(post_auth_totp_enroll).with_state(state)
    }),
    ("POST", "/v1/auth/totp/confirm", |state: AppState| {
        post(post_auth_totp_confirm).with_state(state)
    }),
    ("POST", "/v1/auth/totp/step-up", |state: AppState| {
        post(post_auth_totp_step_up).with_state(state)
    }),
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

// ---------------------------------------------------------------------------
// Auth handlers (story #76): POST /v1/auth/*
// ---------------------------------------------------------------------------

/// Default session lifetime in seconds (24 hours) for freshly minted
/// session tokens on `/v1/auth/login` and `/v1/auth/refresh`.
const SESSION_TTL_SECONDS: u64 = 24 * 60 * 60;

/// Hard cap on any `/v1/auth/*` request body (8 KiB).
const MAX_AUTH_BODY_BYTES: usize = 8 * 1024;

/// Current Unix time in seconds (single clock source for auth handlers).
fn auth_now_seconds() -> u64 {
    crate::store::now_epoch_seconds()
}

/// Enforce the 8 KiB auth body cap BEFORE parsing (step invariant).
pub(crate) fn check_auth_body_len(len: usize) -> crate::error::Result<()> {
    if len > MAX_AUTH_BODY_BYTES {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    Ok(())
}

/// Parse an auth JSON request body: must be a single JSON object.
fn parse_auth_json(bytes: &[u8]) -> crate::error::Result<serde_json::Value> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| crate::store::invalid_input())?;
    if !value.is_object() {
        return Err(crate::store::invalid_input());
    }
    Ok(value)
}

/// Extract a required non-empty string field.
fn auth_str_field<'a>(value: &'a serde_json::Value, key: &str) -> crate::error::Result<&'a str> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(crate::store::invalid_input)
}

/// Extract a required unsigned-integer field.
fn auth_u64_field(value: &serde_json::Value, key: &str) -> crate::error::Result<u64> {
    value
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(crate::store::invalid_input)
}

/// Extract the single `Authorization: Bearer <token>` header value.
fn extract_bearer_token(headers: &axum::http::HeaderMap) -> crate::error::Result<&str> {
    let values: Vec<_> = headers
        .get_all(axum::http::header::AUTHORIZATION)
        .into_iter()
        .collect();
    let [value] = values.as_slice() else {
        return Err(crate::store::unauthorized());
    };
    let value = value.to_str().map_err(|_| crate::store::unauthorized())?;
    let Some(token) = value.strip_prefix("Bearer ") else {
        return Err(crate::store::unauthorized());
    };
    if token.is_empty() {
        return Err(crate::store::unauthorized());
    }
    Ok(token)
}

/// POST /v1/auth/register — Argon2id password registration.
///
/// The duplicate-handle check and per-IP rate limit run BEFORE any Argon2id
/// hashing (step invariant: no expensive hashing for rejected inputs).
async fn post_auth_register(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let ip = client_ip_from_extensions(&extensions);
    match register_inner(&state, ip, body).await {
        Ok(account) => (
            axum::http::StatusCode::CREATED,
            axum::Json(serde_json::json!({
                "account_id": account.account_id.get(),
                "handle": account.handle.as_str(),
            })),
        )
            .into_response(),
        Err(error) => error.into_response(),
    }
}

async fn register_inner(
    state: &AppState,
    ip: std::net::IpAddr,
    body: axum::body::Bytes,
) -> crate::error::Result<crate::store::IdentityAccount> {
    check_auth_body_len(body.len())?;
    let value = parse_auth_json(&body)?;
    let raw_handle = auth_str_field(&value, "handle")?;
    let password = auth_str_field(&value, "password")?;

    // Normalize the handle BEFORE any expensive work.
    let handle = crate::store::validate_account_handle(raw_handle)?;

    // Fail-closed gate BEFORE any account lookup or Argon2id hashing: one
    // atomic compare-and-reserve of the failure budget across BOTH the
    // (client_ip, handle) key and the per-IP ceiling. An exhausted/locked-out
    // budget returns 429 WITHOUT incrementing either counter and WITHOUT
    // consuming an Argon2id permit. Each admitted attempt consumes exactly one
    // budget slot here — no post-hash register_failure calls exist below.
    state.auth_rate_limiter().register_failure(ip, &handle)?;

    // Duplicate-handle existence check BEFORE hashing (step invariant).
    // The identity backends signal "no such account" with either NOT_FOUND or
    // UNAUTHORIZED (the no-existence-oracle code); both mean the handle is
    // free, so the registration proceeds.
    match state
        .account_identity_store()
        .get_account_by_handle(&handle)
        .await
    {
        Ok(_) => return Err(crate::store::conflict()),
        Err(e) if matches!(e.code(), ErrorCode::NotFound | ErrorCode::Unauthorized) => {}
        Err(e) => return Err(e),
    }

    let password_hash = state.argon2_hasher().hash_password(password).await?;
    let account = state
        .account_identity_store()
        .register_account(&crate::store::AccountRegistration {
            // Pass the NORMALIZED handle so the rate-limiter key and the
            // persisted identity are provably the same value.
            handle: handle.as_str().to_owned(),
            password_hash,
        })
        .await?;
    // Refund the single pre-reserved per-IP slot for this successful request.
    state
        .auth_rate_limiter()
        .release_success_reservation(ip, &handle);
    Ok(account)
}

/// POST /v1/auth/login — Argon2id password verification + session mint.
async fn post_auth_login(
    State(state): State<AppState>,
    extensions: axum::http::Extensions,
    body: axum::body::Bytes,
) -> axum::response::Response {
    let ip = client_ip_from_extensions(&extensions);
    match login_inner(&state, ip, body).await {
        Ok(payload) => (axum::http::StatusCode::OK, axum::Json(payload)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn login_inner(
    state: &AppState,
    ip: std::net::IpAddr,
    body: axum::body::Bytes,
) -> crate::error::Result<serde_json::Value> {
    check_auth_body_len(body.len())?;
    let value = parse_auth_json(&body)?;
    let raw_handle = auth_str_field(&value, "handle")?;
    let password = auth_str_field(&value, "password")?;
    let handle = crate::store::validate_account_handle(raw_handle)?;

    // Fail-closed gate BEFORE any account lookup or Argon2id hashing: one
    // atomic compare-and-reserve of the failure budget across BOTH the
    // (client_ip, handle) key and the per-IP ceiling. An exhausted/locked-out
    // budget returns 429 WITHOUT incrementing either counter and WITHOUT
    // consuming an Argon2id permit. Each admitted attempt consumes exactly one
    // budget slot here — no post-hash register_failure calls exist below.
    state.auth_rate_limiter().register_failure(ip, &handle)?;

    // Resolve the account's STORED PHC hash first. The submitted RAW password
    // is verified against it with the real Argon2id KDF — a freshly salted
    // hash is never compared for string equality.
    let account = match state
        .account_identity_store()
        .get_account_by_handle(&handle)
        .await
    {
        Ok(account) => account,
        Err(e) if matches!(e.code(), ErrorCode::NotFound | ErrorCode::Unauthorized) => {
            // Timing equalization: unknown handles still pay the FULL
            // production-cost Argon2id work (a decoy PHC hash with identical
            // m_cost/t_cost/parallelism under a semaphore permit) before the
            // not-found error is returned, so response latency is
            // indistinguishable from a wrong-password response.
            crate::auth::decoy_hash_verify(&state.argon2_hasher(), crate::auth::DECOY_PASSWORD)
                .await?;
            // Return the SAME 401 UNAUTHORIZED as a wrong password so unknown
            // handles never become an account-existence oracle (matches
            // docs/openapi/veil-server-v1.json: /v1/auth/login documents
            // 400/401/403/429 only).
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        Err(e) => return Err(e),
    };

    // Real Argon2id verification of the RAW submitted password against the
    // stored PHC hash (constant-time inside the argon2 crate, bounded by the
    // hashing semaphore). Fail closed on any error.
    state
        .argon2_hasher()
        .verify_password(password, account.password_hash.as_str())
        .await?;

    // Mint a fresh 32-byte session token; only its SHA-256 digest is stored.
    // The plaintext hex token is held in a zeroizing buffer: it is scrubbed
    // from memory as soon as it is serialized into the response.
    let token = crate::auth::SecretBytes::generate(crate::auth::SESSION_TOKEN_BYTES)?;
    let token_hex: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
        token
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    let token_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(&token_hex))?;
    let now = auth_now_seconds();
    let ttl = SESSION_TTL_SECONDS;
    state
        .session_store()
        .create_session(&crate::store::SessionCreation {
            account_id: account.account_id,
            device_id: None,
            token_hash,
            expires_at: now.saturating_add(ttl),
        })
        .await?;
    // Refund the single pre-reserved per-IP slot for this successful request.
    state
        .auth_rate_limiter()
        .release_success_reservation(ip, &handle);
    Ok(serde_json::json!({
        "access_token": token_hex.as_str(),
        "account_id": account.account_id.get(),
        "handle": account.handle.as_str(),
    }))
}

/// Enforce mandatory TOTP on a session-authenticated auth route.
///
/// Accepts EITHER a verified current RFC 6238 code (replay-protected via the
/// store's atomic `compare_and_advance_step`) OR a single-use step-up token
/// consumed atomically via `TotpStore::consume_step_up_token`. A replayed or
/// already-consumed code/token fails closed.
async fn require_mfa(
    state: &AppState,
    account_id: crate::store::AccountId,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> crate::error::Result<()> {
    // Fail closed on header smuggling: a duplicated or empty/whitespace-only
    // `X-Veil-Step-Up` header is rejected with 401 unconditionally, before any
    // step-up token or TOTP code path runs.
    let step_up_values: Vec<_> = headers
        .get_all(crate::dpop::STEP_UP_HEADER)
        .into_iter()
        .collect();
    if step_up_values.len() > 1
        || step_up_values
            .first()
            .is_some_and(|value| value.as_bytes().iter().all(u8::is_ascii_whitespace))
    {
        return Err(crate::store::unauthorized());
    }
    if let Some(token) = step_up_values
        .first()
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        let token_hash =
            crate::types::StepUpTokenHash::new(&crate::dpop::session_token_hash_hex(token))?;
        state
            .totp_store()
            .consume_step_up_token(account_id, &token_hash)
            .await?;
        return Ok(());
    }
    let value = parse_auth_json(body)?;
    let code = auth_str_field(&value, "code")?;
    let enrollment = state.totp_store().get_enrollment(account_id).await?;
    state
        .totp_store()
        .compare_and_advance_step(account_id, &enrollment.seed, code, auth_now_seconds())
        .await?;
    Ok(())
}

/// POST /v1/auth/refresh — rotate a session token for a live session.
async fn post_auth_refresh(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match refresh_inner(&state, &headers, body).await {
        Ok(payload) => (axum::http::StatusCode::OK, axum::Json(payload)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn refresh_inner(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> crate::error::Result<serde_json::Value> {
    check_auth_body_len(body.len())?;
    let _value = parse_auth_json(&body)?;
    let bearer = extract_bearer_token(headers)?;
    let old_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(bearer))?;
    let session = state.session_store().get_session(&old_hash).await?;
    // Mandatory TOTP: refresh requires a verified current TOTP code or a
    // single-use step-up token (replay-protected atomically by the store).
    require_mfa(state, session.account_id, headers, &body).await?;
    state.session_store().revoke_session(&old_hash).await?;

    // Zeroizing buffer: the plaintext hex token is scrubbed from memory once
    // it has been serialized into the response.
    let token = crate::auth::SecretBytes::generate(crate::auth::SESSION_TOKEN_BYTES)?;
    let token_hex: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
        token
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    let token_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(&token_hex))?;
    let now = auth_now_seconds();
    state
        .session_store()
        .create_session(&crate::store::SessionCreation {
            account_id: session.account_id,
            device_id: session.device_id,
            token_hash,
            expires_at: now.saturating_add(SESSION_TTL_SECONDS),
        })
        .await?;
    Ok(serde_json::json!({
        "access_token": token_hex.as_str(),
        "account_id": session.account_id.get(),
    }))
}

/// POST /v1/auth/logout — revoke the caller's session.
async fn post_auth_logout(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match logout_inner(&state, &headers, body).await {
        Ok(()) => axum::http::StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.into_response(),
    }
}

/// POST /v1/auth/logout — revoke the caller's session.
///
/// Fail-closed: every failure (oversized body, malformed JSON, missing or
/// duplicate `Authorization` header, revoked/expired/unknown session, backend
/// outage) propagates its typed error response; 204 is emitted only on a
/// successful revocation.
async fn logout_inner(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> crate::error::Result<()> {
    check_auth_body_len(body.len())?;
    let _value = parse_auth_json(&body)?;
    let bearer = extract_bearer_token(headers)?;
    let token_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(bearer))?;
    let session = state.session_store().get_session(&token_hash).await?;
    // Mandatory TOTP: logout requires a verified current TOTP code or a
    // single-use step-up token (replay-protected atomically by the store).
    require_mfa(state, session.account_id, headers, &body).await?;
    state.session_store().revoke_session(&token_hash).await?;
    Ok(())
}

/// POST /v1/auth/totp/enroll — mint a TOTP seed for the caller's account.
async fn post_auth_totp_enroll(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match totp_enroll_route(&state, &headers, body).await {
        Ok(payload) => (axum::http::StatusCode::OK, axum::Json(payload)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn totp_enroll_route(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> crate::error::Result<serde_json::Value> {
    check_auth_body_len(body.len())?;
    let _value = parse_auth_json(&body)?;
    totp_enroll_inner(state, headers, &body).await
}

async fn totp_enroll_inner(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    body: &[u8],
) -> crate::error::Result<serde_json::Value> {
    let bearer = extract_bearer_token(headers)?;
    let token_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(bearer))?;
    let session = state.session_store().get_session(&token_hash).await?;
    // Mandatory TOTP: first-time enrollment (no existing confirmed seed) is
    // bootstrapped by the session bearer token alone — requiring a prior TOTP
    // code here would be a chicken-and-egg impossibility for un-enrolled
    // accounts. Replacement of an already-confirmed seed still requires a
    // verified current code or a single-use step-up token.
    match state.totp_store().get_enrollment(session.account_id).await {
        Ok(existing) if existing.confirmed => {
            require_mfa(state, session.account_id, headers, body).await?;
        }
        Ok(_) => {}
        Err(error) => {
            // Only tolerate "no enrollment yet" (NotFound); any other backend
            // failure propagates fail-closed.
            if error.code() != ErrorCode::NotFound {
                return Err(error);
            }
        }
    }
    let seed = crate::auth::SecretBytes::generate(crate::types::MIN_TOTP_SEED_LEN)?;
    let enrollment = state
        .totp_store()
        .enroll(
            session.account_id,
            &crate::types::TotpSeed::new(seed.as_bytes())?,
        )
        .await?;
    // The seed is returned exactly once for authenticator-app provisioning;
    // it is never logged.
    // Zeroizing buffer: the plaintext lowercase-hex seed is scrubbed from
    // memory once it leaves scope (mirrors `token_hex`/`step_up_hex` above).
    let seed_hex: zeroize::Zeroizing<String> =
        zeroize::Zeroizing::new(seed.as_bytes().iter().map(|b| format!("{b:02x}")).collect());
    Ok(serde_json::json!({
        "account_id": enrollment.account_id.get(),
        "seed": seed_hex.as_str(),
        "confirmed": enrollment.confirmed,
    }))
}

/// POST /v1/auth/totp/confirm — verify the first TOTP code, confirming
/// enrollment and minting a step-up token.
async fn post_auth_totp_confirm(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match totp_confirm_route(&state, &headers, body).await {
        Ok(payload) => (axum::http::StatusCode::OK, axum::Json(payload)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn totp_confirm_route(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> crate::error::Result<serde_json::Value> {
    check_auth_body_len(body.len())?;
    let value = parse_auth_json(&body)?;
    let code = auth_str_field(&value, "code")?;
    totp_confirm_inner(state, headers, code, &body).await
}

async fn totp_confirm_inner(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    code: &str,
    _body: &[u8],
) -> crate::error::Result<serde_json::Value> {
    let bearer = extract_bearer_token(headers)?;
    let token_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(bearer))?;
    let session = state.session_store().get_session(&token_hash).await?;
    // Mandatory TOTP: confirming an enrollment executes the atomic
    // `compare_and_advance_step` exactly once — no additional `require_mfa`
    // call, which would replay-reject the very same code a second time.
    let enrollment = state
        .totp_store()
        .get_enrollment(session.account_id)
        .await?;
    let now = auth_now_seconds();
    let advance = state
        .totp_store()
        .compare_and_advance_step(session.account_id, &enrollment.seed, code, now)
        .await?;
    Ok(serde_json::json!({
        "account_id": advance.account_id.get(),
        "accepted_step": advance.accepted_step,
        "confirmed": true,
    }))
}

/// POST /v1/auth/totp/step-up — mint a step-up token for a verified TOTP
/// code. The TTL is hard-capped at 300s by the store contract.
async fn post_auth_totp_step_up(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    match totp_step_up_route(&state, &headers, body).await {
        Ok(payload) => (axum::http::StatusCode::OK, axum::Json(payload)).into_response(),
        Err(error) => error.into_response(),
    }
}

async fn totp_step_up_route(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> crate::error::Result<serde_json::Value> {
    check_auth_body_len(body.len())?;
    let value = parse_auth_json(&body)?;
    let code = auth_str_field(&value, "code")?;
    let ttl = auth_u64_field(&value, "ttl_seconds")?;
    totp_step_up_inner(state, headers, code, ttl, &body).await
}

async fn totp_step_up_inner(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    code: &str,
    ttl_seconds: u64,
    _body: &[u8],
) -> crate::error::Result<serde_json::Value> {
    crate::store::validate_step_up_ttl(ttl_seconds)?;
    let bearer = extract_bearer_token(headers)?;
    let token_hash = SessionTokenHash::new(&crate::dpop::session_token_hash_hex(bearer))?;
    let session = state.session_store().get_session(&token_hash).await?;
    // Mandatory TOTP: step-up executes the atomic `compare_and_advance_step`
    // exactly once — no additional `require_mfa` call, which would replay-
    // reject the very same code a second time.
    let enrollment = state
        .totp_store()
        .get_enrollment(session.account_id)
        .await?;
    let now = auth_now_seconds();
    let advance = state
        .totp_store()
        .compare_and_advance_step(session.account_id, &enrollment.seed, code, now)
        .await?;
    let step_up_token = crate::auth::SecretBytes::generate(crate::auth::STEP_UP_TOKEN_BYTES)?;
    // Zeroizing buffer: the plaintext hex token is scrubbed from memory once
    // it has been serialized into the response.
    let step_up_hex: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(
        step_up_token
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    let step_up_hash =
        crate::types::StepUpTokenHash::new(&crate::dpop::session_token_hash_hex(&step_up_hex))?;
    let record = state
        .totp_store()
        .mint_step_up_token(session.account_id, &step_up_hash, ttl_seconds)
        .await?;
    Ok(serde_json::json!({
        "account_id": advance.account_id.get(),
        "step_up_token": step_up_hex.as_str(),
        "expires_at": record.expires_at,
    }))
}

/// Build the Axum router from the canonical [`ROUTE_TABLE`].
///
/// Bearer authentication runs as a router-level middleware layer BEFORE any
/// `Path`/body extractor, so unauthenticated requests are rejected with a
/// JSON `401` before path parsing can emit Axum's plaintext rejections.
///
/// On top of bearer authentication, every route carries the DPoP device-binding
/// layer ([`crate::dpop::require_dpop`]): requests that present an
/// `Authorization: Bearer` session token AND an `X-Veil-DPoP` proof header are
/// verified strictly (duplicate-header rejection, RFC 3986 canonicalization,
/// +/-60s clock skew, Ed25519 `verify_strict` before nonce recording, and
/// `DPOP_DEVICE_MISMATCH` on device-bound session mismatch) and the verified
/// [`VerifiedDevice`](crate::dpop::VerifiedDevice) is inserted into request
/// extensions for downstream ABAC policy sites. Requests without a DPoP proof
/// header pass through unchanged (static-bearer compatibility).
pub fn build_router(state: AppState) -> Router {
    let mut router = Router::new();
    for (_, path, route) in ROUTE_TABLE {
        router = router.route(path, route(state.clone()));
    }
    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::dpop::require_dpop,
        ))
        .layer(middleware::from_fn_with_state(state, require_bearer))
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
        assert_eq!(routes.len(), 26);
        assert!(routes.contains(&("POST", "/v1/keys/rotate")));
        assert!(routes.contains(&("POST", "/v1/auth/register")));
        assert!(routes.contains(&("POST", "/v1/auth/login")));
        assert!(routes.contains(&("POST", "/v1/auth/refresh")));
        assert!(routes.contains(&("POST", "/v1/auth/logout")));
        assert!(routes.contains(&("POST", "/v1/auth/totp/enroll")));
        assert!(routes.contains(&("POST", "/v1/auth/totp/confirm")));
        assert!(routes.contains(&("POST", "/v1/auth/totp/step-up")));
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
            allow_in_memory: true,
            bind_addr: "127.0.0.1:0".to_owned(),
        };
        check_state_rejected(store.clone(), &config);
        config.bearer_token = Zeroizing::new("   ".to_owned());
        check_state_rejected(store, &config);
    }

    #[test]
    fn app_state_debug_is_redacted() -> Result<(), crate::error::ServerError> {
        let store = Arc::new(crate::InMemoryKeyVaultStore::new());
        let config = crate::ServerConfig {
            database_url: Some(Zeroizing::new("postgres://secret-db".to_owned())),
            bearer_token: Zeroizing::new("super-secret-token".to_owned()),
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
