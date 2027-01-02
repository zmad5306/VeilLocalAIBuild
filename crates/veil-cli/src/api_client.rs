//! Shared [`VeilApiClient`] — auto-DPoP signed HTTP client for the Veil
//! orchestration server.
//!
//! The client is constructed with an explicit base server URL (no hard-coded
//! host) and an optional custom CA bundle that, when supplied, is the ONLY
//! TLS trust anchor consulted (system roots are never silently used). Every
//! authenticated request carries exactly one `Authorization: Bearer` header and
//! exactly one `X-Veil-DPoP` proof signed synchronously by the enrolled device
//! key via [`VaultSession::sign_dpop_proof`], so no unwrapped key material is
//! ever held across an `.await` point.
//!
//! Zero-leak: session tokens, passwords, TOTP codes, and step-up tokens are
//! held only inside [`Zeroizing`] buffers and are never rendered by `Debug`,
//! `Display`, error payloads, or logs.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use zeroize::{Zeroize, Zeroizing};

use crate::dpop::{self, DPOP_HEADER_NAME};
use crate::error::{CliError, Result};
use crate::vault_session::{SignDpopRequest, VaultSession};

/// Documented auth endpoint paths (parity asserted against
/// `docs/openapi/veil-server-v1.json` in the E2E suite).
pub mod auth_routes {
    /// `POST /v1/auth/login`.
    pub const LOGIN: &str = "/v1/auth/login";
    /// `POST /v1/auth/refresh`.
    pub const REFRESH: &str = "/v1/auth/refresh";
    /// `POST /v1/auth/logout`.
    pub const LOGOUT: &str = "/v1/auth/logout";
    /// `POST /v1/auth/totp/confirm`.
    pub const TOTP_CONFIRM: &str = "/v1/auth/totp/confirm";
    /// `POST /v1/auth/totp/step-up`.
    pub const TOTP_STEP_UP: &str = "/v1/auth/totp/step-up";
}

/// Header name carrying a single-use TOTP step-up token.
const STEP_UP_HEADER_NAME: &str = "x-veil-step-up";

/// Hard ceiling on any buffered auth response body (64 KiB). Responses larger
/// than this are rejected before the body is fully read; the check is enforced
/// both via `Content-Length` and by aborting the streamed read the moment the
/// accumulated buffer exceeds the ceiling.
const MAX_AUTH_RESPONSE_BYTES: usize = 64 * 1024;

/// Validate a base server URL: must be an absolute `http`/`https` URL with a
/// host and no embedded userinfo (credentials). The offending value is never
/// echoed.
fn validate_base_url(base_url: &str) -> Result<reqwest::Url> {
    if base_url.trim().is_empty() {
        return Err(CliError::InvalidConfig("empty-base-url"));
    }
    let url =
        reqwest::Url::parse(base_url).map_err(|_| CliError::InvalidConfig("invalid-base-url"))?;
    match url.scheme() {
        "http" | "https" => {}
        _ => return Err(CliError::InvalidConfig("invalid-base-url-scheme")),
    }
    if url.host().is_none() {
        return Err(CliError::InvalidConfig("missing-base-url-host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CliError::InvalidConfig("embedded-base-url-userinfo"));
    }
    // A base URL carrying a query string or fragment would be silently
    // discarded by origin-form path joining; reject it explicitly.
    if url.query().is_some() {
        return Err(CliError::InvalidConfig("base-url-query"));
    }
    if url.fragment().is_some() {
        return Err(CliError::InvalidConfig("base-url-fragment"));
    }
    // Origin-only policy: a base URL carrying a non-`/` path prefix would be
    // silently discarded by origin-form path joining. Reject it explicitly so
    // callers behind a reverse proxy get a diagnostic instead of opaque 404s.
    if url.path() != "/" {
        return Err(CliError::InvalidConfig("base-url-path-prefix"));
    }
    Ok(url)
}

/// Validate an optional custom CA PEM bundle: when `Some`, the bundle must be
/// non-empty and contain at least one parseable PEM certificate. When `None`,
/// the default TLS trust store is used.
fn validate_ca_pem(custom_ca_pem: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
    match custom_ca_pem {
        None => Ok(None),
        Some(pem) => {
            if pem.is_empty() {
                return Err(CliError::InvalidConfig("empty-ca-pem"));
            }
            // Fail closed on a bundle that yields no certificates.
            let certs = reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| CliError::InvalidConfig("invalid-ca-pem"))?;
            if certs.is_empty() {
                return Err(CliError::InvalidConfig("empty-ca-pem"));
            }
            Ok(Some(pem.to_vec()))
        }
    }
}

/// Static configuration for a [`VeilApiClient`].
#[derive(Clone)]
pub struct ApiClientConfig {
    base_url: reqwest::Url,
    custom_ca_pem: Option<Vec<u8>>,
    device_id: String,
    /// Optional static server-wide bearer token used ONLY for the
    /// `POST /v1/auth/login` bootstrap request (the server's `require_bearer`
    /// middleware requires it on the login route). Held zeroizing; never
    /// rendered by `Debug`.
    bootstrap_bearer: Option<Zeroizing<String>>,
}

impl ApiClientConfig {
    /// Build a validated configuration.
    ///
    /// # Errors
    ///
    /// [`CliError::InvalidConfig`] on an empty/non-`http(s)`/userinfo-bearing
    /// or path-prefixed base URL, an empty/invalid CA PEM bundle, or an empty
    /// device id.
    pub fn new(base_url: &str, custom_ca_pem: Option<Vec<u8>>, device_id: &str) -> Result<Self> {
        Self::with_bootstrap_bearer(base_url, custom_ca_pem, device_id, None)
    }

    /// Build a validated configuration carrying the optional static
    /// server-wide bearer token required by the server's `require_bearer`
    /// middleware on `POST /v1/auth/login`.
    ///
    /// # Errors
    ///
    /// [`CliError::InvalidConfig`] on an invalid base URL, CA PEM bundle, or
    /// empty device id. A `Some` bootstrap bearer must be non-blank.
    pub fn with_bootstrap_bearer(
        base_url: &str,
        custom_ca_pem: Option<Vec<u8>>,
        device_id: &str,
        bootstrap_bearer: Option<&str>,
    ) -> Result<Self> {
        let base_url = validate_base_url(base_url)?;
        let custom_ca_pem = validate_ca_pem(custom_ca_pem.as_deref())?;
        if device_id.trim().is_empty() {
            return Err(CliError::InvalidConfig("empty-device-id"));
        }
        let bootstrap_bearer = match bootstrap_bearer {
            Some(raw) if !raw.trim().is_empty() => Some(Zeroizing::new(raw.to_owned())),
            Some(_) => return Err(CliError::InvalidConfig("empty-bootstrap-bearer")),
            None => None,
        };
        Ok(Self {
            base_url,
            custom_ca_pem,
            device_id: device_id.to_owned(),
            bootstrap_bearer,
        })
    }

    /// The configured base URL.
    #[must_use]
    pub fn base_url(&self) -> &reqwest::Url {
        &self.base_url
    }

    /// The configured enrolled device id.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Whether a custom CA bundle was configured.
    #[must_use]
    pub fn has_custom_ca(&self) -> bool {
        self.custom_ca_pem.is_some()
    }

    /// Whether a static bootstrap bearer token was configured.
    #[must_use]
    pub fn has_bootstrap_bearer(&self) -> bool {
        self.bootstrap_bearer.is_some()
    }
}

impl fmt::Debug for ApiClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Zero-leak: render only structural metadata, never the CA bundle bytes
        // or the bootstrap bearer.
        f.debug_struct("ApiClientConfig")
            .field("base_url", &self.base_url.as_str())
            .field("device_id", &self.device_id)
            .field("custom_ca", &self.custom_ca_pem.is_some())
            .field("bootstrap_bearer", &self.bootstrap_bearer.is_some())
            .finish_non_exhaustive()
    }
}

/// Build a `reqwest::Client` honouring the custom-CA-only trust policy.
fn build_http_client(config: &ApiClientConfig) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        // Never follow redirects: auth requests must not re-POST credentials or
        // forward X-Veil-DPoP / X-Veil-Step-Up headers to a redirect target.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(30));
    match &config.custom_ca_pem {
        Some(pem) => {
            // Custom bundle is the ONLY trust anchor: system roots are never
            // consulted.
            builder = builder.tls_built_in_root_certs(false);
            for cert in reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|_| CliError::InvalidConfig("invalid-ca-pem"))?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
        None => {
            // Default TLS trust: untrusted/self-signed certs fail closed.
        }
    }
    builder.build().map_err(|_| CliError::TransportFailed)
}

/// Map an HTTP response to a typed client result, transitioning the session to
/// locked on a device mismatch.
///
/// The response body is always buffered asynchronously — there is no
/// synchronous no-op fallback. No key material is held across the `.await`:
/// the DPoP proof was signed synchronously before the request future was
/// polled, and the signing key buffer was dropped inside
/// [`VaultSession::sign_dpop_proof`] before this call.
async fn map_response(
    session: &mut VaultSession,
    access_token: &mut Zeroizing<String>,
    response: reqwest::Response,
) -> Result<serde_json::Value> {
    let status = response.status();
    let code = status.as_u16();
    // Bound the buffered body: reject early on an oversized Content-Length,
    // then stream chunks into a zeroizing buffer, aborting the moment the
    // accumulated size exceeds the ceiling. Never fall back to an unbounded
    // `response.bytes()`.
    if let Some(len) = response.content_length() {
        if len > MAX_AUTH_RESPONSE_BYTES as u64 {
            return Err(CliError::verification_failed("response-too-large"));
        }
    }
    let mut buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut body = response;
    loop {
        let chunk = body.chunk().await.map_err(|_| CliError::TransportFailed)?;
        let Some(chunk) = chunk else { break };
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_AUTH_RESPONSE_BYTES {
            return Err(CliError::verification_failed("response-too-large"));
        }
    }
    // Body is only inspected for its stable machine-readable error code; the
    // raw body is never surfaced.
    let json: serde_json::Value = serde_json::from_slice(&buf).unwrap_or(serde_json::Value::Null);
    let error_code = json
        .get("error")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned();
    if code == 403 && error_code == "DPOP_DEVICE_MISMATCH" {
        // Fail closed: zeroize the cached token and lock the session. No retry,
        // no downgrade, no unsigned fallback.
        session.lock();
        access_token.zeroize();
        *access_token = Zeroizing::new(String::new());
        return Err(CliError::DpopDeviceMismatch);
    }
    if status.is_success() {
        return Ok(json);
    }
    Err(CliError::ApiError {
        status: code,
        code: error_code,
    })
}

/// The shared auto-DPoP Veil API client.
pub struct VeilApiClient {
    config: ApiClientConfig,
    http: reqwest::Client,
    session: VaultSession,
    /// Cached session access token, held only inside a [`Zeroizing`] buffer.
    access_token: Zeroizing<String>,
}

impl fmt::Debug for VeilApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Zero-leak: never render the access token or CA bundle.
        f.debug_struct("VeilApiClient")
            .field("base_url", &self.config.base_url.as_str())
            .field("device_id", &self.config.device_id)
            .field("session", &self.session)
            .field("has_token", &!self.access_token.as_str().is_empty())
            .finish_non_exhaustive()
    }
}

impl VeilApiClient {
    /// Construct a client from a validated configuration.
    ///
    /// # Errors
    ///
    /// [`CliError::InvalidConfig`] or [`CliError::TransportFailed`] on an
    /// invalid configuration or TLS setup failure.
    pub fn new(config: ApiClientConfig) -> Result<Self> {
        Self::with_session(config, VaultSession::new())
    }

    /// Construct a client wrapping an existing [`VaultSession`].
    ///
    /// # Errors
    ///
    /// [`CliError::InvalidConfig`] or [`CliError::TransportFailed`] on an
    /// invalid configuration or TLS setup failure.
    pub fn with_session(config: ApiClientConfig, session: VaultSession) -> Result<Self> {
        let http = build_http_client(&config)?;
        Ok(Self {
            config,
            http,
            session,
            access_token: Zeroizing::new(String::new()),
        })
    }

    /// Unlock the embedded [`VaultSession`] once using the personal vault
    /// passphrase and enrolled device signing key.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`VaultSession::unlock`].
    pub fn unlock_session(
        &mut self,
        passphrase: &Zeroizing<Vec<u8>>,
        device_secret_key: &ed25519_dalek::SigningKey,
        ttl: std::time::Duration,
    ) -> Result<()> {
        self.session.unlock(passphrase, device_secret_key, ttl)
    }

    /// The underlying vault session.
    #[must_use]
    pub fn session(&self) -> &VaultSession {
        &self.session
    }

    /// Whether a non-empty session access token is currently cached in RAM.
    #[must_use]
    pub fn has_access_token(&self) -> bool {
        !self.access_token.as_str().is_empty()
    }

    /// Sign a DPoP proof for the given method/path/query/body using the
    /// cached bearer token, synchronously. The signing key is unwrapped into a
    /// locally scoped buffer inside [`VaultSession::sign_dpop_proof`] and
    /// dropped before this call returns — never held across an `.await`.
    fn sign_proof(
        &mut self,
        method: &str,
        path: &str,
        query: Option<&str>,
        body: &[u8],
    ) -> Result<String> {
        let request = SignDpopRequest {
            method,
            path,
            query,
            body,
            bearer_token: self.access_token.as_str(),
            device_id: &self.config.device_id,
            now: now_seconds(),
        };
        self.session.sign_dpop_proof(request)
    }

    /// Build the header map for an authenticated request, rejecting duplicate
    /// `Authorization` / `X-Veil-DPoP` headers before any request is issued.
    ///
    /// When `bootstrap` is `true` (login only), the static server-wide bearer
    /// from [`ApiClientConfig::with_bootstrap_bearer`] is used in place of the
    /// (possibly empty) session token, and no `X-Veil-DPoP` proof is emitted
    /// (the server's login route accepts the static bearer alone).
    fn build_auth_headers(
        &mut self,
        method: &str,
        path: &str,
        query: Option<&str>,
        body: &[u8],
        bootstrap: bool,
    ) -> Result<HeaderMap> {
        let mut map = HeaderMap::new();
        let auth_name = HeaderName::from_bytes(dpop::AUTHORIZATION_HEADER_NAME.as_bytes())
            .map_err(|_| CliError::dpop_rejected("invalid-header-name"))?;
        if bootstrap {
            let bearer_raw = self
                .config
                .bootstrap_bearer
                .as_ref()
                .ok_or(CliError::InvalidConfig("missing-bootstrap-bearer"))?;
            let mut bearer = HeaderValue::from_str(&format!("Bearer {}", bearer_raw.as_str()))
                .map_err(|_| CliError::dpop_rejected("invalid-bearer-header"))?;
            bearer.set_sensitive(true);
            map.append(auth_name, bearer);
            // Bootstrap login carries exactly one Authorization header and no
            // session X-Veil-DPoP proof.
            if map.get_all(dpop::AUTHORIZATION_HEADER_NAME).iter().count() != 1
                || map.get_all(DPOP_HEADER_NAME).iter().count() != 0
            {
                return Err(CliError::dpop_rejected("invalid-bootstrap-headers"));
            }
        } else {
            self.ensure_session_active()?;
            if self.access_token.as_str().trim().is_empty() {
                return Err(CliError::dpop_rejected("missing-bearer-token"));
            }
            let proof = self.sign_proof(method, path, query, body)?;
            let mut bearer =
                HeaderValue::from_str(&format!("Bearer {}", self.access_token.as_str()))
                    .map_err(|_| CliError::dpop_rejected("invalid-bearer-header"))?;
            bearer.set_sensitive(true);
            let mut dpop = HeaderValue::from_str(&proof)
                .map_err(|_| CliError::dpop_rejected("invalid-dpop-header"))?;
            dpop.set_sensitive(true);
            let dpop_name = HeaderName::from_bytes(DPOP_HEADER_NAME.as_bytes())
                .map_err(|_| CliError::dpop_rejected("invalid-header-name"))?;
            map.append(auth_name, bearer);
            map.append(dpop_name, dpop);
            // Duplicate-header rejection preflight (fails closed before
            // sending). Borrowing count checks only — no unzeroized heap
            // copies of header values are ever allocated.
            if map.get_all(dpop::AUTHORIZATION_HEADER_NAME).iter().count() != 1
                || map.get_all(DPOP_HEADER_NAME).iter().count() != 1
            {
                return Err(CliError::dpop_rejected("duplicate-auth-header"));
            }
        }
        Ok(map)
    }

    /// Fail closed unless the local vault session is unlocked AND its TTL has
    /// not expired. Used by EVERY public client operation before any proof is
    /// signed, so locked/expired states never reach the network.
    fn ensure_session_active(&mut self) -> Result<()> {
        // `ttl_seconds()` returns 0 for both locked and expired sessions, so
        // this single check rejects both terminal states before any signing.
        if self.session.ttl_seconds() == 0 {
            return match self.session.state() {
                crate::vault_session::VaultState::Locked => Err(CliError::VaultSessionLocked),
                crate::vault_session::VaultState::Unlocked => {
                    self.lock_session();
                    Err(CliError::VaultSessionExpired)
                }
            };
        }
        Ok(())
    }

    /// Perform an authenticated request and map the response.
    async fn send_authenticated(
        &mut self,
        method: reqwest::Method,
        path: &str,
        query: Option<&str>,
        body: Zeroizing<Vec<u8>>,
        bootstrap: bool,
    ) -> Result<serde_json::Value> {
        // NOTE: no unconditional `ensure_session_active()` here — the bootstrap
        // login path must work while the vault session is still locked (Step 1
        // precedes Step 3 unlock). [`Self::build_auth_headers`] fails closed
        // for every non-bootstrap operation instead.
        let url = self.resolve_url(path, query)?;
        let headers = self.build_auth_headers(method.as_str(), path, query, &body, bootstrap)?;
        // reqwest 0.12's `Body` only implements `From<Vec<u8>>` (not
        // `From<Zeroizing<Vec<u8>>>`), so the zeroizing buffer is handed over
        // as a plain `Vec<u8>` at this final serialization boundary; the
        // transport copies it into the request body and the local zeroizing
        // buffer is dropped/zeroized by its own `Drop` impl.
        let request = self
            .http
            .request(method, url)
            .headers(headers)
            .body(body.to_vec());
        let response = request
            .send()
            .await
            .map_err(|_| CliError::TransportFailed)?;
        map_response(&mut self.session, &mut self.access_token, response).await
    }

    /// Resolve an origin-form path (and optional query) against the base URL.
    fn resolve_url(&self, path: &str, query: Option<&str>) -> Result<reqwest::Url> {
        let mut url = self
            .config
            .base_url
            .join(path)
            .map_err(|_| CliError::InvalidConfig("invalid-base-url"))?;
        if let Some(query) = query.filter(|q| !q.is_empty()) {
            url.set_query(Some(query));
        }
        Ok(url)
    }

    /// Lock the local vault session (zeroize every secret buffer).
    pub fn lock_session(&mut self) {
        self.session.lock();
        self.access_token.zeroize();
        self.access_token = Zeroizing::new(String::new());
    }

    /// Seal session-scoped key material (workspace/document keys) under the
    /// unlocked session capability.
    ///
    /// Delegates to [`VaultSession::seal_session_key`] after
    /// [`ensure_session_active`](Self::ensure_session_active), so a locked
    /// session fails closed with [`CliError::VaultSessionLocked`] and an
    /// expired session transitions to locked (zeroizing the cached access
    /// token) with [`CliError::VaultSessionExpired`].
    ///
    /// # Errors
    ///
    /// Propagates any error from [`VaultSession::seal_session_key`].
    pub fn seal_session_key(&mut self, key_bytes: &[u8]) -> Result<Vec<u8>> {
        self.ensure_session_active()?;
        self.session.seal_session_key(key_bytes)
    }

    /// Unwrap a sealed session-scoped key, handing the plaintext to `operation`
    /// inside a locally scoped [`Zeroizing`] buffer that is zeroized when the
    /// closure returns.
    ///
    /// The unwrap happens synchronously before the closure runs — no unwrapped
    /// key material is ever held across an `.await` point.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`VaultSession::unwrap_session_key`].
    pub fn unwrap_session_key<T>(
        &mut self,
        sealed: &[u8],
        operation: impl FnOnce(Zeroizing<Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        self.ensure_session_active()?;
        self.session.unwrap_session_key(sealed, operation)
    }

    /// Intentional alias of [`unwrap_session_key`](Self::unwrap_session_key):
    /// both methods perform the identical session-scoped AES-256-GCM open and
    /// are kept as a stable public pair for readability at call sites that
    /// reason about sealed document/workspace blobs versus session keys.
    ///
    /// Sealed blob layout: `nonce (12) || ciphertext || tag (16)` with
    /// `SEAL_AAD` as associated data (see [`seal_session_key`]).
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active) or with
    /// [`CliError::VaultSecretZeroizationFailed`] when the blob fails to
    /// authenticate.
    pub fn open_sealed_blob<T>(
        &mut self,
        sealed: &[u8],
        operation: impl FnOnce(Zeroizing<Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        self.unwrap_session_key(sealed, operation)
    }

    /// Run `operation` with the session-scoped unwrap capability as a borrow
    /// scoped to the closure. The capability is never held across an `.await`.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`VaultSession::with_unwrapped_capability`].
    pub fn with_unwrapped_capability<T>(
        &mut self,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.ensure_session_active()?;
        self.session.with_unwrapped_capability(operation)
    }

    /// Run `operation` with the session's device Ed25519 signing key unwrapped
    /// into a locally scoped buffer, then zeroized on return.
    ///
    /// # Errors
    ///
    /// Propagates any error from [`VaultSession::with_device_signing_key`].
    pub fn with_device_signing_key<T>(
        &mut self,
        operation: impl FnOnce(&ed25519_dalek::SigningKey) -> Result<T>,
    ) -> Result<T> {
        self.ensure_session_active()?;
        self.session.with_device_signing_key(operation)
    }

    /// Send an auto-DPoP authenticated request: exactly one `Authorization:
    /// Bearer` header and exactly one `X-Veil-DPoP` proof signed by the
    /// enrolled device key.
    ///
    /// The bootstrap bearer path is unreachable from this method — callers
    /// cannot bypass `X-Veil-DPoP` signing or reuse the login bootstrap token.
    /// A `403 DPOP_DEVICE_MISMATCH` locks the local session, zeroizes the
    /// cached access token, and surfaces [`CliError::DpopDeviceMismatch`] with
    /// no retry and no unsigned fallback.
    ///
    /// # Errors
    ///
    /// [`CliError::VaultSessionLocked`] / [`CliError::VaultSessionExpired`]
    /// for terminal session states, [`CliError::DpopDeviceMismatch`] on a
    /// device mismatch, [`CliError::ApiError`] on a typed server error, and
    /// [`CliError::TransportFailed`] on a transport failure.
    pub async fn send_authenticated_request(
        &mut self,
        method: reqwest::Method,
        path: &str,
        query: Option<&str>,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<serde_json::Value> {
        self.send_authenticated(method, path, query, body, false)
            .await
    }

    /// Store a session access token in a zeroizing buffer.
    pub fn set_access_token(&mut self, token: Zeroizing<String>) {
        self.access_token = token;
    }

    /// Extract the `access_token` field from a JSON response into a zeroizing
    /// buffer.
    fn extract_token(json: &serde_json::Value) -> Result<Zeroizing<String>> {
        let token = json
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CliError::verification_failed("missing-access-token"))?;
        Ok(Zeroizing::new(token.to_owned()))
    }

    /// `POST /v1/auth/login` — exchange credentials for a session token.
    ///
    /// The server's `require_bearer` middleware requires the static
    /// server-wide bearer token on the login route, so this request carries
    /// exactly one `Authorization: Bearer <bootstrap>` header (configured via
    /// [`ApiClientConfig::with_bootstrap_bearer`]) and no session `X-Veil-DPoP`
    /// proof. The session token is swapped in on success.
    ///
    /// # Errors
    ///
    /// [`CliError::ApiError`] on a typed server error response,
    /// [`CliError::TransportFailed`] on a transport failure.
    pub async fn login(
        &mut self,
        handle: &str,
        password: &Zeroizing<String>,
    ) -> Result<serde_json::Value> {
        let body = serde_json::json!({
            "handle": handle,
            "password": password.as_str(),
        });
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| CliError::verification_failed("serialize-login-body"))?;
        let json = self
            .send_authenticated(
                reqwest::Method::POST,
                auth_routes::LOGIN,
                None,
                Zeroizing::new(bytes),
                true,
            )
            .await?;
        let token = Self::extract_token(&json)?;
        self.set_access_token(token);
        Ok(json)
    }

    /// `POST /v1/auth/totp/confirm` — verify the first TOTP code.
    ///
    /// # Errors
    ///
    /// [`CliError::ApiError`] on a typed server error response.
    pub async fn confirm_totp(&mut self, code: &Zeroizing<String>) -> Result<serde_json::Value> {
        let body = serde_json::json!({ "code": code.as_str() });
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| CliError::verification_failed("serialize-totp-body"))?;
        self.send_authenticated(
            reqwest::Method::POST,
            auth_routes::TOTP_CONFIRM,
            None,
            Zeroizing::new(bytes),
            false,
        )
        .await
    }

    /// `POST /v1/auth/totp/step-up` — mint a step-up token with a bounded TTL
    /// (`1..=300` seconds, enforced server-side).
    ///
    /// # Errors
    ///
    /// [`CliError::ApiError`] on a typed server error response.
    pub async fn step_up_totp(
        &mut self,
        code: &Zeroizing<String>,
        ttl_seconds: u64,
    ) -> Result<serde_json::Value> {
        let body = serde_json::json!({
            "code": code.as_str(),
            "ttl_seconds": ttl_seconds,
        });
        let bytes = serde_json::to_vec(&body)
            .map_err(|_| CliError::verification_failed("serialize-totp-body"))?;
        self.send_authenticated(
            reqwest::Method::POST,
            auth_routes::TOTP_STEP_UP,
            None,
            Zeroizing::new(bytes),
            false,
        )
        .await
    }

    /// `POST /v1/auth/refresh` — rotate the session token, presenting either a
    /// TOTP `code` in the body or an `X-Veil-Step-Up` header token.
    ///
    /// # Errors
    ///
    /// [`CliError::ApiError`] on a typed server error response.
    pub async fn refresh(
        &mut self,
        code: Option<&Zeroizing<String>>,
        step_up: Option<&str>,
    ) -> Result<serde_json::Value> {
        self.ensure_session_active()?;
        let body = match code {
            Some(code) => serde_json::json!({ "code": code.as_str() }),
            None => serde_json::json!({}),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&body)
                .map_err(|_| CliError::verification_failed("serialize-refresh-body"))?,
        );
        let mut headers =
            self.build_auth_headers("POST", auth_routes::REFRESH, None, &bytes, false)?;
        if let Some(step_up) = step_up {
            if step_up.trim().is_empty() {
                return Err(CliError::dpop_rejected("invalid-step-up-header"));
            }
            let name = HeaderName::from_bytes(STEP_UP_HEADER_NAME.as_bytes())
                .map_err(|_| CliError::dpop_rejected("invalid-header-name"))?;
            let mut value = HeaderValue::from_str(step_up)
                .map_err(|_| CliError::dpop_rejected("invalid-step-up-header"))?;
            value.set_sensitive(true);
            headers.append(name, value);
        }
        let url = self.resolve_url(auth_routes::REFRESH, None)?;
        let response = self
            .http
            .post(url)
            .headers(headers)
            // See `send_authenticated`: `Body: From<Vec<u8>>` is the only
            // byte-buffer conversion reqwest 0.12 offers.
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|_| CliError::TransportFailed)?;
        let json = map_response(&mut self.session, &mut self.access_token, response).await?;
        let token = Self::extract_token(&json)?;
        self.set_access_token(token);
        Ok(json)
    }

    /// `POST /v1/auth/logout` — revoke the session (expects `204`), then lock
    /// the local session.
    ///
    /// Routed through the same response-mapping seam as every other call: a
    /// `403 DPOP_DEVICE_MISMATCH` locks the local session and surfaces
    /// [`CliError::DpopDeviceMismatch`], never falling back to an unsigned
    /// bearer request.
    ///
    /// # Errors
    ///
    /// [`CliError::ApiError`] on a typed server error response (204 is the only
    /// success status), [`CliError::DpopDeviceMismatch`] on a device mismatch.
    pub async fn logout(
        &mut self,
        code: Option<&Zeroizing<String>>,
        step_up: Option<&str>,
    ) -> Result<()> {
        self.ensure_session_active()?;
        let body = match code {
            Some(code) => serde_json::json!({ "code": code.as_str() }),
            None => serde_json::json!({}),
        };
        let bytes = Zeroizing::new(
            serde_json::to_vec(&body)
                .map_err(|_| CliError::verification_failed("serialize-logout-body"))?,
        );
        let mut headers =
            self.build_auth_headers("POST", auth_routes::LOGOUT, None, &bytes, false)?;
        if let Some(step_up) = step_up {
            if step_up.trim().is_empty() {
                return Err(CliError::dpop_rejected("invalid-step-up-header"));
            }
            let name = HeaderName::from_bytes(STEP_UP_HEADER_NAME.as_bytes())
                .map_err(|_| CliError::dpop_rejected("invalid-header-name"))?;
            let mut value = HeaderValue::from_str(step_up)
                .map_err(|_| CliError::dpop_rejected("invalid-step-up-header"))?;
            value.set_sensitive(true);
            headers.append(name, value);
        }
        let url = self.resolve_url(auth_routes::LOGOUT, None)?;
        let response = self
            .http
            .post(url)
            .headers(headers)
            // See `send_authenticated`: `Body: From<Vec<u8>>` is the only
            // byte-buffer conversion reqwest 0.12 offers.
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|_| CliError::TransportFailed)?;
        let status = response.status();
        // Consume the body through the shared mapping seam so a 403
        // DPOP_DEVICE_MISMATCH locks the session; 204 is the only success.
        let _json = map_response(&mut self.session, &mut self.access_token, response).await?;
        if status.as_u16() == 204 {
            self.lock_session();
            return Ok(());
        }
        Err(CliError::ApiError {
            status: status.as_u16(),
            code: String::new(),
        })
    }
}

/// Current Unix seconds.
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    fn config(base: &str) -> ApiClientConfig {
        // `expect` is denied crate-wide (workspace lints), even in tests; the
        // `clippy::panic` allow is scoped to this single test-fixture seam.
        #[allow(clippy::panic)]
        match ApiClientConfig::new(base, None, "device-alpha") {
            Ok(cfg) => cfg,
            Err(_) => {
                panic!("test fixture config must be valid");
            }
        }
    }

    #[test]
    fn rejects_empty_base_url() {
        assert!(matches!(
            ApiClientConfig::new("", None, "device-alpha"),
            Err(CliError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_non_http_scheme() {
        assert!(matches!(
            ApiClientConfig::new("ftp://example.com", None, "device-alpha"),
            Err(CliError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_embedded_userinfo() {
        assert!(matches!(
            ApiClientConfig::new("https://user:pass@example.com", None, "device-alpha"),
            Err(CliError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_base_url_path_prefix() {
        assert!(matches!(
            ApiClientConfig::new("https://example.com/api/", None, "device-alpha"),
            Err(CliError::InvalidConfig("base-url-path-prefix"))
        ));
    }

    #[test]
    fn rejects_empty_device_id() {
        assert!(matches!(
            ApiClientConfig::new("https://example.com", None, "  "),
            Err(CliError::InvalidConfig(_))
        ));
    }

    #[test]
    fn accepts_valid_http_and_https() {
        assert!(ApiClientConfig::new("https://example.com", None, "d").is_ok());
        assert!(ApiClientConfig::new("http://example.com", None, "d").is_ok());
    }

    #[test]
    fn rejects_empty_ca_pem() {
        assert!(matches!(
            ApiClientConfig::new("https://example.com", Some(Vec::new()), "d"),
            Err(CliError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_garbage_ca_pem() {
        assert!(matches!(
            ApiClientConfig::new("https://example.com", Some(b"not a pem".to_vec()), "d"),
            Err(CliError::InvalidConfig(_))
        ));
    }

    #[test]
    fn rejects_blank_bootstrap_bearer() {
        assert!(matches!(
            ApiClientConfig::with_bootstrap_bearer("https://example.com", None, "d", Some("   ")),
            Err(CliError::InvalidConfig("empty-bootstrap-bearer"))
        ));
    }

    #[test]
    fn locked_session_fails_closed_for_authenticated_request() {
        // A freshly constructed client has a locked session; building auth
        // headers must fail closed with VaultSessionLocked.
        let mut client = match VeilApiClient::new(config("https://example.com")) {
            Ok(client) => client,
            Err(_) => return,
        };
        let result = client.build_auth_headers("POST", auth_routes::LOGIN, None, b"{}", false);
        assert!(matches!(result, Err(CliError::VaultSessionLocked)));
    }

    #[test]
    fn debug_output_never_leaks_token() {
        let mut client = match VeilApiClient::new(config("https://example.com")) {
            Ok(client) => client,
            Err(_) => return,
        };
        client.set_access_token(Zeroizing::new("super-secret-token".to_owned()));
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("super-secret-token"));
    }

    #[test]
    fn debug_output_never_leaks_bootstrap_bearer() {
        let cfg = match ApiClientConfig::with_bootstrap_bearer(
            "https://example.com",
            None,
            "d",
            Some("static-server-bearer"),
        ) {
            Ok(cfg) => cfg,
            Err(_) => return,
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("static-server-bearer"));
        assert!(dbg.contains("bootstrap_bearer"));
    }

    /// Build a `reqwest::Response` for unit tests WITHOUT any network access:
    /// reqwest's `From<http::Response<T>>` only accepts bodies convertible
    /// into `reqwest::Body`, so the axum body type is re-expressed as a
    /// `Vec<u8>` body here. `expect` is denied crate-wide, so the builder is
    /// matched explicitly.
    fn test_response(status: u16, body: &'static str) -> reqwest::Response {
        let built = axum::http::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(body.as_bytes().to_vec());
        #[allow(clippy::panic)]
        match built {
            Ok(built) => reqwest::Response::from(built),
            Err(_) => {
                panic!("test response builder must accept a static status/body");
            }
        }
    }

    #[test]
    fn resolve_url_joins_without_double_slash() {
        let client = match VeilApiClient::new(config("http://127.0.0.1:8080")) {
            Ok(client) => client,
            Err(_) => return,
        };
        let resolved = client.resolve_url(auth_routes::LOGIN, None);
        assert_eq!(
            resolved.as_ref().map(reqwest::Url::as_str),
            Ok("http://127.0.0.1:8080/v1/auth/login")
        );
        let with_query = client.resolve_url(auth_routes::REFRESH, Some("a=1"));
        assert_eq!(
            with_query.as_ref().map(reqwest::Url::as_str),
            Ok("http://127.0.0.1:8080/v1/auth/refresh?a=1")
        );
    }

    #[test]
    fn bootstrap_headers_allow_single_authorization_without_dpop() {
        let cfg = match ApiClientConfig::with_bootstrap_bearer(
            "https://example.com",
            None,
            "device-alpha",
            Some("bootstrap-secret"),
        ) {
            Ok(cfg) => cfg,
            Err(_) => return,
        };
        let mut client = match VeilApiClient::new(cfg) {
            Ok(client) => client,
            Err(_) => return,
        };
        let headers = client.build_auth_headers("POST", auth_routes::LOGIN, None, b"{}", true);
        assert!(headers.is_ok());
        if let Ok(headers) = headers {
            assert_eq!(
                headers
                    .get_all(dpop::AUTHORIZATION_HEADER_NAME)
                    .iter()
                    .count(),
                1
            );
            assert_eq!(headers.get_all(DPOP_HEADER_NAME).iter().count(), 0);
        }
    }

    #[test]
    fn bootstrap_headers_fail_closed_when_bearer_missing() {
        let mut client = match VeilApiClient::new(config("https://example.com")) {
            Ok(client) => client,
            Err(_) => return,
        };
        let result = client.build_auth_headers("POST", auth_routes::LOGIN, None, b"{}", true);
        assert!(matches!(
            result,
            Err(CliError::InvalidConfig("missing-bootstrap-bearer"))
        ));
    }

    #[tokio::test]
    async fn map_response_device_mismatch_locks_session() {
        let mut session = VaultSession::new();
        let mut token = Zeroizing::new("secret-access-token".to_owned());
        let response = test_response(403, r#"{"error":"DPOP_DEVICE_MISMATCH"}"#);
        let result = map_response(&mut session, &mut token, response).await;
        assert!(matches!(result, Err(CliError::DpopDeviceMismatch)));
        assert_eq!(session.state(), crate::vault_session::VaultState::Locked);
        assert!(token.is_empty());
    }

    #[tokio::test]
    async fn map_response_maps_typed_api_error() {
        let mut session = VaultSession::new();
        let mut token = Zeroizing::new("secret-access-token".to_owned());
        let response = test_response(401, r#"{"error":"UNAUTHORIZED"}"#);
        let result = map_response(&mut session, &mut token, response).await;
        assert!(matches!(
            result,
            Err(CliError::ApiError { status: 401, .. })
        ));
    }
}
