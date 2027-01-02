//! `X-Veil-DPoP` device-binding proof verification (story #76, 03 §2.4).
//!
//! Implements the critical DPoP verification order mandated by
//! `docs/architecture/03-server-api-and-storage-design.md` §2.4:
//!
//! 1. Reject duplicate `Authorization` or duplicate `X-Veil-DPoP` headers.
//! 2. Canonicalize the HTTP method + RFC 3986 path/query (rejecting invalid
//!    `%XX` escapes and empty `&` query segments).
//! 3. Bind the trimmed Bearer token and the request-body SHA-256 digest into
//!    the signed proof HTM/HTU/HPA/HBX message.
//! 4. Enforce the shared ±60s clock-skew bound via
//!    [`crate::store::validate_dpop_clock_skew`].
//! 5. Resolve the session, require `sessions.device_id`, and reject a proof
//!    whose bound `device_id` mismatches the session's with
//!    [`ErrorCode::DpopDeviceMismatch`] (HTTP 403).
//! 6. Require the enrolled device row to exist and be
//!    [`crate::store::DeviceStatus::Active`].
//! 7. Call [`crate::verify::verify_dpop_proof_strict`] STRICTLY BEFORE
//!    [`crate::store::DpopNonceStore::record_nonce`] — a failed proof never
//!    consumes or shadows a nonce.
//! 8. Record the proof nonce through the store (replay of a retained nonce
//!    fails closed with [`ErrorCode::Conflict`]).
//!
//! On success the verified [`VerifiedDevice`] is inserted into the request
//! extensions so every downstream ABAC policy site can bind to the exact
//! device record. Secrets (bearer tokens, nonces, private keys) are never
//! logged or returned in error bodies.

use axum::http::{HeaderMap, Method, Uri};
use sha2::{Digest as _, Sha256};
use veil_core::DeviceId;
use zeroize::Zeroizing;

use crate::error::{ErrorCode, Result, ServerError};
use crate::store::{
    validate_dpop_clock_skew, validate_dpop_nonce, DevicePublicKeyRecord, DeviceStatus,
    DynAccountIdentityStore, DynDpopNonceStore, DynSessionStore, SessionRecord,
};
use crate::types::SessionTokenHash;
use crate::verify::verify_dpop_proof_strict;

/// The DPoP proof header name (03 §2.4).
pub const DPOP_HEADER: axum::http::HeaderName = axum::http::HeaderName::from_static("x-veil-dpop");

/// The `X-Veil-Step-Up` header name carrying a single-use TOTP step-up token
/// for mandatory-TOTP routes (`/v1/auth/refresh`, `/v1/auth/logout`,
/// `/v1/auth/totp/enroll`, `/v1/auth/totp/confirm`,
/// `/v1/auth/totp/step-up`).
pub const STEP_UP_HEADER: axum::http::HeaderName =
    axum::http::HeaderName::from_static("x-veil-step-up");

/// Hard bound (bytes) on a single `X-Veil-DPoP` header value before any
/// parsing or decoding happens, so oversized headers never trigger expensive
/// work.
pub const MAX_DPOP_HEADER_BYTES: usize = 4096;

/// Bound on the number of header values accepted for a single header name.
/// Anything above this count fails closed as a duplicate-header attack.
const MAX_HEADER_VALUES: usize = 2;

/// The request extension key under which the verified device record is inserted
/// for downstream ABAC policy evaluation.
pub const VERIFIED_DEVICE_EXTENSION: &str = "veil.verified_device";

/// A verified DPoP-bound device, attached to request extensions after
/// successful proof verification.
#[derive(Clone)]
pub struct VerifiedDevice {
    /// The bound, server-validated device identifier.
    device_id: DeviceId,
    /// The verified enrolled device public-key row (status `Active`).
    record: DevicePublicKeyRecord,
}

impl VerifiedDevice {
    /// Construct a verified device binding (internal: only the DPoP pipeline
    /// produces these).
    fn new(device_id: DeviceId, record: DevicePublicKeyRecord) -> Self {
        Self { device_id, record }
    }

    /// The bound device identifier.
    #[must_use]
    pub fn device_id(&self) -> &DeviceId {
        &self.device_id
    }

    /// The verified enrolled device public-key row.
    #[must_use]
    pub fn record(&self) -> &DevicePublicKeyRecord {
        &self.record
    }
}

impl std::fmt::Debug for VerifiedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedDevice")
            .field("device_id", &self.device_id)
            .field("status", &self.record.status)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Header extraction
// ---------------------------------------------------------------------------

/// Extract exactly one `Authorization` and one `X-Veil-DPoP` header value.
///
/// Duplicate headers (or a missing DPoP header) fail closed with
/// [`ErrorCode::Unauthorized`]. Header values must be valid visible ASCII;
/// oversized values are rejected before decoding. An empty (or whitespace-only)
/// `X-Veil-DPoP` header is rejected exactly like a missing one, so a device-bound
/// session can never be reached with a blank proof header.
///
/// # Errors
///
/// [`ErrorCode::Unauthorized`] on duplicate, missing, empty, oversized, or
/// non-ASCII header values. The error never carries the rejected values.
pub fn extract_single_headers(headers: &HeaderMap) -> Result<(String, String)> {
    let authorization = single_header(headers, axum::http::header::AUTHORIZATION.as_str())?;
    let dpop = single_header(headers, DPOP_HEADER.as_str())?;
    if dpop.is_empty() {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    Ok((authorization, dpop))
}

/// Extract exactly one non-empty header value by (lowercase) name, rejecting
/// duplicates, missing values, empty values, oversized values, and non-visible-
/// ASCII content.
fn single_header(headers: &HeaderMap, name: &str) -> Result<String> {
    let mut found: Option<String> = None;
    let mut count = 0usize;
    for (hdr_name, value) in headers {
        if !hdr_name.as_str().eq_ignore_ascii_case(name) {
            continue;
        }
        count += 1;
        if count > MAX_HEADER_VALUES || found.is_some() {
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        let raw = value.as_bytes();
        if raw.is_empty() || raw.len() > MAX_DPOP_HEADER_BYTES {
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        if !raw.iter().all(|b| !b.is_ascii_control() && *b != b'\x7f') {
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        let trimmed = std::str::from_utf8(raw)
            .map_err(|_| ServerError::new(ErrorCode::Unauthorized))?
            .trim();
        if trimmed.is_empty() {
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        found = Some(trimmed.to_owned());
    }
    found.ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))
}

// ---------------------------------------------------------------------------
// Bearer token parsing
// ---------------------------------------------------------------------------

/// Parse a single `Authorization` header value into the trimmed Bearer token.
///
/// The token must be present, non-empty after trimming, and must not itself
/// contain whitespace.
///
/// # Errors
///
/// [`ErrorCode::Unauthorized`] on malformed or empty credentials.
pub fn parse_bearer_token(authorization: &str) -> Result<String> {
    let trimmed = authorization.trim();
    let (scheme, token) = trimmed
        .split_once(' ')
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    let token = token.trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    Ok(token.to_owned())
}

// ---------------------------------------------------------------------------
// RFC 3986 canonicalization
// ----------------------------------------------------------------

/// Validate an RFC 3986 percent-encoded string: every `%` must be followed by
/// exactly two ASCII hex digits.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] on invalid or truncated `%XX` escapes. The
/// error never carries the rejected input.
fn validate_percent_encoding(s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(ServerError::new(ErrorCode::InvalidInput));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Canonicalize an RFC 3986 query string for proof binding.
///
/// The query is split on `&`; every segment must be non-empty (empty segments
/// fail closed) and every segment must carry only valid `%XX` escapes. Segments
/// are kept in wire order — reordering would change the request's semantics
/// for servers that treat query parameters as ordered.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] on empty `&` segments or invalid `%XX` escapes.
pub fn canonicalize_query(query: Option<&str>) -> Result<String> {
    let Some(query) = query else {
        return Ok(String::new());
    };
    let mut canonical = String::with_capacity(query.len());
    for (idx, segment) in query.split('&').enumerate() {
        if segment.is_empty() {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        validate_percent_encoding(segment)?;
        if idx > 0 {
            canonical.push('&');
        }
        canonical.push_str(segment);
    }
    Ok(canonical)
}

/// Canonicalize the request target (path + query) for the proof's HPA claim.
///
/// The path must start with `/` (an origin-form request target) and contain
/// only valid `%XX` escapes; the query, when present, must have no empty `&`
/// segments. The returned string is the exact value the proof must bind.
///
/// # Errors
///
/// [`ErrorCode::InvalidInput`] on a malformed target, invalid `%XX` escapes,
/// or empty query segments.
pub fn canonicalize_request_target(uri: &Uri) -> Result<String> {
    let path = uri.path();
    if !path.starts_with('/') {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    validate_percent_encoding(path)?;
    let query = canonicalize_query(uri.query())?;
    Ok(match uri.query() {
        Some(_) => format!("{path}?{query}"),
        None => path.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Proof binding
// ----------------------------------------------------------------

/// Compute the SHA-256 hex digest of the request body (the proof's HBX claim).
#[must_use]
pub fn body_sha256_hex(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    hex::encode(digest)
}

/// Compute the trimmed Bearer token's SHA-256 hex digest, bound into the
/// signed proof message.
#[must_use]
pub fn bearer_token_sha256_hex(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    hex::encode(digest)
}

/// The decoded, format-validated DPoP proof claims.
#[derive(Clone)]
pub struct DpopProofClaims {
    /// Proof-bound device identifier (wire string, validated).
    pub device_id: String,
    /// Proof `iat` timestamp (seconds since the Unix epoch).
    pub iat: u64,
    /// Proof nonce claim.
    pub nonce: String,
    /// Bound HTTP method (uppercased ASCII token).
    pub method: String,
    /// Bound canonical request target (path + optional query).
    pub target: String,
    /// Bound SHA-256 hex digest of the trimmed Bearer token.
    pub access_token_hash: String,
    /// Bound SHA-256 hex digest of the request body.
    pub body_hash: String,
    /// Raw signature bytes (64).
    pub signature: [u8; 64],
    /// Raw signer public key bytes (32), as supplied by the client.
    pub public_key: [u8; 32],
}

/// Decode a base64url-encoded DPoP proof payload and validate its shape.
///
/// The payload must be a JSON object carrying `device_id`, `iat`, `nonce`,
/// `htm`, `htu`, `htb`, `ath`, `jkt` (or `kid`), and `sig` claims. This
/// function validates presence, types, and bounds only — cryptographic
/// verification happens strictly later via
/// [`crate::verify::verify_dpop_proof_strict`].
///
/// # Errors
///
/// [`ErrorCode::Unauthorized`] on malformed base64url, non-JSON, or
/// missing/oversized claims. The error never carries the rejected proof.
pub fn decode_proof_payload(payload: &str) -> Result<DpopProofClaims> {
    if payload.len() > MAX_DPOP_HEADER_BYTES {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    let decoded =
        base64url_decode(payload).ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let value: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| ServerError::new(ErrorCode::Unauthorized))?;
    let obj = value
        .as_object()
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;

    let device_id = obj
        .get("device_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    if device_id.is_empty() || device_id.len() > veil_core::MAX_ID_LEN {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    let iat = obj
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let nonce = obj
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    validate_dpop_nonce(nonce)?;
    let method = obj
        .get("htm")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let target = obj
        .get("htu")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let body_hash = obj
        .get("htb")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let access_token_hash = obj
        .get("ath")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let signature =
        hex_bytes(obj.get("sig"), 64).ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    let public_key = hex_bytes(obj.get("jkt"), 32)
        .or_else(|| hex_bytes(obj.get("kid"), 32))
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;

    Ok(DpopProofClaims {
        device_id: device_id.to_owned(),
        iat,
        nonce: nonce.to_owned(),
        method: method.to_owned(),
        target: target.to_owned(),
        access_token_hash: access_token_hash.to_owned(),
        body_hash: body_hash.to_owned(),
        signature,
        public_key,
    })
}

/// Decode a lowercase-hex claim into exactly `len` bytes.
fn hex_bytes<const N: usize>(value: Option<&serde_json::Value>, len: usize) -> Option<[u8; N]> {
    let raw = value?.as_str()?;
    if raw.len() != len * 2 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(raw).ok()?;
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// The RFC 4648 §5 "base64url" alphabet (unreserved, URL/filename safe).
const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Reverse table: ASCII byte => 6-bit value, or `None` for non-alphabet bytes.
/// The standard base64 `+`/`/` characters are deliberately absent so that
/// non-base64url payloads fail closed instead of being accepted.
const B64URL_REVERSE: [Option<u8>; 256] = {
    let mut table = [None; 256];
    let mut i = 0;
    while i < 64 {
        table[B64URL_ALPHABET[i] as usize] = Some(i as u8);
        i += 1;
    }
    table
};

/// Decode a base64url string using the RFC 4648 §5 `-_` alphabet.
///
/// Canonical form is required: `+` and `/` are rejected, padding (`=`) is
/// rejected (Veil proofs are always unpadded), and any non-zero trailing bits in
/// the final partial sextet are rejected so a payload has exactly one encoding.
fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    // A padded or over-long input is never canonical base64url.
    if bytes.contains(&b'=') {
        return None;
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 1);
    for &b in bytes {
        let idx = B64URL_REVERSE[b as usize]?;
        acc = (acc << 6) | u32::from(idx);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // Reject non-canonical trailing bits: the leftover bits of the final sextet
    // must all be zero.
    let leftover_mask = if bits == 0 { 0 } else { (1u32 << bits) - 1 };
    if leftover_mask & acc != 0 {
        return None;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Full verification pipeline (03 §2.4 critical order)
// ----------------------------------------------------------------

/// Inputs to the DPoP verification pipeline.
pub struct DpopVerification<'a> {
    /// Raw request headers (must carry exactly one `Authorization` and one
    /// `X-Veil-DPoP`).
    pub headers: &'a HeaderMap,
    /// The request method.
    pub method: &'a Method,
    /// The request URI (origin-form target).
    pub uri: &'a Uri,
    /// The (already body-capped) request body bytes.
    pub body: &'a [u8],
    /// Server "now" in seconds since the Unix epoch.
    pub now: u64,
}

/// The outcome of a successful DPoP verification.
#[derive(Debug)]
pub struct DpopVerificationOutput {
    /// The verified device binding for request extensions / ABAC evaluation.
    pub verified_device: VerifiedDevice,
    /// The resolved session record.
    pub session: SessionRecord,
}

/// Verify an `X-Veil-DPoP` proof end-to-end, in the exact order mandated by
/// 03 §2.4. The proof's `iat` is validated against the server clock (±60s).
///
/// CRITICAL ORDER: [`verify_dpop_proof_strict`] runs STRICTLY BEFORE
/// [`DynDpopNonceStore::record_nonce`]; a failed proof never consumes or
/// shadows a nonce.
///
/// # Errors
///
/// - [`ErrorCode::Unauthorized`] (401): duplicate/missing headers, malformed
///   proof, clock skew beyond ±60s, or signature verification failure.
/// - [`ErrorCode::InvalidInput`] (400): invalid `%XX` escapes or empty `&`
///   query segments.
/// - [`ErrorCode::DpopDeviceMismatch`] (403): the proof's bound `device_id`
///   does not match the session's enrolled device.
/// - [`ErrorCode::Conflict`] (409): nonce replay against a retained nonce.
pub async fn verify_dpop_request(
    account_identity_store: &dyn DynAccountIdentityStore,
    session_store: &dyn DynSessionStore,
    nonce_store: &dyn DynDpopNonceStore,
    input: DpopVerification<'_>,
) -> Result<DpopVerificationOutput> {
    verify_dpop_request_with_clock(account_identity_store, session_store, nonce_store, input).await
}

/// [`verify_dpop_request`] with an injectable proof `iat` clock, for tests that
/// exercise expired and future-dated proof timestamps deterministically.
///
/// `input.now` is the server "now" in seconds since the Unix epoch and is the
/// single clock the ±60s skew check runs against; there is no second clock here.
pub async fn verify_dpop_request_with_clock(
    account_identity_store: &dyn DynAccountIdentityStore,
    session_store: &dyn DynSessionStore,
    nonce_store: &dyn DynDpopNonceStore,
    input: DpopVerification<'_>,
) -> Result<DpopVerificationOutput> {
    // 1. Duplicate-header rejection (fail closed, 401).
    let (authorization, dpop_payload) = extract_single_headers(input.headers)?;

    // 2. Bearer token: trimmed, single, non-empty.
    let bearer = parse_bearer_token(&authorization)?;

    // 3. Canonicalize the request target (RFC 3986; rejects invalid %XX and
    //    empty & query segments with 400).
    let canonical_target = canonicalize_request_target(input.uri)?;
    let canonical_method = input.method.as_str().to_ascii_uppercase();

    // 4. Bind trimmed Bearer token + body SHA-256.
    let access_token_hash = bearer_token_sha256_hex(&bearer);
    let body_hash = body_sha256_hex(input.body);

    // 5. Decode the proof payload (format/bounds only).
    let claims = decode_proof_payload(&dpop_payload)?;

    // 6. Clock skew: shared ±60s boundary (inclusive), via the shared helper.
    validate_dpop_clock_skew(input.now, claims.iat)?;

    // 7. Resolve the live session by the trimmed Bearer token digest.
    let token_hash = SessionTokenHash::new(&access_token_hash)
        .map_err(|_| ServerError::new(ErrorCode::Unauthorized))?;
    let session = session_store.get_session(&token_hash).await?;

    // 8. Device binding: the session must carry a device and the proof's
    //    device_id must match it (403 DPOP_DEVICE_MISMATCH).
    let session_device = session
        .device_id
        .as_ref()
        .ok_or_else(|| ServerError::new(ErrorCode::DpopDeviceMismatch))?;
    let proof_device =
        DeviceId::new(&claims.device_id).map_err(|_| ServerError::new(ErrorCode::Unauthorized))?;
    if &proof_device != session_device {
        return Err(ServerError::new(ErrorCode::DpopDeviceMismatch));
    }

    // 9. The bound method and target must match the canonical request.
    if claims.method != canonical_method || claims.target != canonical_target {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }

    // 10. The proof must bind the Bearer token digest and body digest.
    if claims.access_token_hash != access_token_hash || claims.body_hash != body_hash {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }

    // 11. Resolve the enrolled device row; require Active status.
    let record = account_identity_store
        .get_device_public_key(session.account_id, session_device)
        .await?;
    if record.status != DeviceStatus::Active {
        return Err(ServerError::new(ErrorCode::DpopDeviceMismatch));
    }
    if !constant_time_key_eq(&record.ed25519_pk, &claims.public_key) {
        // The client-signed proof key must equal the enrolled device key;
        // otherwise the proof is forged.
        return Err(ServerError::new(ErrorCode::VerificationFailed));
    }

    // 12. STRICT Ed25519 verification BEFORE any nonce bookkeeping.
    let message = proof_signing_message(
        &canonical_method,
        &canonical_target,
        &access_token_hash,
        &body_hash,
        &claims.device_id,
        &claims.nonce,
        claims.iat,
    );
    verify_dpop_proof_strict(&claims.public_key, &message, &claims.signature)?;

    // 13. ONLY NOW record the nonce (replay fails closed with Conflict).
    nonce_store
        .record_nonce(session_device, &claims.nonce, input.now)
        .await?;

    Ok(DpopVerificationOutput {
        verified_device: VerifiedDevice::new(proof_device, record),
        session,
    })
}

/// Router-level DPoP device-binding middleware (03 §2.4).
///
/// Requests that present BOTH an `Authorization: Bearer` header and an
/// `X-Veil-DPoP` proof header are verified end-to-end by
/// [`verify_dpop_request_with_clock`] (duplicate-header rejection, RFC 3986
/// canonicalization, ±60s clock skew, strict Ed25519 verification BEFORE nonce
/// recording, and `DPOP_DEVICE_MISMATCH` on device-bound session mismatch).
/// The verified [`VerifiedDevice`] is inserted into request extensions for
/// downstream ABAC policy evaluation.
///
/// Fail-closed header policy: an absent `X-Veil-DPoP` header passes through
/// only for non-device-bound Bearer credentials (static server-wide token);
/// a duplicated or empty/whitespace-only `X-Veil-DPoP` header is rejected
/// with `401 UNAUTHORIZED` unconditionally, and any request whose Bearer
/// token resolves to a device-bound session MUST present exactly one
/// non-empty proof — a device-bound session is NEVER reachable with a bare
/// bearer token.
pub async fn require_dpop(
    axum::extract::State(state): axum::extract::State<crate::http::AppState>,
    request: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, ServerError> {
    let (parts, body) = request.into_parts();
    let dpop_headers: Vec<_> = parts
        .headers
        .get_all(DPOP_HEADER.as_str())
        .into_iter()
        .collect();
    // Buffer the body up to the applicable cap; oversized bodies fail closed
    // before any verification work happens. The buffered bytes are re-attached
    // to the downstream request as a fresh body so the handler sees the exact
    // bytes that were bound into the verified proof.
    let body_bytes = crate::http::read_bounded_body(body).await?;
    // The 8 KiB auth body cap applies ONLY to `/v1/auth/*` routes; every other
    // route keeps the workspace-wide 64 KiB `MAX_BODY_BYTES` cap (already
    // enforced by `read_bounded_body`). Applying the auth cap globally would
    // regress all non-auth routes.
    if parts.uri.path().starts_with("/v1/auth/") {
        crate::http::check_auth_body_len(body_bytes.len())?;
    }
    // Unconditional fail-closed header policy: a duplicated `X-Veil-DPoP`
    // header, or a single but empty/whitespace-only one, is rejected with 401
    // REGARDLESS of whether the presented Bearer credential resolves to a
    // device-bound session. Header smuggling must never pass through.
    if dpop_headers.len() > 1
        || dpop_headers
            .first()
            .is_some_and(|value| value.as_bytes().iter().all(u8::is_ascii_whitespace))
    {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    let has_valid_single_dpop = dpop_headers.len() == 1 && !dpop_headers[0].as_bytes().is_empty();
    if !has_valid_single_dpop {
        // Absent / empty / duplicated DPoP header:
        // - On a request whose Bearer credential resolves to a live,
        //   device-bound session, fail closed with 401 before any handler runs
        //   (a device-bound session is NEVER reachable with a bare bearer).
        // - Otherwise (static server-wide bearer token, or no credential at
        //   this layer) pass the request through unchanged, per the documented
        //   static-bearer compatibility contract; the bearer/session gate
        //   downstream still enforces authentication.
        if device_bound_session_present(&state, &parts.headers).await? {
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        return Ok(next
            .run(axum::http::Request::from_parts(
                parts,
                axum::body::Body::from(body_bytes),
            ))
            .await);
    }
    let input = DpopVerification {
        headers: &parts.headers,
        method: &parts.method,
        uri: &parts.uri,
        body: &body_bytes,
        now: crate::store::now_epoch_seconds(),
    };
    let output = verify_dpop_request_with_clock(
        state.account_identity_store().as_ref(),
        state.session_store().as_ref(),
        state.dpop_nonce_store().as_ref(),
        input,
    )
    .await?;
    let mut request = axum::http::Request::from_parts(parts, axum::body::Body::from(body_bytes));
    request.extensions_mut().insert(output.verified_device);
    Ok(next.run(request).await)
}

/// Whether the request's Bearer credential resolves to a live session row that
/// carries a device binding.
///
/// A missing `Authorization` header, a non-Bearer scheme, an unknown token, or
/// an expired session all yield `false` (the request is not device-bound at this
/// layer; the bearer/session gate rejects it downstream). A resolved session
/// without a `device_id` also yields `false`: only device-bound sessions are
/// required to present a DPoP proof.
async fn device_bound_session_present(
    state: &crate::http::AppState,
    headers: &HeaderMap,
) -> Result<bool, ServerError> {
    let Some(token) = single_bearer_token(headers)? else {
        return Ok(false);
    };
    let token_hash = SessionTokenHash::new(&session_token_hash_hex(&token))
        .map_err(|_| ServerError::new(ErrorCode::Unauthorized))?;
    match state.session_store().get_session(&token_hash).await {
        Ok(session) => Ok(session.device_id.is_some()),
        // Unknown/expired tokens are not device-bound here; the downstream
        // session gate rejects them with the same 401/403 semantics.
        Err(_) => Ok(false),
    }
}

/// Extract the single `Authorization: Bearer <token>` value, if present.
///
/// Returns `Ok(None)` when the header is absent or does not use the Bearer
/// scheme; duplicate or empty credentials fail closed with
/// [`ErrorCode::Unauthorized`].
fn single_bearer_token(headers: &HeaderMap) -> Result<Option<String>, ServerError> {
    let mut count = 0usize;
    let mut raw: Option<&[u8]> = None;
    for (name, hdr) in headers {
        if !name
            .as_str()
            .eq_ignore_ascii_case(axum::http::header::AUTHORIZATION.as_str())
        {
            continue;
        }
        count += 1;
        if count > 1 {
            // Duplicate Authorization headers fail closed.
            return Err(ServerError::new(ErrorCode::Unauthorized));
        }
        raw = Some(hdr.as_bytes());
    }
    let Some(raw) = raw else {
        return Ok(None);
    };
    let text = std::str::from_utf8(raw).map_err(|_| ServerError::new(ErrorCode::Unauthorized))?;
    let (scheme, token) = text
        .trim()
        .split_once(' ')
        .ok_or_else(|| ServerError::new(ErrorCode::Unauthorized))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    let token = token.trim();
    if token.is_empty() {
        return Err(ServerError::new(ErrorCode::Unauthorized));
    }
    Ok(Some(token.to_owned()))
}

/// Constant-time comparison of a claimed proof key against the enrolled
/// device key, without exposing the raw key bytes.
fn constant_time_key_eq(enrolled: &crate::store::PublicKey32, claimed: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq as _;
    enrolled
        .as_bytes()
        .as_slice()
        .ct_eq(claimed.as_slice())
        .into()
}

/// Build the canonical message the device signs for a DPoP proof.
///
/// The message binds the canonicalized method + request target, the Bearer
/// token digest, the body digest, the device id, the nonce, and the `iat`
/// timestamp, each length-prefixed with a decimal byte count so no field
/// boundary can be shifted (no ambiguity attacks).
#[must_use]
pub fn proof_signing_message(
    method: &str,
    target: &str,
    access_token_hash: &str,
    body_hash: &str,
    device_id: &str,
    nonce: &str,
    iat: u64,
) -> Vec<u8> {
    let mut message = Vec::new();
    push_field(&mut message, b"veil-dpop-v1");
    push_field(&mut message, method.as_bytes());
    push_field(&mut message, target.as_bytes());
    push_field(&mut message, access_token_hash.as_bytes());
    push_field(&mut message, body_hash.as_bytes());
    push_field(&mut message, device_id.as_bytes());
    push_field(&mut message, nonce.as_bytes());
    push_field(&mut message, iat.to_string().as_bytes());
    message
}

/// Append a length-prefixed field: decimal byte length, `:`, payload.
fn push_field(message: &mut Vec<u8>, field: &[u8]) {
    let len = field.len().to_string();
    message.extend_from_slice(len.as_bytes());
    message.push(b':');
    message.extend_from_slice(field);
}

/// Convenience: SHA-256 hex digest of a session bearer token, matching the
/// [`SessionTokenHash`] wire format (64 lowercase hex chars) used by the
/// session store.
#[must_use]
pub fn session_token_hash_hex(token: &str) -> String {
    bearer_token_sha256_hex(token)
}

/// Zeroize a heap-allocated secret buffer (used by callers holding raw token
/// bytes).
#[must_use]
pub fn zeroizing_bytes(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(bytes.to_vec())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use crate::memory::{
        InMemoryAccountIdentityStore, InMemoryDpopNonceStore, InMemorySessionStore,
    };
    use crate::store::{
        DevicePublicKeyRecord, DeviceStatus, DynAccountIdentityStore, DynDpopNonceStore,
        DynSessionStore, PublicKey32, SessionCreation,
    };
    use axum::http::{HeaderMap, HeaderValue, Method, Uri};
    use ed25519_dalek::{Signer as _, SigningKey};

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    fn device_id() -> DeviceId {
        DeviceId::new("device-alpha").unwrap_or_else(|_| panic!("valid device id"))
    }

    fn b64url_encode(input: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b = [
                chunk.first().copied().unwrap_or(0),
                chunk.get(1).copied().unwrap_or(0),
                chunk.get(2).copied().unwrap_or(0),
            ];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
            out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
            if chunk.len() > 1 {
                out.push(ALPHABET[(n >> 6) as usize & 0x3f] as char);
            }
            if chunk.len() > 2 {
                out.push(ALPHABET[n as usize & 0x3f] as char);
            }
        }
        out
    }

    struct Fixture {
        accounts: InMemoryAccountIdentityStore,
        sessions: InMemorySessionStore,
        nonces: InMemoryDpopNonceStore,
        token: String,
        token_hash_hex: String,
    }

    fn fixture() -> Fixture {
        // The identity and session stores MUST share one state: `create_session`
        // fails closed with UNAUTHORIZED unless the account and its ACTIVE
        // device row are visible in the same backing state.
        let (accounts_state, sessions_state) = crate::store::IdentitySessionState::new_pair();
        let accounts = InMemoryAccountIdentityStore::new_with_state(accounts_state);
        let sessions = InMemorySessionStore::new_with_state(sessions_state);
        let nonces = InMemoryDpopNonceStore::new();
        let token = "tok-abc123";
        let token_hash_hex = bearer_token_sha256_hex(token);
        Fixture {
            accounts,
            sessions,
            nonces,
            token: token.to_owned(),
            token_hash_hex,
        }
    }

    async fn enroll_device(fixture: &Fixture) -> crate::store::AccountId {
        let registration = crate::store::AccountRegistration {
            handle: "Alice@Example.com".to_owned(),
            password_hash: crate::types::PasswordHash::new("decoy-hash")
                .unwrap_or_else(|_| panic!("valid hash")),
        };
        let account = fixture
            .accounts
            .register_account(&registration)
            .await
            .unwrap_or_else(|_| panic!("register"));
        let record = DevicePublicKeyRecord {
            device_id: device_id(),
            ed25519_pk: PublicKey32::new(signing_key().verifying_key().to_bytes()),
            x25519_pk: PublicKey32::new([0u8; 32]),
            ml_kem_ek: zeroize::Zeroizing::new(vec![0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN]),
            status: DeviceStatus::Active,
        };
        fixture
            .accounts
            .put_device_public_key(account.account_id, &record)
            .await
            .unwrap_or_else(|_| panic!("put device"));
        // The in-memory store validates `expires_at` against the real wall
        // clock, so the fixture session must expire in the future.
        let creation = SessionCreation {
            account_id: account.account_id,
            device_id: Some(device_id()),
            token_hash: SessionTokenHash::new(&fixture.token_hash_hex)
                .unwrap_or_else(|_| panic!("valid hash")),
            expires_at: crate::store::now_epoch_seconds() + 3600,
        };
        let _session = fixture
            .sessions
            .create_session(&creation)
            .await
            .unwrap_or_else(|e| panic!("create session: {:?}", e.code()));
        account.account_id
    }

    fn build_headers(fixture: &Fixture, payload: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", fixture.token))
                .unwrap_or_else(|_| panic!("valid header")),
        );
        headers.insert(
            DPOP_HEADER,
            HeaderValue::from_str(payload).unwrap_or_else(|_| panic!("valid header")),
        );
        headers
    }

    fn make_payload(
        key: &SigningKey,
        method: &str,
        target: &str,
        token_hash: &str,
        body_hash: &str,
        nonce: &str,
        iat: u64,
    ) -> String {
        let pk = hex::encode(key.verifying_key().to_bytes());
        let sig = hex::encode(
            key.sign(&proof_signing_message(
                method,
                target,
                token_hash,
                body_hash,
                device_id().as_str(),
                nonce,
                iat,
            ))
            .to_bytes(),
        );
        let json = format!(
            "{{\"device_id\":\"{device}\",\"iat\":{iat},\"nonce\":\"{nonce}\",\"htm\":\"{method}\",\"htu\":\"{target}\",\"htb\":\"{body_hash}\",\"ath\":\"{token_hash}\",\"jkt\":\"{pk}\",\"sig\":\"{sig}\"}}",
            device = device_id().as_str(),
        );
        b64url_encode(json.as_bytes())
    }

    fn request(method: &str, uri: &str) -> (Method, Uri) {
        (
            Method::try_from(method).unwrap_or_else(|_| panic!("valid method")),
            uri.parse::<Uri>().unwrap_or_else(|_| panic!("valid uri")),
        )
    }

    #[tokio::test]
    async fn valid_proof_verifies_and_records_nonce() {
        let fixture = fixture();
        enroll_device(&fixture).await;
        let key = signing_key();
        let (method, uri) = request("POST", "/v1/auth/login");
        let target = "/v1/auth/login".to_owned();
        let body_hash = body_sha256_hex(b"{}");
        let payload = make_payload(
            &key,
            "POST",
            &target,
            &fixture.token_hash_hex,
            &body_hash,
            "nonce-1",
            1000,
        );
        let headers = build_headers(&fixture, &payload);
        let out = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await;
        assert!(out.is_ok(), "valid proof must verify: {out:?}");
        let out = out.unwrap_or_else(|_| panic!("ok"));
        assert_eq!(out.verified_device.device_id().as_str(), "device-alpha");
        assert_eq!(out.verified_device.record().status, DeviceStatus::Active);
        // Nonce recorded exactly once.
        let replay = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await;
        assert_eq!(
            replay.err().map(|e| e.code()),
            Some(ErrorCode::Conflict),
            "nonce replay must fail closed"
        );
    }

    #[tokio::test]
    async fn duplicate_dpop_header_rejected() {
        let fixture = fixture();
        enroll_device(&fixture).await;
        let key = signing_key();
        let (method, uri) = request("POST", "/v1/auth/login");
        let payload = make_payload(
            &key,
            "POST",
            "/v1/auth/login",
            &fixture.token_hash_hex,
            &body_sha256_hex(b"{}"),
            "nonce-dup",
            1000,
        );
        let mut headers = build_headers(&fixture, &payload);
        headers.append(DPOP_HEADER, HeaderValue::from_static("duplicate"));
        let err = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("must reject"));
        assert_eq!(err.code(), ErrorCode::Unauthorized);
    }

    #[tokio::test]
    async fn duplicate_authorization_header_rejected() {
        let fixture = fixture();
        enroll_device(&fixture).await;
        let key = signing_key();
        let (method, uri) = request("POST", "/v1/auth/login");
        let payload = make_payload(
            &key,
            "POST",
            "/v1/auth/login",
            &fixture.token_hash_hex,
            &body_sha256_hex(b"{}"),
            "nonce-authdup",
            1000,
        );
        let mut headers = build_headers(&fixture, &payload);
        headers.append(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer other"),
        );
        let err = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("must reject"));
        assert_eq!(err.code(), ErrorCode::Unauthorized);
    }

    #[tokio::test]
    async fn invalid_percent_escape_rejected() {
        assert!(canonicalize_query(Some("a=%zz")).is_err());
        assert!(canonicalize_query(Some("a=%2")).is_err());
        assert!(canonicalize_query(Some("a=%2g")).is_err());
        assert!(canonicalize_query(Some("a=1&&b=2")).is_err());
        assert!(canonicalize_query(Some("&a=1")).is_err());
        assert!(canonicalize_query(Some("a=1&b=2")).is_ok());
        assert!(canonicalize_query(Some("a=%2f%41")).is_ok());
    }

    #[tokio::test]
    async fn clock_skew_boundary_inclusive() {
        assert!(validate_dpop_clock_skew(1000, 1060).is_ok());
        assert!(validate_dpop_clock_skew(1000, 940).is_ok());
        assert!(validate_dpop_clock_skew(1000, 1061).is_err());
        assert!(validate_dpop_clock_skew(1000, 939).is_err());
    }

    #[tokio::test]
    async fn future_dated_proof_rejected() {
        let fixture = fixture();
        enroll_device(&fixture).await;
        let key = signing_key();
        let (method, uri) = request("POST", "/v1/auth/login");
        let payload = make_payload(
            &key,
            "POST",
            "/v1/auth/login",
            &fixture.token_hash_hex,
            &body_sha256_hex(b"{}"),
            "nonce-future",
            1000 + 61,
        );
        let headers = build_headers(&fixture, &payload);
        let err = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("must reject"));
        assert_eq!(err.code(), ErrorCode::Unauthorized);
        // Failed proof must NOT consume a nonce.
        let retained = fixture
            .nonces
            .has_nonce(&device_id(), "nonce-future", 1000)
            .await
            .unwrap_or_else(|_| panic!("store ok"));
        assert!(!retained, "failed proof must not record a nonce");
    }

    #[tokio::test]
    async fn tampered_body_hash_rejected_without_nonce_consumption() {
        let fixture = fixture();
        enroll_device(&fixture).await;
        let key = signing_key();
        let (method, uri) = request("POST", "/v1/auth/login");
        let payload = make_payload(
            &key,
            "POST",
            "/v1/auth/login",
            &fixture.token_hash_hex,
            &body_sha256_hex(b"tampered"),
            "nonce-tamper",
            1000,
        );
        let headers = build_headers(&fixture, &payload);
        let err = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("must reject"));
        assert_eq!(err.code(), ErrorCode::Unauthorized);
        let retained = fixture
            .nonces
            .has_nonce(&device_id(), "nonce-tamper", 1000)
            .await
            .unwrap_or_else(|_| panic!("store ok"));
        assert!(!retained, "failed proof must not record a nonce");
    }

    #[tokio::test]
    async fn cross_device_replay_returns_dpop_device_mismatch() {
        let fixture = fixture();
        enroll_device(&fixture).await;
        // A second device signs a proof bound to ITS device_id; the session is
        // bound to the first device, so the mismatch must fail closed with 403.
        let other_key = SigningKey::from_bytes(&[0x99u8; 32]);
        let (method, uri) = request("POST", "/v1/auth/login");
        let pk = hex::encode(other_key.verifying_key().to_bytes());
        let sig = hex::encode(
            other_key
                .sign(&proof_signing_message(
                    "POST",
                    "/v1/auth/login",
                    &fixture.token_hash_hex,
                    &body_sha256_hex(b"{}"),
                    "device-beta",
                    "nonce-xdev",
                    1000,
                ))
                .to_bytes(),
        );
        let json = format!(
            "{{\"device_id\":\"device-beta\",\"iat\":1000,\"nonce\":\"nonce-xdev\",\"htm\":\"POST\",\"htu\":\"/v1/auth/login\",\"htb\":\"{body_hash}\",\"ath\":\"{token_hash}\",\"jkt\":\"{pk}\",\"sig\":\"{sig}\"}}",
            body_hash = body_sha256_hex(b"{}"),
            token_hash = fixture.token_hash_hex,
        );
        let payload = b64url_encode(json.as_bytes());
        let headers = build_headers(&fixture, &payload);
        let err = verify_dpop_request(
            &fixture.accounts,
            &fixture.sessions,
            &fixture.nonces,
            DpopVerification {
                headers: &headers,
                method: &method,
                uri: &uri,
                body: b"{}",
                now: 1000,
            },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("must reject"));
        assert_eq!(err.code(), ErrorCode::DpopDeviceMismatch);
    }

    #[test]
    fn bearer_parsing_trims_and_rejects_malformed() {
        assert_eq!(
            parse_bearer_token("Bearer   abc ").unwrap_or_else(|_| panic!("ok")),
            "abc"
        );
        assert!(parse_bearer_token("Basic abc").is_err());
        assert!(parse_bearer_token("Bearer").is_err());
        assert!(parse_bearer_token("Bearer ").is_err());
        assert!(parse_bearer_token("").is_err());
    }

    #[test]
    fn signing_message_is_length_prefixed() {
        let m1 = proof_signing_message("POST", "/a", "h", "b", "d", "n", 1);
        let m2 = proof_signing_message("POST", "/a", "h", "b", "d", "n", 12);
        assert_ne!(m1, m2);
    }

    #[test]
    fn base64url_roundtrip() {
        let data = b"hello world, \x00\xff bytes";
        let encoded = b64url_encode(data);
        let decoded = base64url_decode(&encoded).unwrap_or_else(|| panic!("decode"));
        assert_eq!(decoded, data);
    }

    #[test]
    fn base64url_uses_rfc4648_url_alphabet_only() {
        // 0xFB 0xFF 0xFF encodes to "+///"-style standard base64 (the `+`/`/`
        // chars) and to "-___" in the URL/filename-safe alphabet; only the
        // latter is accepted.
        assert_eq!(b64url_encode(&[0xfb, 0xff, 0xff]), "-___");
        assert_eq!(
            base64url_decode("-___").unwrap_or_else(|| panic!("decode")),
            vec![0xfb, 0xff, 0xff]
        );
        // The standard-alphabet characters must fail closed.
        assert!(base64url_decode("+///").is_none());
        assert!(base64url_decode("a+b=").is_none());
        assert!(base64url_decode("ab=").is_none());
        assert!(base64url_decode("a==").is_none());
        // Non-canonical trailing bits in the final sextet are rejected.
        assert!(base64url_decode("b").is_none());
        assert!(base64url_decode("Zg").is_some());
        assert!(base64url_decode("Zw").is_some());
        assert!(base64url_decode("Zx").is_none());
    }

    #[test]
    fn empty_dpop_header_is_rejected_as_unauthorized() {
        let mut headers = HeaderMap::new();
        headers.insert(DPOP_HEADER, "".parse().unwrap());
        headers.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer x".parse().unwrap(),
        );
        let err = extract_single_headers(&headers)
            .err()
            .unwrap_or_else(|| panic!("empty DPoP header must fail closed"));
        assert_eq!(err.code(), ErrorCode::Unauthorized);

        // A whitespace-only header is equally rejected.
        let mut blank = HeaderMap::new();
        blank.insert(DPOP_HEADER, "   ".parse().unwrap());
        blank.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer x".parse().unwrap(),
        );
        assert_eq!(
            extract_single_headers(&blank)
                .err()
                .unwrap_or_else(|| panic!("blank DPoP header must fail closed"))
                .code(),
            ErrorCode::Unauthorized
        );
    }

    #[test]
    fn single_bearer_token_gate_fails_closed_on_duplicates() {
        let mut headers = HeaderMap::new();
        // `append` (not `insert`) is required to actually store two header
        // values; `insert` replaces the existing entry.
        headers.append(
            axum::http::header::AUTHORIZATION,
            "Bearer a".parse().unwrap(),
        );
        headers.append(
            axum::http::header::AUTHORIZATION,
            "Bearer b".parse().unwrap(),
        );
        assert_eq!(
            headers
                .get_all(axum::http::header::AUTHORIZATION)
                .into_iter()
                .count(),
            2
        );
        assert_eq!(
            single_bearer_token(&headers)
                .err()
                .unwrap_or_else(|| panic!("duplicate Authorization must fail closed"))
                .code(),
            ErrorCode::Unauthorized
        );

        let mut single = HeaderMap::new();
        single.insert(
            axum::http::header::AUTHORIZATION,
            "Bearer abc".parse().unwrap(),
        );
        assert_eq!(
            single_bearer_token(&single).unwrap_or_else(|_| panic!("ok")),
            Some("abc".to_owned())
        );

        let absent = HeaderMap::new();
        assert!(single_bearer_token(&absent)
            .unwrap_or_else(|_| panic!("ok"))
            .is_none());

        // A non-Bearer scheme is not a device-bound credential at this layer.
        let mut basic = HeaderMap::new();
        basic.insert(
            axum::http::header::AUTHORIZATION,
            "Basic abc".parse().unwrap(),
        );
        assert!(single_bearer_token(&basic)
            .unwrap_or_else(|_| panic!("ok"))
            .is_none());
    }
}
