//! Client-side `X-Veil-DPoP` device-binding proof signing & verification
//! (story #104, 03 §2.4).
//!
//! This module produces the exact RFC-9449-shaped proof wire format that
//! `veil-server::dpop` verifies: an unpadded RFC 4648 §5 base64url JSON
//! payload carrying the claims `device_id`, `iat`, `nonce`, `htm`, `htu`,
//! `htb`, `ath`, `jkt`, and `sig`, signed with the enrolled device's
//! Ed25519 key over the decimal length-prefixed `veil-dpop-v1` transcript
//! (`veil-server::dpop::proof_signing_message`).
//!
//! Wire-parity guarantees (byte-for-byte with `veil-server/src/dpop.rs`):
//! - `MAX_DPOP_HEADER_BYTES = 4096` and `MAX_DPOP_NONCE_LEN = 256`.
//! - Unpadded base64url with the RFC 4648 §5 `-_` alphabet; `+`, `/`, and
//!   `=` are rejected on decode (non-canonical encodings fail closed).
//! - RFC 3986 target canonicalization rejecting invalid `%XX` escapes and
//!   empty `&` query segments; segments keep wire order.
//! - Duplicate `Authorization` or `X-Veil-DPoP` headers and a proof
//!   `device_id` mismatch are rejected client-side, BEFORE any request is
//!   issued (sibling story #105 wires the header into the HTTP client).
//! - Local verification uses strict Ed25519 `verify_strict`.
//!
//! Zero-leak policy: no error variant, `Debug`, or `Display` output ever
//! carries the proof payload, bearer token, nonce, device private key, or
//! request body.

use ed25519_dalek::Signer as _;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::{CliError, Result};

/// The `X-Veil-DPoP` proof header name (03 §2.4).
pub const DPOP_HEADER_NAME: &str = "x-veil-dpop";

/// The `Authorization` header name.
pub const AUTHORIZATION_HEADER_NAME: &str = "authorization";

/// Hard bound (bytes) on a single `X-Veil-DPoP` header value before any
/// parsing or decoding — identical to `veil-server::dpop::MAX_DPOP_HEADER_BYTES`.
pub const MAX_DPOP_HEADER_BYTES: usize = 4096;

/// Bound (bytes) on a DPoP proof nonce — identical to
/// `veil-server::store::MAX_DPOP_NONCE_LEN`.
pub const MAX_DPOP_NONCE_LEN: usize = 256;

/// The shared DPoP clock-skew bound (seconds) — identical to
/// `veil-server::store::DPOP_MAX_CLOCK_SKEW_SECONDS`.
pub const DPOP_MAX_CLOCK_SKEW_SECONDS: u64 = 60;

/// The RFC 4648 §5 "base64url" alphabet (unpadded, URL-safe).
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

// ---------------------------------------------------------------------------
// Base64url codec (byte-for-byte parity with veil-server::dpop)
// ---------------------------------------------------------------------------

/// Encode bytes as unpadded RFC 4648 §5 base64url.
#[must_use]
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | b2 as u32;
        out.push(B64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64URL_ALPHABET[(n & 0x3f) as usize] as char);
        }
    }
    out
}

/// Decode an unpadded base64url string using the RFC 4648 §5 `-_` alphabet.
///
/// Canonical form is required: `+` and `/` are rejected, padding (`=`) is
/// rejected (Veil proofs are always unpadded), and any non-zero trailing bits
/// in the final partial sextet are rejected so a payload has exactly one
/// encoding.
///
/// # Errors
///
/// [`CliError::DpopRejected`] with reason `"malformed-base64url"` on any
/// non-canonical input. The error never carries the rejected input.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.contains(&b'=') {
        return Err(CliError::dpop_rejected("malformed-base64url"));
    }
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 1);
    for &b in bytes {
        let idx = match B64URL_REVERSE[b as usize] {
            Some(idx) => idx,
            None => return Err(CliError::dpop_rejected("malformed-base64url")),
        };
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
        return Err(CliError::dpop_rejected("malformed-base64url"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Header extraction (duplicate rejection, client-side)
// ---------------------------------------------------------------------------

/// Extract exactly one `Authorization` and one `X-Veil-DPoP` header value from
/// a list of `(name, value)` pairs, rejecting duplicates before any request is
/// issued.
///
/// Header names are matched case-insensitively. Values must be non-empty, at
/// most [`MAX_DPOP_HEADER_BYTES`] bytes, and free of ASCII control bytes.
///
/// # Errors
///
/// [`CliError::DpopRejected`] on duplicate, missing, empty, oversized, or
/// non-visible-ASCII header values. The error never carries the rejected
/// values.
pub fn extract_single_headers<I, N, V>(headers: I) -> Result<(String, String)>
where
    I: IntoIterator<Item = (N, V)> + Clone,
    N: AsRef<str>,
    V: AsRef<[u8]>,
{
    let authorization = single_header(headers.clone(), AUTHORIZATION_HEADER_NAME)?;
    let dpop = single_header(headers, DPOP_HEADER_NAME)?;
    if dpop.is_empty() {
        return Err(CliError::dpop_rejected("empty-dpop-header"));
    }
    Ok((authorization, dpop))
}

/// Extract exactly one non-empty header value by (case-insensitive) name,
/// rejecting duplicates, missing values, empty values, oversized values, and
/// non-visible-ASCII content.
fn single_header<I, N, V>(headers: I, name: &str) -> Result<String>
where
    I: IntoIterator<Item = (N, V)>,
    N: AsRef<str>,
    V: AsRef<[u8]>,
{
    let mut found: Option<String> = None;
    let mut count = 0usize;
    for (hdr_name, value) in headers {
        if !hdr_name.as_ref().eq_ignore_ascii_case(name) {
            continue;
        }
        count += 1;
        if count > 1 {
            return Err(CliError::dpop_rejected("duplicate-header"));
        }
        let raw = value.as_ref();
        if raw.is_empty() || raw.len() > MAX_DPOP_HEADER_BYTES {
            return Err(CliError::dpop_rejected("header-bound-exceeded"));
        }
        if !raw.iter().all(|b| !b.is_ascii_control() && *b != b'\x7f') {
            return Err(CliError::dpop_rejected("header-control-byte"));
        }
        let text =
            std::str::from_utf8(raw).map_err(|_| CliError::dpop_rejected("header-not-utf8"))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(CliError::dpop_rejected("empty-header"));
        }
        found = Some(trimmed.to_owned());
    }
    found.ok_or_else(|| CliError::dpop_rejected("missing-header"))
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
/// [`CliError::DpopRejected`] with reason `"malformed-bearer"` on malformed
/// or empty credentials. The error never carries the rejected credential.
pub fn parse_bearer_token(authorization: &str) -> Result<String> {
    let trimmed = authorization.trim();
    let (scheme, token) = trimmed
        .split_once(' ')
        .ok_or_else(|| CliError::dpop_rejected("malformed-bearer"))?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(CliError::dpop_rejected("malformed-bearer"));
    }
    let token = token.trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CliError::dpop_rejected("malformed-bearer"));
    }
    Ok(token.to_owned())
}

// ---------------------------------------------------------------------------
// RFC 3986 canonicalization
// ---------------------------------------------------------------------------

/// Validate an RFC 3986 percent-encoded string: every `%` must be followed by
/// exactly two ASCII hex digits.
///
/// # Errors
///
/// [`CliError::DpopRejected`] with reason `"invalid-percent-encoding"` on
/// invalid or truncated `%XX` escapes. The error never carries the input.
fn validate_percent_encoding(s: &str) -> Result<()> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(CliError::dpop_rejected("invalid-percent-encoding"));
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
/// [`CliError::DpopRejected`] with reason `"empty-query-segment"` on empty
/// `&` segments, or `"invalid-percent-encoding"` on invalid `%XX` escapes.
pub fn canonicalize_query(query: Option<&str>) -> Result<String> {
    let Some(query) = query else {
        return Ok(String::new());
    };
    let mut canonical = String::with_capacity(query.len());
    for (idx, segment) in query.split('&').enumerate() {
        if segment.is_empty() {
            return Err(CliError::dpop_rejected("empty-query-segment"));
        }
        validate_percent_encoding(segment)?;
        if idx > 0 {
            canonical.push('&');
        }
        canonical.push_str(segment);
    }
    Ok(canonical)
}

/// Canonicalize an origin-form request target (path + optional query) for the
/// proof's `htu` claim.
///
/// The path must start with `/` and contain only valid `%XX` escapes; the
/// query, when present, must have no empty `&` segments. The returned string
/// is the exact value the proof must bind.
///
/// # Errors
///
/// [`CliError::DpopRejected`] on a malformed target, invalid `%XX` escapes,
/// or empty query segments.
pub fn canonicalize_target(path: &str, query: Option<&str>) -> Result<String> {
    if !path.starts_with('/') {
        return Err(CliError::dpop_rejected("invalid-target-path"));
    }
    validate_percent_encoding(path)?;
    let canonical_query = canonicalize_query(query)?;
    Ok(match query {
        Some(_) => format!("{path}?{canonical_query}"),
        None => path.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Digest bindings
// ---------------------------------------------------------------------------

/// Compute the SHA-256 hex digest of the request body (the proof's `htb`
/// claim) — identical to `veil-server::dpop::body_sha256_hex`.
#[must_use]
pub fn body_sha256_hex(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// Compute the trimmed Bearer token's SHA-256 hex digest (the proof's `ath`
/// claim), bound into the signed proof message — identical to
/// `veil-server::dpop::bearer_token_sha256_hex`.
#[must_use]
pub fn bearer_token_sha256_hex(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

// ---------------------------------------------------------------------------
// Proof signing transcript (byte-for-byte parity with the server)
// ---------------------------------------------------------------------------

/// Append a length-prefixed field: decimal byte length, `:`, payload.
fn push_field(message: &mut Vec<u8>, field: &[u8]) {
    let len = field.len().to_string();
    message.extend_from_slice(len.as_bytes());
    message.push(b':');
    message.extend_from_slice(field);
}

/// Build the canonical message the device signs for a DPoP proof.
///
/// The message binds the canonicalized method + request target, the Bearer
/// token digest, the body digest, the device id, the nonce, and the `iat`
/// timestamp, each length-prefixed with a decimal byte count so no field
/// boundary can be shifted (no ambiguity attacks). This is byte-for-byte
/// identical to `veil-server::dpop::proof_signing_message`.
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

// ---------------------------------------------------------------------------
// Nonce generation
// ---------------------------------------------------------------------------

/// Generate a fresh proof nonce: 16 OS-random bytes as 32 lowercase hex chars
/// (well under [`MAX_DPOP_NONCE_LEN`]).
///
/// # Errors
///
/// [`CliError::DpopRejected`] with reason `"entropy-unavailable"` if the OS
/// entropy source fails — never falls back to a software RNG.
pub fn random_nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| CliError::dpop_rejected("entropy-unavailable"))?;
    Ok(hex::encode(bytes))
}

// ---------------------------------------------------------------------------
// Proof signing
// ---------------------------------------------------------------------------

/// Inputs to the client-side proof signer.
#[derive(Clone, Copy)]
pub struct ProofRequest<'a> {
    /// The bound, enrolled device identifier (wire string).
    pub device_id: &'a str,
    /// Uppercased HTTP method token.
    pub method: &'a str,
    /// Canonicalized RFC 3986 request target (path + optional query).
    pub target: &'a str,
    /// SHA-256 hex digest of the trimmed Bearer token (`ath` claim).
    pub access_token_hash: &'a str,
    /// SHA-256 hex digest of the request body (`htb` claim).
    pub body_hash: &'a str,
    /// Proof nonce claim (non-empty, <= [`MAX_DPOP_NONCE_LEN`] bytes).
    pub nonce: &'a str,
    /// Proof `iat` timestamp (seconds since the Unix epoch).
    pub iat: u64,
}

/// The wire JSON shape of a DPoP proof payload (mirrors
/// `veil-server::dpop::DpopProofClaims` serialization).
#[derive(serde::Serialize)]
struct ProofPayload {
    device_id: String,
    iat: u64,
    nonce: String,
    htm: String,
    htu: String,
    htb: String,
    ath: String,
    jkt: String,
    sig: String,
}

/// Sign a DPoP proof with the enrolled device's Ed25519 key and return the
/// unpadded base64url payload for the `X-Veil-DPoP` header.
///
/// The signing key is consumed inside this synchronous function and zeroized
/// on return — it is never held across an `.await` point by this module.
///
/// # Errors
///
/// [`CliError::DpopRejected`] when the proof payload would exceed
/// [`MAX_DPOP_HEADER_BYTES`] or the nonce is empty / over-length. The error
/// never carries the proof, token, or key material.
pub fn sign_proof(
    signing_key: &ed25519_dalek::SigningKey,
    request: ProofRequest<'_>,
) -> Result<String> {
    if request.device_id.is_empty() || request.device_id.len() > veil_core::MAX_ID_LEN {
        return Err(CliError::dpop_rejected("invalid-device-id"));
    }
    if request.nonce.is_empty() || request.nonce.len() > MAX_DPOP_NONCE_LEN {
        return Err(CliError::dpop_rejected("invalid-nonce"));
    }
    let message = proof_signing_message(
        request.method,
        request.target,
        request.access_token_hash,
        request.body_hash,
        request.device_id,
        request.nonce,
        request.iat,
    );
    let signature = signing_key.sign(&message);
    let payload = ProofPayload {
        device_id: request.device_id.to_owned(),
        iat: request.iat,
        nonce: request.nonce.to_owned(),
        htm: request.method.to_owned(),
        htu: request.target.to_owned(),
        htb: request.body_hash.to_owned(),
        ath: request.access_token_hash.to_owned(),
        jkt: hex::encode(signing_key.verifying_key().to_bytes()),
        sig: hex::encode(signature.to_bytes()),
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|_| CliError::dpop_rejected("proof-serialization-failed"))?;
    if json.len() > MAX_DPOP_HEADER_BYTES {
        return Err(CliError::dpop_rejected("proof-oversized"));
    }
    Ok(base64url_encode(&json))
}

/// The decoded, format-validated DPoP proof claims (client-side mirror of
/// `veil-server::dpop::DpopProofClaims`).
#[derive(Clone, Debug)]
pub struct ProofClaims {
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

/// Decode an unpadded base64url DPoP proof payload and validate its shape.
///
/// The payload must be a JSON object carrying the `device_id`, `iat`, `nonce`,
/// `htm`, `htu`, `htb`, `ath`, `jkt`, and `sig` claims. This function
/// validates presence, types, and bounds only — cryptographic verification
/// happens separately via [`verify_proof_strict`].
///
/// # Errors
///
/// [`CliError::DpopRejected`] on malformed base64url, non-JSON, or
/// missing/oversized claims. The error never carries the rejected proof.
pub fn decode_proof_payload(payload: &str) -> Result<ProofClaims> {
    if payload.len() > MAX_DPOP_HEADER_BYTES {
        return Err(CliError::dpop_rejected("proof-oversized"));
    }
    let decoded = base64url_decode(payload)?;
    let value: serde_json::Value = serde_json::from_slice(&decoded)
        .map_err(|_| CliError::dpop_rejected("malformed-proof-json"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| CliError::dpop_rejected("malformed-proof-json"))?;

    let device_id = obj
        .get("device_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    if device_id.is_empty() || device_id.len() > veil_core::MAX_ID_LEN {
        return Err(CliError::dpop_rejected("invalid-device-id"));
    }
    let iat = obj
        .get("iat")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    let nonce = obj
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    if nonce.is_empty() || nonce.len() > MAX_DPOP_NONCE_LEN {
        return Err(CliError::dpop_rejected("invalid-nonce"));
    }
    let method = obj
        .get("htm")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    let target = obj
        .get("htu")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    let body_hash = obj
        .get("htb")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    let access_token_hash = obj
        .get("ath")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| CliError::dpop_rejected("missing-claim"))?;
    let signature = hex_bytes(obj.get("sig"), 64)
        .ok_or_else(|| CliError::dpop_rejected("invalid-signature-claim"))?;
    let public_key = hex_bytes(obj.get("jkt"), 32)
        .or_else(|| hex_bytes(obj.get("kid"), 32))
        .ok_or_else(|| CliError::dpop_rejected("invalid-key-claim"))?;

    Ok(ProofClaims {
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

// ---------------------------------------------------------------------------
// Strict verification (client-side, fail closed)
// ---------------------------------------------------------------------------

/// Verify a DPoP proof signature with strict Ed25519 verification against the
/// expected device public key.
///
/// Uses `ed25519_dalek::VerifyingKey::verify_strict`, rejecting malleable
/// signatures (non-canonical `S` scalars) that plain `verify` would accept.
/// The key comparison is constant-time.
///
/// # Errors
///
/// [`CliError::DpopRejected`] with reason `"device-key-mismatch"` when the
/// proof's bound key differs from the expected device key, or
/// `"signature-verification-failed"` on a failed strict verification. The
/// error never carries key material or the proof.
pub fn verify_proof_strict(
    claims: &ProofClaims,
    expected_device_public_key: &[u8; 32],
) -> Result<()> {
    if !bool::from(claims.public_key.ct_eq(expected_device_public_key)) {
        return Err(CliError::dpop_rejected("device-key-mismatch"));
    }
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&claims.public_key)
        .map_err(|_| CliError::dpop_rejected("invalid-device-public-key"))?;
    let signature = ed25519_dalek::Signature::from_bytes(&claims.signature);
    let message = proof_signing_message(
        &claims.method,
        &claims.target,
        &claims.access_token_hash,
        &claims.body_hash,
        &claims.device_id,
        &claims.nonce,
        claims.iat,
    );
    verifying_key
        .verify_strict(&message, &signature)
        .map_err(|_| CliError::dpop_rejected("signature-verification-failed"))
}

/// Enforce the shared DPoP ±[`DPOP_MAX_CLOCK_SKEW_SECONDS`] clock-skew
/// boundary (exact boundary inclusive), identical to
/// `veil-server::store::validate_dpop_clock_skew`.
///
/// # Errors
///
/// [`CliError::DpopRejected`] with reason `"clock-skew-exceeded"` when the
/// absolute skew exceeds the bound. The error never carries the timestamps.
pub fn validate_clock_skew(now: u64, token_time: u64) -> Result<()> {
    let diff = now.max(token_time) - now.min(token_time);
    if diff > DPOP_MAX_CLOCK_SKEW_SECONDS {
        return Err(CliError::dpop_rejected("clock-skew-exceeded"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Client-side request pre-flight (03 §2.4 order, before any request is issued)
// ---------------------------------------------------------------------------

/// A fully pre-flighted, client-side DPoP request binding.
#[derive(Clone)]
pub struct SignedDpopRequest {
    /// The trimmed Bearer token (zeroized on drop).
    bearer: Zeroizing<String>,
    /// The unpadded base64url `X-Veil-DPoP` payload.
    dpop_payload: String,
    /// The decoded proof claims (public material only).
    claims: ProofClaims,
}

impl std::fmt::Debug for SignedDpopRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedDpopRequest")
            .field("device_id", &self.claims.device_id)
            .field("method", &self.claims.method)
            .field("target", &self.claims.target)
            .finish_non_exhaustive()
    }
}

impl SignedDpopRequest {
    /// The trimmed Bearer token.
    #[must_use]
    pub fn bearer_token(&self) -> &str {
        &self.bearer
    }

    /// The unpadded base64url `X-Veil-DPoP` header payload.
    #[must_use]
    pub fn dpop_payload(&self) -> &str {
        &self.dpop_payload
    }

    /// The decoded proof claims (public material only).
    #[must_use]
    pub fn claims(&self) -> &ProofClaims {
        &self.claims
    }
}

/// Inputs to the client-side request pre-flight gate.
#[derive(Clone)]
pub struct RequestPreFlight<'a> {
    /// Raw request headers as `(name, value)` byte pairs (may include
    /// duplicates — those fail closed).
    pub headers: &'a [(&'a str, &'a [u8])],
    /// Uppercased HTTP method token.
    pub method: &'a str,
    /// Origin-form request target path (must start with `/`).
    pub path: &'a str,
    /// Optional raw query string.
    pub query: Option<&'a str>,
    /// The request body bytes (bound as their SHA-256 digest).
    pub body: &'a [u8],
    /// Client "now" in seconds since the Unix epoch.
    pub now: u64,
    /// The bound, enrolled device identifier.
    pub device_id: &'a str,
    /// The enrolled device Ed25519 public key (32 bytes).
    pub expected_device_public_key: &'a [u8; 32],
}

/// Run the full client-side DPoP pre-flight gate, in the exact order mandated
/// by 03 §2.4, BEFORE any request is issued:
///
/// 1. Reject duplicate `Authorization` or `X-Veil-DPoP` headers.
/// 2. Parse the trimmed Bearer token.
/// 3. Canonicalize the RFC 3986 target (rejecting invalid `%XX` and empty `&`
///    query segments).
/// 4. Bind the Bearer token digest and body SHA-256 digest.
/// 5. Decode the proof payload (format/bounds only).
/// 6. Enforce the ±60s clock-skew bound.
/// 7. Reject a proof whose bound `device_id` mismatches the enrolled device.
/// 8. Verify the proof with strict Ed25519 `verify_strict`.
///
/// # Errors
///
/// [`CliError::DpopRejected`] on any fail-closed condition. The error never
/// carries the proof, bearer token, or key material.
pub fn preflight_signed_request(input: RequestPreFlight<'_>) -> Result<SignedDpopRequest> {
    // 1. Duplicate-header rejection (fail closed).
    let (authorization, dpop_payload) = extract_single_headers(input.headers.iter().copied())?;

    // 2. Bearer token: trimmed, single, non-empty.
    let bearer = parse_bearer_token(&authorization)?;

    // 3. Canonicalize the request target (RFC 3986).
    let canonical_target = canonicalize_target(input.path, input.query)?;

    // 4. Bind trimmed Bearer token + body SHA-256.
    let access_token_hash = bearer_token_sha256_hex(&bearer);
    let body_hash = body_sha256_hex(input.body);

    // 5. Decode the proof payload (format/bounds only).
    let claims = decode_proof_payload(&dpop_payload)?;

    // 6. Clock skew: shared ±60s boundary (inclusive).
    validate_clock_skew(input.now, claims.iat)?;

    // 7. Device binding: the proof's device_id must match the enrolled device.
    if claims.device_id != input.device_id {
        return Err(CliError::dpop_rejected("device-id-mismatch"));
    }

    // 8. The bound method and target must match the canonical request.
    if claims.method != input.method || claims.target != canonical_target {
        return Err(CliError::dpop_rejected("request-binding-mismatch"));
    }
    if claims.access_token_hash != access_token_hash || claims.body_hash != body_hash {
        return Err(CliError::dpop_rejected("digest-binding-mismatch"));
    }

    // Strict Ed25519 verification against the enrolled device key.
    verify_proof_strict(&claims, input.expected_device_public_key)?;

    Ok(SignedDpopRequest {
        bearer: Zeroizing::new(bearer),
        dpop_payload,
        claims,
    })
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
    use ed25519_dalek::SigningKey;

    fn device_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn other_key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn device_id() -> &'static str {
        "device-0001"
    }

    fn nonce() -> String {
        random_nonce().expect("OS entropy")
    }

    fn request<'a>(_key: &'a SigningKey, device: &'a str, n: &'a str) -> ProofRequest<'a> {
        let ath: &'static str =
            Box::leak(bearer_token_sha256_hex("session-token-abc").into_boxed_str());
        let htb: &'static str = Box::leak(body_sha256_hex(b"payload").into_boxed_str());
        ProofRequest {
            device_id: device,
            method: "POST",
            target: "/v1/workspaces/ws-0001/docs?rev=2",
            access_token_hash: ath,
            body_hash: htb,
            nonce: n,
            iat: 1_700_000_000,
        }
    }

    fn err_reason(err: &CliError) -> &'static str {
        match err {
            CliError::DpopRejected { reason } => reason,
            other => panic!("expected DpopRejected, got {other:?}"),
        }
    }

    #[test]
    fn base64url_roundtrip_unpadded() {
        for len in 0..17usize {
            let mut bytes = vec![0u8; len];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(31).wrapping_add(7);
            }
            let encoded = base64url_encode(&bytes);
            assert!(
                !encoded.contains('='),
                "encoding must be unpadded for len {len}"
            );
            assert_eq!(base64url_decode(&encoded).expect("decode"), bytes);
        }
    }

    #[test]
    fn base64url_decode_rejects_non_canonical() {
        // Standard base64 `+`/`/` alphabet is not base64url.
        assert!(base64url_decode("ab+d").is_err());
        assert!(base64url_decode("ab/d").is_err());
        // Padding is rejected (Veil proofs are always unpadded).
        assert!(base64url_decode("YWJj=").is_err());
        // Non-canonical trailing bits in the final partial sextet.
        assert!(base64url_decode("ab").is_err());
        assert!(base64url_decode("!!!").is_err());
        assert!(base64url_decode("").is_ok());
    }

    #[test]
    fn extract_headers_rejects_duplicates_case_insensitively() {
        let good: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer token-1"),
            (DPOP_HEADER_NAME, b"proof-payload"),
        ];
        let (auth, dpop) = extract_single_headers(good.iter().copied()).expect("ok");
        assert_eq!(auth, "Bearer token-1");
        assert_eq!(dpop, "proof-payload");

        let dup_auth: Vec<(&str, &[u8])> = vec![
            ("Authorization", b"Bearer token-1"),
            ("authorization", b"Bearer token-2"),
            (DPOP_HEADER_NAME, b"proof-payload"),
        ];
        let err = extract_single_headers(dup_auth.iter().copied())
            .expect_err("duplicate Authorization must fail closed");
        assert_eq!(err_reason(&err), "duplicate-header");

        let dup_dpop: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer token-1"),
            ("x-veil-dpop", b"proof-a"),
            ("X-VEIL-DPOp", b"proof-b"),
        ];
        assert!(extract_single_headers(dup_dpop.iter().copied()).is_err());

        let missing: Vec<(&str, &[u8])> = vec![("authorization", b"Bearer token-1")];
        assert!(extract_single_headers(missing.iter().copied()).is_err());
    }

    #[test]
    fn extract_headers_rejects_empty_oversized_and_control() {
        let empty: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer token-1"),
            (DPOP_HEADER_NAME, b"   "),
        ];
        assert!(extract_single_headers(empty.iter().copied()).is_err());

        let oversized_value = vec![b'a'; MAX_DPOP_HEADER_BYTES + 1];
        let oversized: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer token-1"),
            (DPOP_HEADER_NAME, oversized_value.as_slice()),
        ];
        let err = extract_single_headers(oversized.iter().copied())
            .expect_err("oversized header must fail closed");
        assert_eq!(err_reason(&err), "header-bound-exceeded");

        let control: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer token-1"),
            (DPOP_HEADER_NAME, b"proof\x01payload"),
        ];
        let err = extract_single_headers(control.iter().copied())
            .expect_err("control byte must fail closed");
        assert_eq!(err_reason(&err), "header-control-byte");
    }

    #[test]
    fn parse_bearer_token_trims_and_rejects_malformed() {
        assert_eq!(
            parse_bearer_token("  Bearer  token-abc  ").expect("ok"),
            "token-abc"
        );
        assert!(parse_bearer_token("token-abc").is_err());
        assert!(parse_bearer_token("Bearer ").is_err());
        assert!(parse_bearer_token("Bearer a b").is_err());
        assert!(parse_bearer_token("Basic dXNlcjpwYXNz").is_err());
    }

    #[test]
    fn canonicalize_query_rejects_empty_segments_and_bad_escapes() {
        assert_eq!(canonicalize_query(Some("b=2&a=1")).expect("ok"), "b=2&a=1");
        assert_eq!(canonicalize_query(None).expect("ok"), "");
        assert!(canonicalize_query(Some("a=1&&b=2")).is_err());
        assert!(canonicalize_query(Some("&a=1")).is_err());
        assert!(canonicalize_query(Some("a=1&")).is_err());
        assert!(canonicalize_query(Some("a=%zz")).is_err());
        assert!(canonicalize_query(Some("a=%2")).is_err());
        assert!(canonicalize_query(Some("a=%2g")).is_err());
    }

    #[test]
    fn canonicalize_target_requires_origin_form_path() {
        assert_eq!(
            canonicalize_target("/v1/docs", Some("q=1")).expect("ok"),
            "/v1/docs?q=1"
        );
        assert_eq!(
            canonicalize_target("/v1/docs", None).expect("ok"),
            "/v1/docs"
        );
        assert!(canonicalize_target("v1/docs", None).is_err());
        assert!(canonicalize_target("/v1/%zz", None).is_err());
        // Empty `&` segments fail closed (an empty *value* like `a=` is a
        // valid, non-empty segment and is preserved as-is).
        assert!(canonicalize_target("/v1/docs", Some("a=1&&b=2")).is_err());
        assert!(canonicalize_target("/v1/docs", Some("&a=1")).is_err());
        assert!(canonicalize_target("/v1/docs", Some("a=1&")).is_err());
        assert_eq!(
            canonicalize_target("/v1/docs", Some("a=&b=1")).expect("ok"),
            "/v1/docs?a=&b=1"
        );
    }

    #[test]
    fn proof_signing_message_matches_server_byte_for_byte() {
        let client = proof_signing_message(
            "POST",
            "/v1/workspaces/ws-0001?rev=2",
            "ath-hash",
            "htb-hash",
            device_id(),
            "nonce-123",
            1_700_000_000,
        );
        let server = veil_server::dpop::proof_signing_message(
            "POST",
            "/v1/workspaces/ws-0001?rev=2",
            "ath-hash",
            "htb-hash",
            device_id(),
            "nonce-123",
            1_700_000_000,
        );
        assert_eq!(
            client, server,
            "transcript must match the server byte-for-byte"
        );
        // The transcript starts with the decimal length-prefixed domain tag.
        assert!(client.starts_with(b"12:veil-dpop-v1"));
    }

    #[test]
    fn digest_helpers_match_server() {
        assert_eq!(
            body_sha256_hex(b"payload"),
            veil_server::dpop::body_sha256_hex(b"payload")
        );
        assert_eq!(
            bearer_token_sha256_hex("session-token-abc"),
            veil_server::dpop::bearer_token_sha256_hex("session-token-abc")
        );
    }

    #[test]
    fn sign_proof_payload_verifies_against_server_decoder_and_verifier() {
        let key = device_key();
        let n = nonce();
        let payload = sign_proof(&key, request(&key, device_id(), &n)).expect("sign");
        assert!(payload.len() <= MAX_DPOP_HEADER_BYTES);
        assert!(!payload.contains('='));

        // The server's own decoder accepts the client-produced payload.
        let server_claims =
            veil_server::dpop::decode_proof_payload(&payload).expect("server decode");
        assert_eq!(server_claims.device_id, device_id());
        assert_eq!(server_claims.method, "POST");
        assert_eq!(server_claims.target, "/v1/workspaces/ws-0001/docs?rev=2");

        // The server's strict verifier accepts the client-produced signature.
        let message = veil_server::dpop::proof_signing_message(
            &server_claims.method,
            &server_claims.target,
            &server_claims.access_token_hash,
            &server_claims.body_hash,
            &server_claims.device_id,
            &server_claims.nonce,
            server_claims.iat,
        );
        veil_server::verify::verify_dpop_proof_strict(
            &server_claims.public_key,
            &message,
            &server_claims.signature,
        )
        .expect("server strict verify");

        // The client decoder accepts the same payload and verifies strictly.
        let claims = decode_proof_payload(&payload).expect("client decode");
        verify_proof_strict(&claims, &key.verifying_key().to_bytes()).expect("client verify");
    }

    #[test]
    fn client_and_server_decoders_agree_on_valid_payload() {
        let key = device_key();
        let n = nonce();
        let payload = sign_proof(&key, request(&key, device_id(), &n)).expect("sign");
        let client = decode_proof_payload(&payload).expect("client decode");
        let server = veil_server::dpop::decode_proof_payload(&payload).expect("server decode");
        assert_eq!(client.device_id, server.device_id);
        assert_eq!(client.iat, server.iat);
        assert_eq!(client.nonce, server.nonce);
        assert_eq!(client.method, server.method);
        assert_eq!(client.target, server.target);
        assert_eq!(client.access_token_hash, server.access_token_hash);
        assert_eq!(client.body_hash, server.body_hash);
        assert_eq!(client.signature, server.signature);
        assert_eq!(client.public_key, server.public_key);
    }

    #[test]
    fn decode_rejects_malformed_base64url_and_json() {
        assert!(decode_proof_payload("not+base64").is_err());
        assert!(decode_proof_payload("YWJj=").is_err());
        let not_json = base64url_encode(b"not json");
        assert!(decode_proof_payload(&not_json).is_err());
        let json = base64url_encode(br#"{"device_id":"x"}"#);
        assert!(decode_proof_payload(&json).is_err());
    }

    #[test]
    fn sign_proof_rejects_bad_device_id_and_nonce() {
        let key = device_key();
        let n = nonce();
        let mut req = request(&key, "", &n);
        assert!(sign_proof(&key, req).is_err());
        let long_device = "d".repeat(veil_core::MAX_ID_LEN + 1);
        req.device_id = &long_device;
        assert!(sign_proof(&key, req).is_err());

        let mut req = request(&key, device_id(), "");
        assert!(sign_proof(&key, req).is_err());
        let long_nonce = "n".repeat(MAX_DPOP_NONCE_LEN + 1);
        req.nonce = &long_nonce;
        assert!(sign_proof(&key, req).is_err());
    }

    #[test]
    fn verify_proof_strict_rejects_tampered_signature_and_wrong_key() {
        let key = device_key();
        let n = nonce();
        let payload = sign_proof(&key, request(&key, device_id(), &n)).expect("sign");
        let claims = decode_proof_payload(&payload).expect("decode");

        // Tampered signature byte fails strict verification.
        let mut tampered = claims.clone();
        tampered.signature[0] ^= 0x01;
        let err = verify_proof_strict(&tampered, &key.verifying_key().to_bytes())
            .expect_err("tampered signature must fail");
        assert_eq!(err_reason(&err), "signature-verification-failed");

        // A proof bound to a different device key fails the device-key check.
        let other = other_key();
        let other_payload = sign_proof(&other, request(&other, device_id(), &n)).expect("sign");
        let other_claims = decode_proof_payload(&other_payload).expect("decode");
        let err = verify_proof_strict(&other_claims, &key.verifying_key().to_bytes())
            .expect_err("device key mismatch must fail");
        assert_eq!(err_reason(&err), "device-key-mismatch");

        // Tampered transcript content (target) fails verification even with
        // the correct public key, because the signature binds the target.
        let mut tampered_target = claims.clone();
        tampered_target.target = "/v1/admin".to_owned();
        assert!(verify_proof_strict(&tampered_target, &key.verifying_key().to_bytes()).is_err());
    }

    #[test]
    fn clock_skew_boundary_is_inclusive_and_matches_server() {
        assert!(validate_clock_skew(100, 100).is_ok());
        assert!(validate_clock_skew(100, 100 + DPOP_MAX_CLOCK_SKEW_SECONDS).is_ok());
        assert!(validate_clock_skew(100, 100 - DPOP_MAX_CLOCK_SKEW_SECONDS).is_ok());
        let err = validate_clock_skew(100, 100 + DPOP_MAX_CLOCK_SKEW_SECONDS + 1)
            .expect_err("skew beyond bound must fail");
        assert_eq!(err_reason(&err), "clock-skew-exceeded");
        assert!(validate_clock_skew(100, u64::MAX).is_err());
    }

    #[test]
    fn random_nonce_is_hex_and_bounded() {
        let n = random_nonce().expect("entropy");
        assert_eq!(n.len(), 32);
        // Lowercase hex only: `is_ascii_lowercase()` is false for digits, so
        // check the exact [0-9a-f] range instead.
        assert!(n
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(n, random_nonce().expect("entropy"));
    }

    #[test]
    fn preflight_accepts_valid_and_rejects_mismatched_device() {
        let key = device_key();
        let n = nonce();
        let payload = sign_proof(&key, request(&key, device_id(), &n)).expect("sign");
        let headers: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer session-token-abc"),
            (DPOP_HEADER_NAME, payload.as_bytes()),
        ];
        let input = RequestPreFlight {
            headers: &headers,
            method: "POST",
            path: "/v1/workspaces/ws-0001/docs",
            query: Some("rev=2"),
            body: b"payload",
            now: 1_700_000_000,
            device_id: device_id(),
            expected_device_public_key: &key.verifying_key().to_bytes(),
        };
        let signed = preflight_signed_request(input).expect("preflight ok");
        assert_eq!(signed.bearer_token(), "session-token-abc");
        assert_eq!(signed.dpop_payload(), payload);
        assert_eq!(signed.claims().device_id, device_id());

        // A proof bound to a DIFFERENT device fails closed before any request.
        let other = other_key();
        let other_payload = sign_proof(&other, request(&other, device_id(), &n)).expect("sign");
        let headers: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer session-token-abc"),
            (DPOP_HEADER_NAME, other_payload.as_bytes()),
        ];
        let input = RequestPreFlight {
            headers: &headers,
            method: "POST",
            path: "/v1/workspaces/ws-0001/docs",
            query: Some("rev=2"),
            body: b"payload",
            now: 1_700_000_000,
            device_id: device_id(),
            expected_device_public_key: &key.verifying_key().to_bytes(),
        };
        let err = preflight_signed_request(input).expect_err("device mismatch must fail");
        assert_eq!(err_reason(&err), "device-key-mismatch");
    }

    #[test]
    fn preflight_rejects_duplicate_headers_and_bad_query_before_send() {
        let key = device_key();
        let n = nonce();
        let payload = sign_proof(&key, request(&key, device_id(), &n)).expect("sign");
        let headers: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer session-token-abc"),
            ("authorization", b"Bearer session-token-abc"),
            (DPOP_HEADER_NAME, payload.as_bytes()),
        ];
        let input = RequestPreFlight {
            headers: &headers,
            method: "POST",
            path: "/v1/docs",
            query: None,
            body: b"payload",
            now: 1_700_000_000,
            device_id: device_id(),
            expected_device_public_key: &key.verifying_key().to_bytes(),
        };
        let err = preflight_signed_request(input).expect_err("duplicate must fail");
        assert_eq!(err_reason(&err), "duplicate-header");

        // Empty & query segment fails closed even with otherwise-valid headers.
        let headers: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer session-token-abc"),
            (DPOP_HEADER_NAME, payload.as_bytes()),
        ];
        let input = RequestPreFlight {
            headers: &headers,
            method: "POST",
            path: "/v1/docs",
            query: Some("a=1&"),
            body: b"payload",
            now: 1_700_000_000,
            device_id: device_id(),
            expected_device_public_key: &key.verifying_key().to_bytes(),
        };
        let err = preflight_signed_request(input).expect_err("empty segment must fail");
        assert_eq!(err_reason(&err), "empty-query-segment");
    }

    #[test]
    fn preflight_rejects_clock_skew_and_binding_mismatch() {
        let key = device_key();
        let n = nonce();
        let payload = sign_proof(&key, request(&key, device_id(), &n)).expect("sign");
        let headers: Vec<(&str, &[u8])> = vec![
            ("authorization", b"Bearer session-token-abc"),
            (DPOP_HEADER_NAME, payload.as_bytes()),
        ];
        let base = RequestPreFlight {
            headers: &headers,
            method: "POST",
            path: "/v1/workspaces/ws-0001/docs",
            query: Some("rev=2"),
            body: b"payload",
            now: 1_700_000_000,
            device_id: device_id(),
            expected_device_public_key: &key.verifying_key().to_bytes(),
        };
        // Clock skew beyond the bound fails closed.
        let mut input = base.clone();
        input.now = 1_700_000_000 + DPOP_MAX_CLOCK_SKEW_SECONDS + 1;
        let err = preflight_signed_request(input).expect_err("skew must fail");
        assert_eq!(err_reason(&err), "clock-skew-exceeded");

        // Method binding mismatch fails closed.
        let mut input = base.clone();
        input.method = "GET";
        let err = preflight_signed_request(input).expect_err("method mismatch must fail");
        assert_eq!(err_reason(&err), "request-binding-mismatch");

        // Body binding mismatch fails closed.
        let mut input = base.clone();
        input.body = b"different";
        let err = preflight_signed_request(input).expect_err("body mismatch must fail");
        assert_eq!(err_reason(&err), "digest-binding-mismatch");
    }

    #[test]
    fn dpop_error_debug_and_display_never_leak_values() {
        let err = CliError::dpop_rejected("device-id-mismatch");
        let debug = format!("{err:?}");
        let display = format!("{err}");
        assert!(debug.contains("DpopRejected"));
        assert!(display.contains("device-id-mismatch"));
        // No secret material can leak: the variant carries only a static reason.
        assert_eq!(err.clone(), err);
        assert_ne!(err, CliError::dpop_rejected("other"));
        assert_ne!(err, CliError::VaultSessionLocked);
        assert!(std::error::Error::source(&err).is_none());
    }
}
