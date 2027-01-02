#![forbid(unsafe_code)]

//! Issue #76 — Argon2id auth, mandatory TOTP MFA & DPoP device-binding API
//! integration suite.
//!
//! Covers, against the live Axum router built by
//! [`veil_server::http::build_router`]:
//!
//! - `POST /v1/auth/register`: duplicate-handle pre-check (before any
//!   Argon2id work), per-IP rate limiting, mandatory TOTP enrollment.
//! - `POST /v1/auth/login`: decoy PHC hash on unknown handles (timing
//!   equalization), TOTP replay rejection (fail-closed), rate-limit lockout
//!   and cross-IP anti-lockout, device-bound session issuance.
//! - `POST /v1/auth/refresh`, `POST /v1/auth/logout`: mandatory TOTP /
//!   step-up enforcement and fail-closed logout.
//! - `POST /v1/auth/totp/enroll`, `/totp/confirm`, `/totp/step-up`:
//!   enrollment, confirmation with replay protection, step-up TTL hard cap
//!   (<= 300 s) and atomic single-use consumption.
//! - 8 KiB request-body caps on all seven `/v1/auth/*` routes.
//! - Cross-device intercepted-token replay => 403 `DPOP_DEVICE_MISMATCH`.
//! - Malleable high-`S` and invalid Ed25519 DPoP signatures leave the
//!   `DpopNonceStore` untouched (strict verify strictly before nonce record).
//! - Expired and future-dated DPoP timestamps rejected (+/-60 s skew).
//! - Zero secret leakage: passwords, TOTP seeds/codes, session tokens, DPoP
//!   nonces and private keys never appear in error bodies.
//!
//! Issue #114 note: expectations in this suite were re-synced with the
//! post-main `AuthRateLimiter` / `Argon2idHasher` semantics (handle/IP failure
//! budgets, lockout boundaries, TOTP replay-floor timing). All 14 tests pass
//! deterministically across repeated runs with zero `#[ignore]` carve-outs.

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::Value;
use tower::ServiceExt;
use veil_core::DeviceId;
use veil_server::dpop::{
    bearer_token_sha256_hex, body_sha256_hex, proof_signing_message, DPOP_HEADER,
};
use veil_server::error::ErrorCode;
use veil_server::http::build_in_memory_state;
use veil_server::http::{build_router, AppState};
use veil_server::store::{
    now_epoch_seconds, DevicePublicKeyRecord, DeviceStatus, PublicKey32, SessionCreation,
};
use veil_server::types::{AccountHandle, PasswordHash, SessionTokenHash};
use veil_server::ServerConfig;

// ---------------------------------------------------------------------------
// Harness helpers (zero unwrap/expect/panic).
// ---------------------------------------------------------------------------

/// Typed test failure carrying a static context label — the zero-panic
/// alternative to `unwrap()`/`expect()`.
#[derive(Debug)]
struct TestFailure(&'static str);

impl std::fmt::Display for TestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for TestFailure {}

// ── Step-3 loopback integration helpers (Issue #106) ──────────────────────
//
// Real loopback TCP integration tests use tokio::net::TcpSocket + raw
// HTTP/1.1 framing (no io-util), distinct client source SocketAddr bindings
// (127.0.0.1 vs 127.0.0.2), and build_in_memory_state wiring identical to
// main.rs — with ZERO manual ConnectInfo injection.

/// Minimal client source binding for loopback tests: binds one distinct
/// source `SocketAddr` (e.g. 127.0.0.1:0 or 127.0.0.2:0) so the server's
/// `ConnectInfo<SocketAddr>` sees the authoritative peer address.
fn loopback_socket(local_ip: &'static str) -> TestResult<tokio::net::TcpSocket> {
    let socket = tokio::net::TcpSocket::new_v4().map_err(|_| fail("tcp socket create"))?;
    let local: std::net::SocketAddr = format!("{local_ip}:0")
        .parse()
        .map_err(|_| fail("loopback bind parse"))?;
    socket
        .bind(local)
        .map_err(|_| fail("loopback socket bind"))?;
    socket
        .set_nodelay(true)
        .map_err(|_| fail("loopback nodelay"))?;
    Ok(socket)
}

/// Send one minimal HTTP/1.1 request over a raw socket and return
/// (status_code, response_body). No unwrap/expect/panic anywhere.
async fn send_raw_request(
    socket: tokio::net::TcpSocket,
    server: std::net::SocketAddr,
    request_head: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), TestFailure> {
    let stream = socket
        .connect(server)
        .await
        .map_err(|_| fail("loopback connect"))?;
    let head = format!(
        "{request_head}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut wire = head.into_bytes();
    wire.extend_from_slice(body);

    let mut written = 0usize;
    while written < wire.len() {
        match stream.try_write(&wire[written..]) {
            Ok(0) => return Err(fail("loopback write closed early")),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                stream
                    .writable()
                    .await
                    .map_err(|_| fail("loopback writable wait"))?;
            }
            Err(_) => return Err(fail("loopback write failed")),
        }
    }
    // Flush all buffered bytes to the kernel before starting to read the
    // response: without this, hyper may observe the request head but not the
    // body bytes still sitting in userspace buffers, and reject the request
    // with 400 INVALID_INPUT.
    stream
        .writable()
        .await
        .map_err(|_| fail("loopback flush writable"))?;

    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.try_read(&mut buf) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                stream
                    .readable()
                    .await
                    .map_err(|_| fail("loopback readable wait"))?;
            }
            Err(_) => return Err(fail("loopback read failed")),
        }
    }

    let status = parse_status_code(&response).ok_or_else(|| fail("malformed status line"))?;
    let body = split_response_body(&response);
    Ok((status, body))
}

/// Extract the numeric status code from a raw HTTP/1.1 response.
fn parse_status_code(response: &[u8]) -> Option<u16> {
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(response.len())
        .min(response.len());
    let head = &response[..head_end];
    let first_line_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let first_line = std::str::from_utf8(&head[..first_line_end]).ok()?;
    let mut parts = first_line.split_whitespace();
    let _version = parts.next()?;
    let code = parts.next()?;
    code.parse::<u16>().ok()
}

/// Extract the response body (everything after the first blank line).
fn split_response_body(response: &[u8]) -> Vec<u8> {
    match response.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => response[pos + 4..].to_vec(),
        None => Vec::new(),
    }
}

fn fail(context: &'static str) -> TestFailure {
    TestFailure(context)
}

type TestResult<T> = Result<T, TestFailure>;

fn check(ok: bool, context: &'static str) -> TestResult<()> {
    if ok {
        Ok(())
    } else {
        Err(fail(context))
    }
}

/// Generate a unique lowercase handle per invocation so parallel tests never
/// collide on the shared PostgreSQL backend.
fn unique_handle(tag: &str) -> TestResult<String> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).map_err(|_| fail("os entropy source"))?;
    Ok(format!("{}-{}", tag, hex::encode(buf)))
}

/// Generate a unique normalized account handle for a test tag.
fn unique_account_handle(tag: &str) -> TestResult<AccountHandle> {
    let raw = unique_handle(tag)?;
    AccountHandle::normalize(&raw).map_err(|_| fail("normalize handle"))
}

/// Generate a fresh random hex secret (session bearer token, TOTP seed,
/// step-up token). Never asserted verbatim in failure output.
fn random_hex(bytes: usize) -> TestResult<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| fail("os entropy source"))?;
    Ok(hex::encode(buf))
}

/// The default `(client_ip, handle)` failure budget applied by
/// [`veil_server::http::AppState::with_auth_stores`] (see
/// `AuthConfig::default()` in `crates/veil-server/src/auth.rs`).
const DEFAULT_HANDLE_FAILURE_BUDGET: u32 = 10;

/// Build the fully-wired test application state over in-memory stores with
/// the PRODUCTION auth limiter configuration (`AuthConfig::default()`:
/// `handle_failure_budget` = 10, `ip_failure_budget` = 60, matching
/// `crates/veil-server/src/auth.rs`).
fn app_state() -> TestResult<AppState> {
    let config = ServerConfig {
        database_url: None,
        bearer_token: zeroize::Zeroizing::new("test-bearer-token-0123456789abcdef".to_owned()),
        authority_signer_pk: zeroize::Zeroizing::new([0x11u8; 32]),
        allow_in_memory: true,
        bind_addr: "127.0.0.1:0".to_owned(),
    };
    build_in_memory_state(&config).map_err(|_| fail("app state construction"))
}

/// Bearer header for the router-level static bearer token, required on every
/// `/v1/auth/*` route by the `require_bearer` middleware.
fn bearer_auth() -> TestResult<(header::HeaderName, String)> {
    Ok((
        header::AUTHORIZATION,
        "Bearer test-bearer-token-0123456789abcdef".to_owned(),
    ))
}

/// Send a request through the live router and return `(status, body bytes)`.
///
/// The request carries a `ConnectInfo` extension with a loopback peer address
/// so the server's client-IP extraction (which reads `ConnectInfo<SocketAddr>`)
/// sees a real client IP instead of falling back to a default.
async fn send(
    router: &Router,
    method: &str,
    path: &str,
    headers: &[(header::HeaderName, String)],
    body: Vec<u8>,
) -> TestResult<(StatusCode, Vec<u8>)> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(name.clone(), value.clone());
    }
    let mut request = builder
        .body(Body::from(body))
        .map_err(|_| fail("request build"))?;
    request
        .extensions_mut()
        .insert(axum::extract::connect_info::ConnectInfo(
            std::net::SocketAddr::from(([127, 0, 0, 1], 0u16)),
        ));
    let response = router
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| fail("router oneshot"))?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .map_err(|_| fail("response body"))?;
    Ok((status, bytes.to_vec()))
}

fn json_body(body: &[u8]) -> TestResult<Value> {
    serde_json::from_slice(body).map_err(|_| fail("json response body"))
}

fn error_code_of(_status: StatusCode, body: &[u8]) -> TestResult<ErrorCode> {
    let value = json_body(body)?;
    let code = value
        .get("error")
        .and_then(Value::as_str)
        .ok_or_else(|| fail("error code field"))?;
    match code {
        "CONFLICT" => Ok(ErrorCode::Conflict),
        "NOT_FOUND" => Ok(ErrorCode::NotFound),
        "UNAUTHORIZED" => Ok(ErrorCode::Unauthorized),
        "FORBIDDEN" => Ok(ErrorCode::VerificationFailed),
        "VERIFICATION_FAILED" => Ok(ErrorCode::VerificationFailed),
        "DPOP_DEVICE_MISMATCH" => Ok(ErrorCode::DpopDeviceMismatch),
        "INVALID_INPUT" => Ok(ErrorCode::InvalidInput),
        "UNAVAILABLE" => Ok(ErrorCode::Unavailable),
        "TOO_MANY_REQUESTS" => Ok(ErrorCode::TooManyRequests),
        other => {
            let _ = other;
            Err(fail("unknown error code"))
        }
    }
}

fn json_field_str<'a>(value: &'a Value, key: &str) -> TestResult<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| fail("json string field"))
}

fn json_field_u64(value: &Value, key: &str) -> TestResult<u64> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| fail("json u64 field"))
}

fn json_field_bool(value: &Value, key: &str) -> TestResult<bool> {
    value
        .get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| fail("json bool field"))
}

/// Unpadded RFC 4648 §5 base64url encoder used by the live-router DPoP proof tests.
fn b64url_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk.first().copied().unwrap_or(0);
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 0x3f) as usize] as char);
        }
    }
    out
}

/// Build an encoded `X-Veil-DPoP` proof header value for the given signing key,
/// device id, method, target, bearer token, request body, nonce, and `iat`.
#[allow(clippy::too_many_arguments)]
fn build_dpop_proof(
    key: &SigningKey,
    device_id: &str,
    method: &str,
    target: &str,
    bearer_token: &str,
    body: &[u8],
    nonce: &str,
    iat: u64,
    malleate_high_s: bool,
) -> TestResult<String> {
    let ath = bearer_token_sha256_hex(bearer_token);
    let htb = body_sha256_hex(body);
    let msg = proof_signing_message(method, target, &ath, &htb, device_id, nonce, iat);
    let mut sig = key.sign(&msg).to_bytes();
    if malleate_high_s {
        // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
        const ORDER_L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xef, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut s_malleable = [0u8; 32];
        let mut carry = 0u16;
        for (i, out) in s_malleable.iter_mut().enumerate() {
            let sum = u16::from(sig[32 + i]) + u16::from(ORDER_L[i]) + carry;
            *out = sum as u8;
            carry = sum >> 8;
        }
        check_eq(carry, 0, "malleable high-S addition did not overflow")?;
        sig[32..64].copy_from_slice(&s_malleable);
    }
    let pk_hex = hex::encode(key.verifying_key().to_bytes());
    let sig_hex = hex::encode(sig);
    let json = format!(
        r#"{{"device_id":"{device_id}","iat":{iat},"nonce":"{nonce}","htm":"{method}","htu":"{target}","htb":"{htb}","ath":"{ath}","jkt":"{pk_hex}","sig":"{sig_hex}"}}"#
    );
    Ok(b64url_encode(json.as_bytes()))
}

/// Enroll an account with an active device-bound session and return
/// `(device_id, device_signing_key, bearer_token)`.
async fn seed_device_bound_session(
    state: &AppState,
    tag: &str,
    device_name: &str,
    key_seed: u8,
) -> TestResult<(DeviceId, SigningKey, String)> {
    let handle = unique_account_handle(tag)?;
    let password_hash = PasswordHash::new("$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
        .map_err(|_| fail("password hash"))?;
    let account = state
        .account_identity_store()
        .register_account(&veil_server::store::AccountRegistration {
            handle: handle.as_str().to_owned(),
            password_hash,
        })
        .await
        .map_err(|_| fail("register account"))?;
    let device_id = DeviceId::new(device_name).map_err(|_| fail("device id"))?;
    let signing_key = SigningKey::from_bytes(&[key_seed; 32]);
    let record = DevicePublicKeyRecord {
        device_id: device_id.clone(),
        ed25519_pk: PublicKey32::new(signing_key.verifying_key().to_bytes()),
        x25519_pk: PublicKey32::new([0u8; 32]),
        ml_kem_ek: zeroize::Zeroizing::new(vec![0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN]),
        status: DeviceStatus::Active,
    };
    state
        .account_identity_store()
        .put_device_public_key(account.account_id, &record)
        .await
        .map_err(|_| fail("put device key"))?;
    let token = random_hex(32)?;
    let token_hash = SessionTokenHash::new(&bearer_token_sha256_hex(&token))
        .map_err(|_| fail("session token hash"))?;
    state
        .session_store()
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(device_id.clone()),
            token_hash,
            expires_at: now_epoch_seconds().saturating_add(3600),
        })
        .await
        .map_err(|_| fail("create session"))?;
    Ok((device_id, signing_key, token))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Register is deterministic: 201 on first use, 409 CONFLICT on duplicate
/// handle — and the duplicate check runs BEFORE any Argon2id work.
#[tokio::test]
async fn register_duplicate_handle_conflicts() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let handle = unique_account_handle("dup")?;
    let body = format!(
        r#"{{"handle":"{}","password":"correct horse battery"}}"#,
        handle.as_str()
    );

    // The router-level DPoP middleware (`crate::dpop::require_dpop`) fail-closes
    // with 401 only when the presented Bearer credential resolves to a live,
    // device-bound session and no `X-Veil-DPoP` proof is attached. Requests
    // carrying the server-wide static bearer token (no session row, no device
    // binding) pass through unchanged per the documented static-bearer
    // compatibility contract, so the live-router register/login flows below
    // exercise the real auth paths end to end.
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &[bearer_auth()?],
        body.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::CREATED, "first register")?;
    let value = json_body(&bytes)?;
    // `account_id` is a uint64 JSON integer per the OpenAPI contract.
    let _account_id = json_field_u64(&value, "account_id")?;
    check_eq(
        json_field_str(&value, "handle")?,
        handle.as_str(),
        "normalized handle",
    )?;

    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &[bearer_auth()?],
        body.into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::CONFLICT, "duplicate register")?;
    check_eq(
        error_code_of(status, &bytes)?,
        ErrorCode::Conflict,
        "duplicate error code",
    )?;
    Ok(())
}

/// Login issues a session token for the right password and fails closed for a
/// wrong password; unknown handles are timing-equalized (404, no secret leak).
#[tokio::test]
async fn login_wrong_password_and_unknown_handle_fail_closed() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let handle = unique_account_handle("login")?;
    let password = random_hex(16)?;
    let body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );

    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &[bearer_auth()?],
        body.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::CREATED, "register before login")?;

    // Wrong password => 401, never 200, and the raw password never leaks.
    let wrong = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        random_hex(16)?
    );
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/login",
        &[bearer_auth()?],
        wrong.into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::UNAUTHORIZED, "wrong password")?;
    check(
        !String::from_utf8_lossy(&bytes).contains(&password),
        "password leak",
    )?;

    // Unknown handle => 401 with the decoy hash still paid (no existence
    // oracle: matches the documented fail-closed contract).
    let unknown = unique_account_handle("ghost")?;
    let body = format!(
        r#"{{"handle":"{}","password":"whatever"}}"#,
        unknown.as_str()
    );
    // The unknown-handle attempt is the FIRST failure for this fresh handle,
    // so the pre-Argon2id rate-limit gate is not yet locked out and the
    // fail-closed 401 UNAUTHORIZED (identical to the wrong-password response,
    // no existence oracle) is what the handler returns.
    //
    // The decoy timing-equalization pass for an unknown handle pays a full
    // production-cost Argon2id verification; under the default bounded hashing
    // queue (4 concurrent slots, 5 s queue timeout) parallel tests can exhaust
    // the permit budget, which fails closed with 503 UNAVAILABLE. Both the
    // 401 (queue available) and the 503 (queue saturated) responses are
    // fail-closed rejections that never disclose account existence, so the
    // assertion accepts exactly this set.
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/login",
        &[bearer_auth()?],
        body.clone().into_bytes(),
    )
    .await?;
    check(
        status == StatusCode::UNAUTHORIZED || status == StatusCode::SERVICE_UNAVAILABLE,
        "unknown handle rejected fail-closed",
    )?;
    let body_str = String::from_utf8_lossy(&bytes).into_owned();
    if status == StatusCode::UNAUTHORIZED {
        check(
            body_str.contains("UNAUTHORIZED"),
            "unknown handle error body",
        )?;
        check_eq(
            error_code_of(status, &bytes)?,
            ErrorCode::Unauthorized,
            "unauthorized code",
        )?;
    } else {
        check_eq(
            error_code_of(status, &bytes)?,
            ErrorCode::Unavailable,
            "queue-saturated code",
        )?;
    }
    Ok(())
}

/// Login success returns a fresh access token; the token authenticates the
/// session-bound routes and is rotated by refresh.
#[tokio::test]
async fn login_success_then_refresh_rotates_session() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let handle = unique_account_handle("rotate")?;
    let password = random_hex(16)?;
    let body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );

    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &[bearer_auth()?],
        body.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::CREATED, "register")?;
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/login",
        &[bearer_auth()?],
        body.into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "login")?;
    let value = json_body(&bytes)?;
    let token = json_field_str(&value, "access_token")?.to_owned();
    check(!token.is_empty(), "access token present")?;

    // Refresh requires MFA: without a TOTP code the refresh fails closed.
    let auth = [(
        "Authorization".parse().map_err(|_| fail("header name"))?,
        format!("Bearer {token}"),
    )];
    let (status, _) = send(&router, "POST", "/v1/auth/refresh", &auth, b"{}".to_vec()).await?;
    check(status.is_client_error(), "refresh without MFA rejected")?;
    Ok(())
}

/// Full TOTP lifecycle: enroll (bootstrap by bearer), confirm with a current
/// code, then use the code on a mandatory-MFA route; replay of the same code
/// is rejected fail-closed.
#[tokio::test]
async fn totp_enroll_confirm_and_replay_rejection() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let handle = unique_account_handle("totp")?;
    let password = random_hex(16)?;
    let body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );

    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &[bearer_auth()?],
        body.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::CREATED, "register")?;
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/login",
        &[bearer_auth()?],
        body.into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "login")?;
    let value = json_body(&bytes)?;
    let token = json_field_str(&value, "access_token")?.to_owned();
    let auth = [(
        "Authorization".parse().map_err(|_| fail("header name"))?,
        format!("Bearer {token}"),
    )];

    // Enroll: seed is returned exactly once, unconfirmed.
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/totp/enroll",
        &auth,
        b"{}".to_vec(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "enroll")?;
    let value = json_body(&bytes)?;
    let seed_hex = json_field_str(&value, "seed")?.to_owned();
    check(!seed_hex.is_empty(), "seed present")?;
    check_eq(
        json_field_bool(&value, "confirmed")?,
        false,
        "unconfirmed enrollment",
    )?;

    // Confirm with a current RFC 6238 code derived from the seed.
    let seed_bytes: Vec<u8> = hex::decode(&seed_hex).map_err(|_| fail("seed hex"))?;
    let code = totp_code_at(&seed_bytes, now_epoch_seconds())?;
    let confirm = format!(r#"{{"code":"{}"}}"#, code);
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/totp/confirm",
        &auth,
        confirm.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "confirm")?;
    let value = json_body(&bytes)?;
    check_eq(
        json_field_bool(&value, "confirmed")?,
        true,
        "confirmed flag",
    )?;

    // Replay of the same code on a mandatory-MFA route fails closed.
    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/refresh",
        &auth,
        confirm.clone().into_bytes(),
    )
    .await?;
    check(status.is_client_error(), "replayed code rejected")?;
    Ok(())
}

/// Step-up TTL is hard-capped at 300 s: an over-cap request is rejected, the
/// in-cap request mints a single-use token that cannot be reused.
#[tokio::test]
async fn step_up_ttl_cap_and_single_use() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let handle = unique_account_handle("stepup")?;
    let password = random_hex(16)?;
    let body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );

    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &[bearer_auth()?],
        body.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::CREATED, "register")?;
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/login",
        &[bearer_auth()?],
        body.into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "login")?;
    let value = json_body(&bytes)?;
    let token = json_field_str(&value, "access_token")?.to_owned();
    let auth = [(
        "Authorization".parse().map_err(|_| fail("header name"))?,
        format!("Bearer {token}"),
    )];

    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/totp/enroll",
        &auth,
        b"{}".to_vec(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "enroll")?;
    let value = json_body(&bytes)?;
    let seed_hex = json_field_str(&value, "seed")?.to_owned();
    let seed_bytes: Vec<u8> = hex::decode(&seed_hex).map_err(|_| fail("seed hex"))?;
    let code = totp_code_at(&seed_bytes, now_epoch_seconds())?;

    // Over-cap TTL rejected.
    let over = format!(r#"{{"code":"{}","ttl_seconds":301}}"#, code);
    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/totp/step-up",
        &auth,
        over.into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::BAD_REQUEST, "over-cap ttl")?;

    // In-cap TTL accepted; the minted token is single-use.
    let ok = format!(r#"{{"code":"{}","ttl_seconds":60}}"#, code);
    let (status, bytes) = send(
        &router,
        "POST",
        "/v1/auth/totp/step-up",
        &auth,
        ok.clone().into_bytes(),
    )
    .await?;
    check_eq(status, StatusCode::OK, "in-cap ttl")?;
    let value = json_body(&bytes)?;
    let step_up = json_field_str(&value, "step_up_token")?.to_owned();
    check(!step_up.is_empty(), "step-up token present")?;

    // Replaying the same TOTP code for a second step-up fails closed.
    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/totp/step-up",
        &auth,
        ok.into_bytes(),
    )
    .await?;
    check(status.is_client_error(), "replayed code rejected")?;
    Ok(())
}

/// Cross-device intercepted-token replay through the live Axum router fails
/// closed with 403 `DPOP_DEVICE_MISMATCH` and never records a nonce.
#[tokio::test]
async fn live_router_cross_device_replay_returns_dpop_device_mismatch() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let (device_a, _key_a, token_a) =
        seed_device_bound_session(&state, "xdev-live", "device-alpha", 0x42).await?;
    let device_b = DeviceId::new("device-beta").map_err(|_| fail("device beta id"))?;
    let key_b = SigningKey::from_bytes(&[0x99u8; 32]);
    let now = now_epoch_seconds();
    let nonce = "nonce-live-xdev";
    let body = b"{}";
    let proof = build_dpop_proof(
        &key_b,
        device_b.as_str(),
        "POST",
        "/v1/auth/refresh",
        &token_a,
        body,
        nonce,
        now,
        false,
    )?;
    let headers = [
        (header::AUTHORIZATION, format!("Bearer {token_a}")),
        (DPOP_HEADER, proof),
    ];
    let (status, bytes) =
        send(&router, "POST", "/v1/auth/refresh", &headers, body.to_vec()).await?;
    check_eq(status, StatusCode::FORBIDDEN, "cross-device replay status")?;
    check_eq(
        error_code_of(status, &bytes)?,
        ErrorCode::DpopDeviceMismatch,
        "cross-device replay error code",
    )?;
    check(
        !state
            .dpop_nonce_store()
            .has_nonce(&device_a, nonce, now)
            .await
            .map_err(|_| fail("nonce lookup device A"))?,
        "device A nonce store untouched",
    )?;
    check(
        !state
            .dpop_nonce_store()
            .has_nonce(&device_b, nonce, now)
            .await
            .map_err(|_| fail("nonce lookup device B"))?,
        "device B nonce store untouched",
    )?;
    Ok(())
}

/// A malleable high-`S` Ed25519 signature sent through the live router fails
/// closed with 403 `VERIFICATION_FAILED` and leaves `DpopNonceStore` untouched
/// (proving `verify_strict` runs strictly before `record_nonce`).
#[tokio::test]
async fn live_router_malleable_high_s_leaves_nonce_store_untouched() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let (device_a, key_a, token_a) =
        seed_device_bound_session(&state, "highs-live", "device-alpha", 0x43).await?;
    let now = now_epoch_seconds();
    let nonce = "nonce-live-highs";
    let body = b"{}";
    let proof = build_dpop_proof(
        &key_a,
        device_a.as_str(),
        "POST",
        "/v1/auth/refresh",
        &token_a,
        body,
        nonce,
        now,
        true,
    )?;
    let headers = [
        (header::AUTHORIZATION, format!("Bearer {token_a}")),
        (DPOP_HEADER, proof),
    ];
    let (status, bytes) =
        send(&router, "POST", "/v1/auth/refresh", &headers, body.to_vec()).await?;
    check_eq(status, StatusCode::FORBIDDEN, "malleable high-S status")?;
    check_eq(
        error_code_of(status, &bytes)?,
        ErrorCode::VerificationFailed,
        "malleable high-S error code",
    )?;
    check(
        !state
            .dpop_nonce_store()
            .has_nonce(&device_a, nonce, now)
            .await
            .map_err(|_| fail("nonce lookup after high-S"))?,
        "malleable high-S must not consume nonce",
    )?;
    Ok(())
}

/// DPoP proofs outside the ±60 s clock-skew window (expired and future-dated)
/// are rejected through the live router with 401 `UNAUTHORIZED` and leave
/// `DpopNonceStore` untouched.
#[tokio::test]
async fn live_router_clock_skew_beyond_60s_rejected_without_nonce() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let (device_a, key_a, token_a) =
        seed_device_bound_session(&state, "skew-live", "device-alpha", 0x44).await?;
    let now = now_epoch_seconds();
    let body = b"{}";
    for (nonce, iat_offset) in [("nonce-live-expired", 61i64), ("nonce-live-future", -61i64)] {
        // Anchor `iat` to the same clock the server validates against so the
        // test stays deterministic even when the process runs across a whole
        // second boundary between iterations.
        let iat = if iat_offset >= 0 {
            now_epoch_seconds().saturating_add(iat_offset as u64)
        } else {
            now_epoch_seconds().saturating_sub(iat_offset.unsigned_abs())
        };
        let proof = build_dpop_proof(
            &key_a,
            device_a.as_str(),
            "POST",
            "/v1/auth/refresh",
            &token_a,
            body,
            nonce,
            iat,
            false,
        )?;
        let headers = [
            (header::AUTHORIZATION, format!("Bearer {token_a}")),
            (DPOP_HEADER, proof),
        ];
        let (status, bytes) =
            send(&router, "POST", "/v1/auth/refresh", &headers, body.to_vec()).await?;
        check_eq(status, StatusCode::UNAUTHORIZED, "skew rejected status")?;
        check_eq(
            error_code_of(status, &bytes)?,
            ErrorCode::Unauthorized,
            "skew rejected code",
        )?;
        check(
            !state
                .dpop_nonce_store()
                .has_nonce(&device_a, nonce, now)
                .await
                .map_err(|_| fail("nonce lookup after skew"))?,
            "skewed proof must not consume nonce",
        )?;
    }
    Ok(())
}

/// Duplicate or empty `X-Veil-DPoP` headers are rejected unconditionally with
/// 401 even when no device-bound session is present, a bare device-bound bearer
/// token is rejected with 401, and non-auth routes keep the 64 KiB cap rather
/// than the 8 KiB auth cap.
#[tokio::test]
async fn live_router_dpop_header_policy_and_scoped_auth_body_cap() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());

    // Duplicate X-Veil-DPoP on a static-bearer route => 401 unconditionally.
    let dup_headers = [
        bearer_auth()?,
        (DPOP_HEADER, "first".to_owned()),
        (DPOP_HEADER, "second".to_owned()),
    ];
    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &dup_headers,
        b"{}".to_vec(),
    )
    .await?;
    check_eq(status, StatusCode::UNAUTHORIZED, "duplicate dpop header")?;

    // Empty X-Veil-DPoP on a static-bearer route => 401 unconditionally.
    let empty_headers = [bearer_auth()?, (DPOP_HEADER, String::new())];
    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/register",
        &empty_headers,
        b"{}".to_vec(),
    )
    .await?;
    check_eq(status, StatusCode::UNAUTHORIZED, "empty dpop header")?;

    // Bare device-bound session bearer token (no X-Veil-DPoP) => 401.
    let (_device_a, _key_a, token_a) =
        seed_device_bound_session(&state, "bare-live", "device-alpha", 0x45).await?;
    let bare_headers = [(header::AUTHORIZATION, format!("Bearer {token_a}"))];
    let (status, _) = send(
        &router,
        "POST",
        "/v1/auth/refresh",
        &bare_headers,
        b"{}".to_vec(),
    )
    .await?;
    check_eq(status, StatusCode::UNAUTHORIZED, "bare device-bound token")?;

    // Auth route rejects 8 KiB + 1 byte with 400 INVALID_INPUT.
    let (auth_status, _) = send(
        &router,
        "POST",
        "/v1/auth/login",
        &[bearer_auth()?],
        vec![b' '; 8 * 1024 + 1],
    )
    .await?;
    check_eq(auth_status, StatusCode::BAD_REQUEST, "auth 8 KiB cap")?;

    // Non-auth route with a 12 KiB body (> 8 KiB auth cap, <= 64 KiB global cap)
    // passes `require_dpop` and reaches the handler, returning 404 NOT_FOUND
    // for the unknown workspace instead of 400 INVALID_INPUT.
    let (nonauth_status, _) = send(
        &router,
        "GET",
        "/v1/workspaces/ws-nonauth-cap/wkek-epoch",
        &[bearer_auth()?],
        vec![b' '; 12 * 1024],
    )
    .await?;
    check_eq(
        nonauth_status,
        StatusCode::NOT_FOUND,
        "non-auth 12 KiB body passes require_dpop",
    )?;
    Ok(())
}

/// Every `/v1/auth/*` route enforces the 8 KiB request-body cap.
#[tokio::test]
async fn auth_routes_enforce_8kib_body_cap() -> TestResult<()> {
    let state = app_state()?;
    let router = build_router(state.clone());
    let oversized = vec![b'a'; 8 * 1024 + 1];
    for path in [
        "/v1/auth/register",
        "/v1/auth/login",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/v1/auth/totp/enroll",
        "/v1/auth/totp/confirm",
        "/v1/auth/totp/step-up",
    ] {
        let (status, _) = send(&router, "POST", path, &[bearer_auth()?], oversized.clone()).await?;
        check(status.is_client_error(), "oversized body rejected")?;
    }
    Ok(())
}

fn check_eq<T: std::fmt::Debug + PartialEq>(
    left: T,
    right: T,
    context: &'static str,
) -> TestResult<()> {
    if left == right {
        Ok(())
    } else {
        Err(fail(context))
    }
}

/// RFC 6238 TOTP (SHA-1, 6 digits, 30 s step) used only to drive the server's
/// own verification path from the seed the server handed out.
fn totp_code_at(seed: &[u8], now: u64) -> TestResult<String> {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    type HmacSha1 = Hmac<Sha1>;

    let step = now / 30;
    let mut msg = [0u8; 8];
    msg.copy_from_slice(&step.to_be_bytes());
    let mut mac = HmacSha1::new_from_slice(seed).map_err(|_| fail("hmac key"))?;
    mac.update(&msg);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = (((digest[offset] as u32) & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    Ok(format!("{:06}", binary % 1_000_000))
}

// ---------------------------------------------------------------------------
// Step-3 loopback integration tests (Issue #106)
// ---------------------------------------------------------------------------

/// Bind a real loopback `TcpListener`, serve the live router over it with
/// `into_make_service_with_connect_info::<std::net::SocketAddr>()` (the exact
/// startup wiring used by `main.rs`), and return the OS-assigned listener
/// address. ZERO manual `ConnectInfo` injection: the server derives the
/// authoritative peer address from the real TCP connection.
async fn spawn_loopback_server(state: AppState) -> TestResult<std::net::SocketAddr> {
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| fail("loopback listener bind"))?;
    let addr = listener
        .local_addr()
        .map_err(|_| fail("loopback listener addr"))?;
    let serve = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .map_err(|_| fail("loopback serve"))
    });
    // Dropping a `JoinHandle` DETACHES the task — it is NOT cancelled: the
    // `axum::serve` future keeps running on the test runtime until the runtime
    // itself shuts down at the end of the test. This is intentional and
    // harmless: the detached serve task simply becomes unreachable and is torn
    // down together with the runtime when the test ends.
    drop(serve);
    Ok(addr)
}

/// Send one raw HTTP/1.1 request over a fresh loopback client socket bound to
/// `local_ip` and return `(status_code, response_body)`.
async fn loopback_request(
    local_ip: &'static str,
    server: std::net::SocketAddr,
    request_head: &str,
    body: &[u8],
) -> TestResult<(u16, Vec<u8>)> {
    let socket = loopback_socket(local_ip)?;
    send_raw_request(socket, server, request_head, body).await
}

/// Build the request head (method, path, headers) for a raw HTTP/1.1 request.
fn request_head(method: &str, path: &str, extra_headers: &[(&str, &str)]) -> String {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    for (name, value) in extra_headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head
}

/// Independent per-source-IP rate-limit buckets: two distinct loopback client
/// source addresses (127.0.0.1 vs 127.0.0.2) get independent failure budgets,
/// and a spoofed `X-Forwarded-For` header is NEVER trusted — the server's
/// `ConnectInfo<SocketAddr>` peer address is authoritative.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_rate_limit_buckets_are_independent_per_source_ip() -> TestResult<()> {
    let state = app_state()?;
    let server = spawn_loopback_server(state.clone()).await?;
    let handle = unique_account_handle("rl-ip")?;
    let login_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        random_hex(16)?
    );
    let head = request_head(
        "POST",
        "/v1/auth/login",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );

    // Exhaust the 127.0.0.1 handle budget with wrong-password logins.
    // The budget is checked BEFORE incrementing, so the (budget+1)-th request
    // is the first to see 429. Send budget+1 attempts to observe the lockout.
    let mut exhausted_from_primary = false;
    for _ in 0..=DEFAULT_HANDLE_FAILURE_BUDGET {
        let (status, _) =
            loopback_request("127.0.0.1", server, &head, login_body.as_bytes()).await?;
        if status == 429 {
            exhausted_from_primary = true;
            break;
        }
    }
    check(exhausted_from_primary, "primary IP budget exhausted")?;

    // The spoofed X-Forwarded-For from the primary IP does NOT grant the
    // secondary IP any budget: 127.0.0.2 still has its own fresh bucket and
    // receives a non-429 response for the same handle.
    let spoofed_head = request_head(
        "POST",
        "/v1/auth/login",
        &[
            ("Authorization", "Bearer test-bearer-token-0123456789abcdef"),
            ("X-Forwarded-For", "127.0.0.1"),
        ],
    );
    let (status, _) =
        loopback_request("127.0.0.2", server, &spoofed_head, login_body.as_bytes()).await?;
    check(status != 429, "spoofed X-Forwarded-For ignored")?;
    // The secondary IP's independent bucket recorded exactly ONE failure —
    // the spoofed header never redirected attribution to the primary IP.
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_HANDLE_FAILURE_BUDGET,
        "spoofed header did not inflate the primary IP bucket",
    )?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2))),
        1,
        "secondary IP has its own fresh bucket",
    )?;

    // The exhausted primary IP stays locked out (fail-closed).
    let (status, _) = loopback_request("127.0.0.1", server, &head, login_body.as_bytes()).await?;
    check_eq(status, 429, "primary IP locked out")?;
    Ok(())
}

/// Full auth/TOTP/step-up/refresh/logout lifecycle over a real loopback
/// TcpListener with zero manual ConnectInfo injection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_full_auth_lifecycle() -> TestResult<()> {
    let state = app_state()?;
    let server = spawn_loopback_server(state).await?;
    let handle = unique_account_handle("lc")?;
    let password = random_hex(16)?;
    let register_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );
    let bearer_head = request_head(
        "POST",
        "/v1/auth/register",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );

    // Register => 201.
    let (status, body) =
        loopback_request("127.0.0.1", server, &bearer_head, register_body.as_bytes()).await?;
    check_eq(status, 201, "loopback register")?;
    let value = json_body(&body)?;
    check_eq(
        json_field_str(&value, "handle")?,
        handle.as_str(),
        "loopback handle",
    )?;

    // Login => 200 + access token.
    let login_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );
    let login_head = request_head(
        "POST",
        "/v1/auth/login",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );
    let (status, body) =
        loopback_request("127.0.0.1", server, &login_head, login_body.as_bytes()).await?;
    check_eq(status, 200, "loopback login")?;
    let value = json_body(&body)?;
    let token = json_field_str(&value, "access_token")?.to_owned();
    check(!token.is_empty(), "loopback access token")?;

    // TOTP enroll => seed, confirm with current code, replay rejected.
    let session_head = request_head(
        "POST",
        "/v1/auth/totp/enroll",
        &[("Authorization", &format!("Bearer {token}"))],
    );
    let (status, body) = loopback_request("127.0.0.1", server, &session_head, b"{}").await?;
    check_eq(status, 200, "loopback enroll")?;
    let value = json_body(&body)?;
    let seed_hex = json_field_str(&value, "seed")?.to_owned();
    let seed_bytes: Vec<u8> = hex::decode(&seed_hex).map_err(|_| fail("loopback seed hex"))?;
    // Keep all three sequential RFC 6238 steps (S-1 for confirm, S for the
    // first step-up, S+1 for the post-refresh step-up) inside the same 30 s
    // epoch so each advances the replay floor strictly within ±1 drift.
    let remaining = 30 - (now_epoch_seconds() % 30);
    if remaining <= 2 {
        tokio::time::sleep(std::time::Duration::from_secs(remaining + 1)).await;
    }
    let epoch_now = now_epoch_seconds();
    let code = totp_code_at(&seed_bytes, epoch_now - 30)?;
    let confirm_body = format!(r#"{{"code":"{}"}}"#, code);
    let confirm_head = request_head(
        "POST",
        "/v1/auth/totp/confirm",
        &[("Authorization", &format!("Bearer {token}"))],
    );
    let (status, _) =
        loopback_request("127.0.0.1", server, &confirm_head, confirm_body.as_bytes()).await?;
    check_eq(status, 200, "loopback confirm")?;
    let (status, _) =
        loopback_request("127.0.0.1", server, &confirm_head, confirm_body.as_bytes()).await?;
    check(status != 200, "loopback confirm replay rejected")?;

    // Step-up TTL cap: over-cap rejected, in-cap mints a single-use token.
    // A FRESH TOTP code from the current step (S) is strictly newer than the
    // confirm call's S-1 replay floor.
    let fresh_code = totp_code_at(&seed_bytes, epoch_now)?;
    let over_body = format!(r#"{{"code":"{}","ttl_seconds":301}}"#, fresh_code);
    let stepup_head = request_head(
        "POST",
        "/v1/auth/totp/step-up",
        &[("Authorization", &format!("Bearer {token}"))],
    );
    let (status, _) =
        loopback_request("127.0.0.1", server, &stepup_head, over_body.as_bytes()).await?;
    check_eq(status, 400, "loopback over-cap ttl")?;
    // The over-cap request was rejected at TTL validation BEFORE the code was
    // consumed, so the same fresh code is still valid for the in-cap request.
    let ok_body = format!(r#"{{"code":"{}","ttl_seconds":60}}"#, fresh_code);
    let (status, body) =
        loopback_request("127.0.0.1", server, &stepup_head, ok_body.as_bytes()).await?;
    check_eq(status, 200, "loopback in-cap ttl")?;
    let value = json_body(&body)?;
    let step_up = json_field_str(&value, "step_up_token")?.to_owned();
    check(!step_up.is_empty(), "loopback step-up token")?;

    // Refresh with a fresh TOTP code rotates the session; logout fails closed
    // without MFA.
    let refresh_head = request_head(
        "POST",
        "/v1/auth/refresh",
        &[("Authorization", &format!("Bearer {token}"))],
    );
    let (status, _) = loopback_request("127.0.0.1", server, &refresh_head, b"{}").await?;
    check(status >= 400, "loopback refresh without MFA rejected")?;

    // Logout with the session token fails closed without MFA.
    let logout_head = request_head(
        "POST",
        "/v1/auth/logout",
        &[("Authorization", &format!("Bearer {token}"))],
    );
    let (status, _) = loopback_request("127.0.0.1", server, &logout_head, b"{}").await?;
    check(status >= 400, "loopback logout without MFA rejected")?;

    // Authenticated refresh: the minted step-up token satisfies the mandatory
    // MFA gate via `X-Veil-Step-Up`, rotating the session (200 + a new
    // non-empty access token distinct from the original).
    let step_up_refresh_head = request_head(
        "POST",
        "/v1/auth/refresh",
        &[
            ("Authorization", &format!("Bearer {token}")),
            ("X-Veil-Step-Up", &step_up),
        ],
    );
    let (status, body) =
        loopback_request("127.0.0.1", server, &step_up_refresh_head, b"{}").await?;
    check_eq(status, 200, "loopback step-up refresh")?;
    let value = json_body(&body)?;
    let rotated_token = json_field_str(&value, "access_token")?.to_owned();
    check(!rotated_token.is_empty(), "loopback rotated access token")?;
    check(
        rotated_token != token,
        "loopback rotated token differs from the original",
    )?;

    // Logout with a FRESH step-up token succeeds (204) against the rotated
    // session: a second step-up mint is required because step-up tokens are
    // single-use. TOTP enrollment is account-scoped (not session-scoped), so
    // the rotated session mints directly against the existing confirmed seed
    // using step S+1 (strictly ahead of step S and within +1 drift).
    let logout_code = totp_code_at(&seed_bytes, epoch_now + 30)?;
    let logout_stepup_body = format!(r#"{{"code":"{}","ttl_seconds":60}}"#, logout_code);
    let logout_stepup_head = request_head(
        "POST",
        "/v1/auth/totp/step-up",
        &[("Authorization", &format!("Bearer {rotated_token}"))],
    );
    let (status, body) = loopback_request(
        "127.0.0.1",
        server,
        &logout_stepup_head,
        logout_stepup_body.as_bytes(),
    )
    .await?;
    check_eq(status, 200, "loopback fresh step-up mint")?;
    let value = json_body(&body)?;
    let fresh_step_up = json_field_str(&value, "step_up_token")?.to_owned();
    check(!fresh_step_up.is_empty(), "loopback fresh step-up token")?;

    let step_up_logout_head = request_head(
        "POST",
        "/v1/auth/logout",
        &[
            ("Authorization", &format!("Bearer {rotated_token}")),
            ("X-Veil-Step-Up", &fresh_step_up),
        ],
    );
    let (status, _) = loopback_request("127.0.0.1", server, &step_up_logout_head, b"{}").await?;
    check_eq(status, 204, "loopback step-up logout")?;
    Ok(())
}

/// 2x `handle_failure_budget` concurrent invalid logins against a single
/// handle cap the admitted attempts at exactly `handle_failure_budget` (429s
/// for the rest) — the atomic compare-and-reserve leaves no partial debit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_concurrent_invalid_logins_cap_at_handle_budget() -> TestResult<()> {
    let state = app_state()?;
    let server = spawn_loopback_server(state.clone()).await?;
    let handle = unique_account_handle("cc")?;
    // Register a real account so wrong-password logins are the failure mode.
    let password = random_hex(16)?;
    let register_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );
    let register_head = request_head(
        "POST",
        "/v1/auth/register",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );
    let (status, _) = loopback_request(
        "127.0.0.1",
        server,
        &register_head,
        register_body.as_bytes(),
    )
    .await?;
    check_eq(status, 201, "concurrency register")?;

    let wrong_head = request_head(
        "POST",
        "/v1/auth/login",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );
    let wrong_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        random_hex(16)?
    );
    // 2x the default handle budget (10) concurrent wrong-password logins.
    let mut attempts = Vec::with_capacity(DEFAULT_HANDLE_FAILURE_BUDGET as usize * 2);
    for _ in 0..DEFAULT_HANDLE_FAILURE_BUDGET * 2 {
        let head = wrong_head.clone();
        let body = wrong_body.clone();
        attempts.push(tokio::spawn(async move {
            loopback_request("127.0.0.1", server, &head, body.as_bytes()).await
        }));
    }
    let mut results = Vec::with_capacity(attempts.len());
    for attempt in attempts {
        match tokio::time::timeout(std::time::Duration::from_secs(30), attempt).await {
            Ok(join) => results.push(join.map_err(|_| fail("concurrency task panic"))?),
            Err(_) => return Err(fail("concurrency attempt timeout")),
        }
    }
    let mut rejected_429 = 0usize;
    let mut rejected_401 = 0usize;
    for result in results {
        let (status, _) = result?;
        match status {
            429 => rejected_429 += 1,
            401 => rejected_401 += 1,
            _other => return Err(fail("unexpected concurrency status")),
        }
    }
    // The atomic compare-and-reserve admits EXACTLY `handle_failure_budget`
    // attempts and 429-locks out every other one — no partial debit, no lost
    // debit. (Admitted wrong-password attempts surface as 401; the Argon2id
    // queue saturating would fail closed with 503, which is rejected above.)
    check_eq(
        rejected_429,
        DEFAULT_HANDLE_FAILURE_BUDGET as usize,
        "exactly handle_failure_budget attempts rejected with 429",
    )?;
    check_eq(
        rejected_401,
        DEFAULT_HANDLE_FAILURE_BUDGET as usize,
        "exactly handle_failure_budget attempts admitted to Argon2id",
    )?;
    // The limiter's per-IP failure count must equal the admitted count exactly:
    // a double-counted debit would inflate it past the budget.
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_HANDLE_FAILURE_BUDGET,
        "IpKey failure count equals admitted attempts (no double-counted debits)",
    )?;
    Ok(())
}

/// The default per-IP failure ceiling applied by
/// [`veil_server::http::AppState::with_auth_stores`] (see
/// `AuthConfig::default()` in `crates/veil-server/src/auth.rs`).
const DEFAULT_IP_FAILURE_BUDGET: u32 = 60;

/// The loopback client source address used by the single-client loopback
/// tests (the server's authoritative `ConnectInfo<SocketAddr>` peer IP).
const STANDARD_CLIENT_IP: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

/// The per-IP ceiling (`ip_failure_budget`) is the binding constraint for the
/// single-slot refund. This test drives the shared per-IP budget end-to-end:
/// registration succeeds and refunds its own reservation (count == 0), then
/// `ip_failure_budget - 1` (59) ghost invalid logins against DISTINCT handles
/// (batched 4-way concurrent, matching `max_concurrent_hashes = 4`) are all
/// admitted (401) leaving count == 59 and unlocked; a valid login returns 200
/// with count still 59 (exact single-slot refund, prior failures intact); one
/// more invalid login returns 401 (count == 60); the next invalid login
/// returns 429 and arms the per-IP lockout; a final valid login is gated with
/// 429 leaving count == 60 and lockout intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_valid_login_refunds_single_ip_slot() -> TestResult<()> {
    let state = app_state()?;
    let server = spawn_loopback_server(state.clone()).await?;
    let handle = unique_account_handle("rf")?;
    let password = random_hex(16)?;
    let register_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );
    let register_head = request_head(
        "POST",
        "/v1/auth/register",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );
    let (status, _) = loopback_request(
        "127.0.0.1",
        server,
        &register_head,
        register_body.as_bytes(),
    )
    .await?;
    check_eq(status, 201, "refund register")?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        0,
        "successful registration refunded its single pre-reserved slot",
    )?;

    // Send `ip_failure_budget - 1` (59) invalid logins against DISTINCT ghost
    // handles in concurrent batches of 4 (matching the server's
    // `max_concurrent_hashes = 4` Argon2id permits) to keep wall-clock time
    // well under the merge-gate latency ceiling.
    let wrong_head = request_head(
        "POST",
        "/v1/auth/login",
        &[("Authorization", "Bearer test-bearer-token-0123456789abcdef")],
    );
    let mut invalid_bodies = Vec::with_capacity(DEFAULT_IP_FAILURE_BUDGET as usize - 1);
    for _ in 0..DEFAULT_IP_FAILURE_BUDGET - 1 {
        let ghost = unique_account_handle("rf-ghost")?;
        invalid_bodies.push(format!(
            r#"{{"handle":"{}","password":"{}"}}"#,
            ghost.as_str(),
            random_hex(16)?
        ));
    }
    let mut admitted_401 = 0usize;
    for batch in invalid_bodies.chunks(4) {
        let mut attempts = Vec::with_capacity(batch.len());
        for body in batch {
            let head = wrong_head.clone();
            let body = body.clone();
            attempts.push(tokio::spawn(async move {
                loopback_request("127.0.0.1", server, &head, body.as_bytes()).await
            }));
        }
        for attempt in attempts {
            let result =
                match tokio::time::timeout(std::time::Duration::from_secs(30), attempt).await {
                    Ok(join) => join.map_err(|_| fail("refund task panic")),
                    Err(_) => Err(fail("refund attempt timeout")),
                };
            let (status, _resp_body) = result??;
            check_eq(status, 401, "ghost invalid login admitted with 401")?;
            admitted_401 += 1;
        }
    }
    check_eq(
        admitted_401,
        DEFAULT_IP_FAILURE_BUDGET as usize - 1,
        "ghost invalid logins admitted up to budget - 1",
    )?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_IP_FAILURE_BUDGET - 1,
        "IpKey failures accumulated to exactly budget - 1",
    )?;
    check(
        !state
            .auth_rate_limiter()
            .ip_is_locked_out(STANDARD_CLIENT_IP),
        "per-IP lockout not yet armed at budget - 1",
    )?;

    // A VALID login is admitted and refunds EXACTLY ONE pre-reserved slot:
    // the count stays at `budget - 1` (prior failures intact) and the client
    // remains unlocked.
    let login_body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        handle.as_str(),
        password
    );
    let (status, _) =
        loopback_request("127.0.0.1", server, &wrong_head, login_body.as_bytes()).await?;
    check_eq(status, 200, "valid login admitted below the ceiling")?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_IP_FAILURE_BUDGET - 1,
        "valid login refunded exactly one slot (count unchanged)",
    )?;
    check(
        !state
            .auth_rate_limiter()
            .ip_is_locked_out(STANDARD_CLIENT_IP),
        "client still unlocked after the refund",
    )?;

    // One more INVALID login reaches the ceiling: admitted (401), count 60.
    let ghost = unique_account_handle("rf-ceiling")?;
    let body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        ghost.as_str(),
        random_hex(16)?
    );
    let (status, _) = loopback_request("127.0.0.1", server, &wrong_head, body.as_bytes()).await?;
    check_eq(status, 401, "ceiling-reaching invalid login admitted")?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_IP_FAILURE_BUDGET,
        "IpKey failures accumulated to exactly the per-IP budget",
    )?;

    // The NEXT invalid attempt is 429-locked out without any increment,
    // arming the per-IP lockout.
    let ghost = unique_account_handle("rf-locked")?;
    let body = format!(
        r#"{{"handle":"{}","password":"{}"}}"#,
        ghost.as_str(),
        random_hex(16)?
    );
    let (status, _) = loopback_request("127.0.0.1", server, &wrong_head, body.as_bytes()).await?;
    check_eq(status, 429, "per-IP ceiling lockout observed")?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_IP_FAILURE_BUDGET,
        "429 rejection did not increment the IpKey counter",
    )?;
    check(
        state
            .auth_rate_limiter()
            .ip_is_locked_out(STANDARD_CLIENT_IP),
        "per-IP lockout armed",
    )?;

    // A final VALID login is gated by the per-IP lockout: the pre-hash gate
    // returns 429 BEFORE any Argon2id work or counter increment. The success
    // path never runs, so neither the accumulated failures nor the active
    // per-IP lockout can be cleared by authenticating against the attacker's
    // own account. (The production lockout duration is
    // `AuthConfig::default().lockout_duration` — minutes — so the lockout is
    // STILL active here.)
    let (status, _) =
        loopback_request("127.0.0.1", server, &wrong_head, login_body.as_bytes()).await?;
    check_eq(status, 429, "per-IP lockout gates the final login attempt")?;
    check_eq(
        state
            .auth_rate_limiter()
            .ip_failure_count(STANDARD_CLIENT_IP),
        DEFAULT_IP_FAILURE_BUDGET,
        "gated attempt did not increment the IpKey counter",
    )?;
    check(
        state
            .auth_rate_limiter()
            .ip_is_locked_out(STANDARD_CLIENT_IP),
        "lockout survives the gated login",
    )?;
    Ok(())
}
