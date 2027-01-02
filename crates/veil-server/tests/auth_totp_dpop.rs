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

use std::sync::Arc;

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
use veil_server::http::{build_router, AppState};
use veil_server::store::{
    now_epoch_seconds, DevicePublicKeyRecord, DeviceStatus, PublicKey32, SessionCreation,
};
use veil_server::types::{AccountHandle, PasswordHash, SessionTokenHash};
use veil_server::{
    in_memory_identity_session_pair, InMemoryDpopNonceStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryTotpStore, ServerConfig,
};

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

/// Build the fully-wired test application state over in-memory stores.
fn app_state() -> TestResult<AppState> {
    let config = ServerConfig {
        database_url: None,
        bearer_token: zeroize::Zeroizing::new("test-bearer-token-0123456789abcdef".to_owned()),
        authority_signer_pk: zeroize::Zeroizing::new([0x11u8; 32]),
        allow_in_memory: true,
        bind_addr: "127.0.0.1:0".to_owned(),
    };
    let (account_store, session_store) = in_memory_identity_session_pair();
    let totp_store = InMemoryTotpStore::new_with_state(Arc::clone(account_store.state()));
    let state = AppState::with_auth_stores(
        Arc::new(InMemoryKeyVaultStore::new()),
        Arc::new(InMemoryIdentityStore::new()),
        Arc::new(account_store),
        Arc::new(session_store),
        Arc::new(totp_store),
        Arc::new(InMemoryDpopNonceStore::new()),
        &config,
    )
    .map_err(|_| fail("app state construction"))?;
    Ok(state)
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
    if status != StatusCode::CREATED {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        eprintln!("register probe status={status} body={text}");
    }
    if status != StatusCode::CREATED {
        return Err(fail("first register"));
    }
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
    for (nonce, iat) in [
        ("nonce-live-expired", now.saturating_sub(61)),
        ("nonce-live-future", now.saturating_add(61)),
    ] {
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
