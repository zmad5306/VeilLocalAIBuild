//! End-to-end verification suite for the auto-DPoP [`VeilApiClient`]
//! (story #105).
//!
//! Spins up a real `veil_server::build_router` over `127.0.0.1:0` for both
//! plain HTTP and TLS (ephemeral `rcgen` CA + leaf certificate via
//! `tokio-rustls` + `axum::serve::Listener`), and verifies:
//!
//! 1. Custom-CA-only trust anchor:
//!    - untrusted/self-signed server cert fails closed with no CA bundle;
//!    - wrong CA bundle fails closed (no system-trust fallback);
//!    - matching CA bundle succeeds against the live TLS server.
//! 2. Login path against `POST /v1/auth/login` with static bootstrap bearer
//!    (valid credentials succeed and cache token; wrong password returns typed
//!    `401 UNAUTHORIZED` without leaking credentials).
//! 3. Auto-DPoP authenticated lifecycle against a device-bound session:
//!    `confirm_totp` -> `step_up_totp` -> `refresh` (single-use step-up token)
//!    -> `logout` (`204`, local session locked, cached token zeroized);
//!    `derivation_count == 1` across the entire session.
//! 4. Cross-device replay (`403 DPOP_DEVICE_MISMATCH`): surfaces
//!    `CliError::DpopDeviceMismatch`, locks the local session, zeroizes the
//!    cached token, and causes subsequent calls to fail closed with
//!    `CliError::VaultSessionLocked`.
//! 5. Locked and expired `VaultSession` states fail closed before any network
//!    request is issued.
//! 6. Zero-leak `Debug`/`Display` redaction across config, client, session, and
//!    error variants.
//! 7. Bidirectional `(method, path)` parity of `auth_routes` against both
//!    `docs/openapi/veil-server-v1.json` and `veil_server::mounted_routes()`.
//!
//! Zero `unwrap`/`expect`/`panic`/`#[ignore]` anywhere in this file.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use ed25519_dalek::SigningKey;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig as TlsServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use veil_core::DeviceId;
use veil_server::dpop::bearer_token_sha256_hex;
use veil_server::http::{build_router, mounted_routes, AppState};
use veil_server::store::{
    now_epoch_seconds, DevicePublicKeyRecord, DeviceStatus, PublicKey32, SessionCreation,
};
use veil_server::types::{AccountHandle, PasswordHash, SessionTokenHash, TotpSeed};
use veil_server::verify::compute_totp_code;
use veil_server::{
    in_memory_identity_session_pair, InMemoryDpopNonceStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryTotpStore, ServerConfig,
};
use zeroize::Zeroizing;

use veil_cli::api_client::{auth_routes, ApiClientConfig, VeilApiClient};
use veil_cli::error::CliError;
use veil_cli::vault_session::VaultState;

// ---------------------------------------------------------------------------
// Zero-unwrap/expect/panic test harness
// ---------------------------------------------------------------------------

struct TestFailure(String);

impl std::fmt::Debug for TestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Display for TestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TestFailure {}

type TestResult<T = ()> = Result<T, TestFailure>;

fn fail<T>(msg: impl Into<String>) -> TestResult<T> {
    Err(TestFailure(msg.into()))
}

fn check(cond: bool, msg: &str) -> TestResult {
    if cond {
        Ok(())
    } else {
        fail(msg)
    }
}

fn check_eq<T: std::fmt::Debug + PartialEq>(left: T, right: T, context: &str) -> TestResult {
    if left == right {
        Ok(())
    } else {
        fail(format!("{context}: left={left:?} right={right:?}"))
    }
}

// ---------------------------------------------------------------------------
// Server harness (HTTP + TLS on 127.0.0.1:0)
// ---------------------------------------------------------------------------

const TEST_BOOTSTRAP_BEARER: &str = "e2e-static-bootstrap-bearer-0123456789abcdef";

struct RunningServer {
    base_url: String,
    handle: JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let accepted = match self.tcp.accept().await {
                Ok(pair) => pair,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    continue;
                }
            };
            let (stream, addr) = accepted;
            match self.acceptor.accept(stream).await {
                Ok(tls) => return (tls, addr),
                Err(_) => {
                    // Expected when a client rejects our cert during the TLS
                    // handshake (untrusted / wrong CA tests). Continue serving.
                    continue;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn build_app_state() -> TestResult<AppState> {
    let config = ServerConfig {
        database_url: None,
        bearer_token: Zeroizing::new(TEST_BOOTSTRAP_BEARER.to_owned()),
        authority_signer_pk: Zeroizing::new([0x11u8; 32]),
        allow_in_memory: true,
        bind_addr: "127.0.0.1:0".to_owned(),
    };
    let (account_store, session_store) = in_memory_identity_session_pair();
    let totp_store = InMemoryTotpStore::new_with_state(Arc::clone(account_store.state()));
    AppState::with_auth_stores(
        Arc::new(InMemoryKeyVaultStore::new()),
        Arc::new(InMemoryIdentityStore::new()),
        Arc::new(account_store),
        Arc::new(session_store),
        Arc::new(totp_store),
        Arc::new(InMemoryDpopNonceStore::new()),
        &config,
    )
    .map_err(|_| TestFailure("app state construction".to_owned()))
}

async fn spawn_http_server(router: Router) -> TestResult<RunningServer> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| TestFailure("bind http listener".to_owned()))?;
    let addr = listener
        .local_addr()
        .map_err(|_| TestFailure("http local_addr".to_owned()))?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(RunningServer {
        base_url: format!("http://{addr}"),
        handle,
    })
}

struct GeneratedCaAndCert {
    ca_pem: Vec<u8>,
    server_cert_pem: String,
    server_key_pem: String,
}

fn generate_ca_and_leaf(common_name: &str) -> TestResult<GeneratedCaAndCert> {
    let mut ca_params = CertificateParams::new(Vec::<String>::new())
        .map_err(|_| TestFailure("ca params".to_owned()))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    ca_params.distinguished_name = dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = KeyPair::generate().map_err(|_| TestFailure("ca keygen".to_owned()))?;
    let ca_cert = ca_params
        .self_signed(&ca_key)
        .map_err(|_| TestFailure("ca self-sign".to_owned()))?;

    let mut leaf_params = CertificateParams::new(vec!["localhost".to_owned()])
        .map_err(|_| TestFailure("leaf params".to_owned()))?;
    leaf_params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let leaf_key = KeyPair::generate().map_err(|_| TestFailure("leaf keygen".to_owned()))?;
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(|_| TestFailure("leaf sign".to_owned()))?;

    Ok(GeneratedCaAndCert {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: leaf_cert.pem(),
        server_key_pem: leaf_key.serialize_pem(),
    })
}

async fn spawn_tls_server(router: Router, pki: &GeneratedCaAndCert) -> TestResult<RunningServer> {
    let cert_chain = CertificateDer::pem_slice_iter(pki.server_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| TestFailure("parse server cert pem".to_owned()))?;
    let key = PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes())
        .map_err(|_| TestFailure("parse server key pem".to_owned()))?;
    #[expect(
        deprecated,
        reason = "test-only TLS listener uses the ring dev-dependency provider (no aws-lc-rs)"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_config = TlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TestFailure("rustls protocol versions".to_owned()))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|_| TestFailure("build rustls server config".to_owned()))?;
    let tcp = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|_| TestFailure("bind tls listener".to_owned()))?;
    let addr = tcp
        .local_addr()
        .map_err(|_| TestFailure("tls local_addr".to_owned()))?;
    let listener = TlsListener {
        tcp,
        acceptor: TlsAcceptor::from(Arc::new(tls_config)),
    };
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    Ok(RunningServer {
        base_url: format!("https://{addr}"),
        handle,
    })
}

fn random_hex(bytes: usize) -> TestResult<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|_| TestFailure("os entropy".to_owned()))?;
    Ok(hex::encode(buf))
}

fn unique_handle(tag: &str) -> TestResult<AccountHandle> {
    let raw = format!("{tag}-{}", random_hex(8)?);
    AccountHandle::normalize(&raw).map_err(|_| TestFailure("normalize handle".to_owned()))
}

struct SeededDeviceSession {
    account_id: veil_server::AccountId,
    device_id: DeviceId,
    signing_key: SigningKey,
    bearer_token: Zeroizing<String>,
    totp_seed: Zeroizing<Vec<u8>>,
}

async fn seed_account_with_password(
    state: &AppState,
    tag: &str,
) -> TestResult<(String, Zeroizing<String>)> {
    let handle = unique_handle(tag)?;
    let password = Zeroizing::new(random_hex(16)?);
    let password_hash = state
        .argon2_hasher()
        .hash_password(password.as_str())
        .await
        .map_err(|_| TestFailure("hash password".to_owned()))?;
    state
        .account_identity_store()
        .register_account(&veil_server::store::AccountRegistration {
            handle: handle.as_str().to_owned(),
            password_hash,
        })
        .await
        .map_err(|_| TestFailure("register account".to_owned()))?;
    Ok((handle.as_str().to_owned(), password))
}

async fn seed_device_bound_session_with_totp(
    state: &AppState,
    tag: &str,
    device_name: &str,
    key_seed: u8,
) -> TestResult<SeededDeviceSession> {
    let handle = unique_handle(tag)?;
    let password_hash = PasswordHash::new(
        "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
    )
    .map_err(|_| TestFailure("password hash".to_owned()))?;
    let account = state
        .account_identity_store()
        .register_account(&veil_server::store::AccountRegistration {
            handle: handle.as_str().to_owned(),
            password_hash,
        })
        .await
        .map_err(|_| TestFailure("register account".to_owned()))?;
    let device_id = DeviceId::new(device_name).map_err(|_| TestFailure("device id".to_owned()))?;
    let signing_key = SigningKey::from_bytes(&[key_seed; 32]);
    let record = DevicePublicKeyRecord {
        device_id: device_id.clone(),
        ed25519_pk: PublicKey32::new(signing_key.verifying_key().to_bytes()),
        x25519_pk: PublicKey32::new([0u8; 32]),
        ml_kem_ek: Zeroizing::new(vec![0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN]),
        status: DeviceStatus::Active,
    };
    state
        .account_identity_store()
        .put_device_public_key(account.account_id, &record)
        .await
        .map_err(|_| TestFailure("put device key".to_owned()))?;
    let token = Zeroizing::new(random_hex(32)?);
    let token_hash = SessionTokenHash::new(&bearer_token_sha256_hex(token.as_str()))
        .map_err(|_| TestFailure("session token hash".to_owned()))?;
    state
        .session_store()
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(device_id.clone()),
            token_hash,
            expires_at: now_epoch_seconds().saturating_add(3600),
        })
        .await
        .map_err(|_| TestFailure("create session".to_owned()))?;

    let mut seed_bytes = [0u8; veil_server::types::MIN_TOTP_SEED_LEN];
    getrandom::fill(&mut seed_bytes).map_err(|_| TestFailure("totp seed entropy".to_owned()))?;
    let totp_seed =
        TotpSeed::new(&seed_bytes).map_err(|_| TestFailure("construct totp seed".to_owned()))?;
    state
        .totp_store()
        .enroll(account.account_id, &totp_seed)
        .await
        .map_err(|_| TestFailure("enroll totp".to_owned()))?;

    Ok(SeededDeviceSession {
        account_id: account.account_id,
        device_id,
        signing_key,
        bearer_token: token,
        totp_seed: Zeroizing::new(seed_bytes.to_vec()),
    })
}

fn totp_code_string(seed: &[u8], time_seconds: u64) -> TestResult<Zeroizing<String>> {
    let bytes = compute_totp_code(seed, time_seconds);
    let text = std::str::from_utf8(&bytes).map_err(|_| TestFailure("totp code utf8".to_owned()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Wait until we are safely away from a 30-second TOTP window rollover so
/// consecutive steps `S - 1`, `S`, `S + 1` stay inside the server's ±1 drift
/// window for the full test sequence.
async fn stable_totp_now() -> u64 {
    let now = now_epoch_seconds();
    if now % 30 >= 26 {
        let sleep_secs = 31u64.saturating_sub(now % 30);
        tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
        return now_epoch_seconds();
    }
    now
}

fn vault_passphrase() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"correct horse battery staple vault".to_vec())
}

// ---------------------------------------------------------------------------
// E2E tests
// ---------------------------------------------------------------------------

/// Custom CA bundle is the sole TLS trust anchor:
/// - no CA bundle against a self-signed server fails closed;
/// - wrong CA bundle fails closed (no system-trust fallback);
/// - matching CA bundle succeeds for `POST /v1/auth/login`.
#[tokio::test]
async fn tls_custom_ca_is_sole_trust_anchor() -> TestResult {
    let state = build_app_state()?;
    let (handle, password) = seed_account_with_password(&state, "tls").await?;
    let server_ca = generate_ca_and_leaf("Veil E2E Test CA")?;
    let wrong_ca = generate_ca_and_leaf("Veil Wrong CA")?;
    let server = spawn_tls_server(build_router(state), &server_ca).await?;
    let device_key = SigningKey::from_bytes(&[0x21u8; 32]);

    // 1. No custom CA bundle -> untrusted cert fails closed.
    let no_ca_cfg = ApiClientConfig::with_bootstrap_bearer(
        &server.base_url,
        None,
        "device-tls",
        Some(TEST_BOOTSTRAP_BEARER),
    )
    .map_err(|e| TestFailure(format!("no_ca config: {e}")))?;
    let mut no_ca_client =
        VeilApiClient::new(no_ca_cfg).map_err(|e| TestFailure(format!("no_ca client: {e}")))?;
    no_ca_client
        .unlock_session(&vault_passphrase(), &device_key, Duration::from_secs(300))
        .map_err(|e| TestFailure(format!("no_ca unlock: {e}")))?;
    let no_ca_res = no_ca_client.login(&handle, &password).await;
    check_eq(
        no_ca_res.err(),
        Some(CliError::TransportFailed),
        "untrusted cert without CA bundle must fail closed",
    )?;

    // 2. Wrong CA bundle -> fails closed (no system-trust fallback).
    let wrong_ca_cfg = ApiClientConfig::with_bootstrap_bearer(
        &server.base_url,
        Some(wrong_ca.ca_pem),
        "device-tls",
        Some(TEST_BOOTSTRAP_BEARER),
    )
    .map_err(|e| TestFailure(format!("wrong_ca config: {e}")))?;
    let mut wrong_ca_client = VeilApiClient::new(wrong_ca_cfg)
        .map_err(|e| TestFailure(format!("wrong_ca client: {e}")))?;
    wrong_ca_client
        .unlock_session(&vault_passphrase(), &device_key, Duration::from_secs(300))
        .map_err(|e| TestFailure(format!("wrong_ca unlock: {e}")))?;
    let wrong_ca_res = wrong_ca_client.login(&handle, &password).await;
    check_eq(
        wrong_ca_res.err(),
        Some(CliError::TransportFailed),
        "wrong CA bundle must fail closed",
    )?;

    // 3. Matching CA bundle -> succeeds over TLS.
    let ok_cfg = ApiClientConfig::with_bootstrap_bearer(
        &server.base_url,
        Some(server_ca.ca_pem),
        "device-tls",
        Some(TEST_BOOTSTRAP_BEARER),
    )
    .map_err(|e| TestFailure(format!("ok config: {e}")))?;
    let mut ok_client =
        VeilApiClient::new(ok_cfg).map_err(|e| TestFailure(format!("ok client: {e}")))?;
    ok_client
        .unlock_session(&vault_passphrase(), &device_key, Duration::from_secs(300))
        .map_err(|e| TestFailure(format!("ok unlock: {e}")))?;
    let login_json = ok_client
        .login(&handle, &password)
        .await
        .map_err(|e| TestFailure(format!("matching CA login: {e}")))?;
    check(
        login_json
            .get("access_token")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|t| !t.is_empty()),
        "TLS login returned non-empty access_token",
    )?;
    check(
        ok_client.has_access_token(),
        "client cached access token after TLS login",
    )?;
    check_eq(
        ok_client.session().derivation_count(),
        1,
        "derivation_count remains 1",
    )?;
    Ok(())
}

/// Login maps wrong passwords to typed `401 UNAUTHORIZED` without leaking the
/// password, handle, or bootstrap bearer.
#[tokio::test]
async fn login_valid_and_wrong_password_over_http() -> TestResult {
    let state = build_app_state()?;
    let (handle, password) = seed_account_with_password(&state, "login").await?;
    let server = spawn_http_server(build_router(state)).await?;
    let device_key = SigningKey::from_bytes(&[0x31u8; 32]);

    let cfg = ApiClientConfig::with_bootstrap_bearer(
        &server.base_url,
        None,
        "device-login",
        Some(TEST_BOOTSTRAP_BEARER),
    )
    .map_err(|e| TestFailure(format!("config: {e}")))?;
    let mut client = VeilApiClient::new(cfg).map_err(|e| TestFailure(format!("client: {e}")))?;
    client
        .unlock_session(&vault_passphrase(), &device_key, Duration::from_secs(300))
        .map_err(|e| TestFailure(format!("unlock: {e}")))?;

    let wrong_password = Zeroizing::new(random_hex(16)?);
    let err = match client.login(&handle, &wrong_password).await {
        Ok(_) => return fail("wrong password must fail"),
        Err(err) => err,
    };
    check_eq(
        err.clone(),
        CliError::ApiError {
            status: 401,
            code: "UNAUTHORIZED".to_owned(),
        },
        "wrong password maps to typed 401 UNAUTHORIZED",
    )?;
    let err_display = format!("{err}");
    let err_debug = format!("{err:?}");
    for rendered in [&err_display, &err_debug] {
        check(
            !rendered.contains(wrong_password.as_str()),
            "error must not leak wrong password",
        )?;
        check(
            !rendered.contains(TEST_BOOTSTRAP_BEARER),
            "error must not leak bootstrap bearer",
        )?;
        check(!rendered.contains(&handle), "error must not leak handle")?;
    }

    let login_json = client
        .login(&handle, &password)
        .await
        .map_err(|e| TestFailure(format!("valid login: {e}")))?;
    check_eq(
        login_json.get("handle").and_then(serde_json::Value::as_str),
        Some(handle.as_str()),
        "login returns matching handle",
    )?;
    check(client.has_access_token(), "token cached after login")?;
    check_eq(
        client.session().derivation_count(),
        1,
        "derivation_count stays 1 across login attempts",
    )?;
    Ok(())
}

/// Full auto-DPoP lifecycle against the live server:
/// `confirm_totp` -> `step_up_totp` -> `refresh` (single-use step-up token)
/// -> `logout` (`204`, local session locked, cached token zeroized).
#[tokio::test]
async fn auto_dpop_totp_confirm_step_up_refresh_logout_lifecycle() -> TestResult {
    let state = build_app_state()?;
    let seeded = seed_device_bound_session_with_totp(&state, "life", "device-life", 0x42).await?;
    let server = spawn_http_server(build_router(state.clone())).await?;

    let cfg = ApiClientConfig::new(&server.base_url, None, seeded.device_id.as_str())
        .map_err(|e| TestFailure(format!("config: {e}")))?;
    let mut client = VeilApiClient::new(cfg).map_err(|e| TestFailure(format!("client: {e}")))?;
    client
        .unlock_session(
            &vault_passphrase(),
            &seeded.signing_key,
            Duration::from_secs(300),
        )
        .map_err(|e| TestFailure(format!("unlock: {e}")))?;
    client.set_access_token(seeded.bearer_token.clone());

    let now = stable_totp_now().await;
    let confirm_code = totp_code_string(&seeded.totp_seed, now.saturating_sub(30))?;
    let step_up_code = totp_code_string(&seeded.totp_seed, now)?;
    let logout_code = totp_code_string(&seeded.totp_seed, now.saturating_add(30))?;

    // 1. confirm_totp (step S - 1), auto-DPoP verified by require_dpop.
    let confirm_json = client
        .confirm_totp(&confirm_code)
        .await
        .map_err(|e| TestFailure(format!("confirm_totp: {e}")))?;
    check_eq(
        confirm_json
            .get("confirmed")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "confirm_totp returns confirmed=true",
    )?;
    check_eq(
        confirm_json
            .get("account_id")
            .and_then(serde_json::Value::as_u64),
        Some(seeded.account_id.get()),
        "confirm_totp account_id matches",
    )?;

    // 2. step_up_totp (step S), auto-DPoP verified, returns single-use token.
    let step_up_json = client
        .step_up_totp(&step_up_code, 60)
        .await
        .map_err(|e| TestFailure(format!("step_up_totp: {e}")))?;
    let step_up_token = step_up_json
        .get("step_up_token")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| TestFailure("missing step_up_token".to_owned()))?;
    let step_up_token = Zeroizing::new(step_up_token.to_owned());
    check(!step_up_token.is_empty(), "step_up_token is non-empty")?;

    // 3. refresh using the single-use step-up token; rotates session token.
    let refresh_json = client
        .refresh(None, Some(step_up_token.as_str()))
        .await
        .map_err(|e| TestFailure(format!("refresh: {e}")))?;
    let rotated = refresh_json
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| TestFailure("missing rotated access_token".to_owned()))?;
    check(
        rotated != seeded.bearer_token.as_str(),
        "refresh must mint a distinct access_token",
    )?;

    // Old session token is revoked on the server.
    let old_hash = SessionTokenHash::new(&bearer_token_sha256_hex(seeded.bearer_token.as_str()))
        .map_err(|_| TestFailure("old token hash".to_owned()))?;
    check(
        state.session_store().get_session(&old_hash).await.is_err(),
        "old session token must be revoked after refresh",
    )?;

    // 4. Derivation count stayed exactly 1 across all auto-DPoP calls.
    check_eq(
        client.session().derivation_count(),
        1,
        "derivation_count remains 1 throughout lifecycle",
    )?;

    // 5. logout (step S + 1) using rotated token + auto-DPoP -> 204 + locked.
    client
        .logout(Some(&logout_code), None)
        .await
        .map_err(|e| TestFailure(format!("logout: {e}")))?;
    check_eq(
        client.session().state(),
        VaultState::Locked,
        "session locked after logout",
    )?;
    check(
        !client.has_access_token(),
        "cached access token zeroized after logout",
    )?;

    // 6. Post-logout operations fail closed with VaultSessionLocked.
    let post_logout = client.refresh(Some(&logout_code), None).await;
    check_eq(
        post_logout.err(),
        Some(CliError::VaultSessionLocked),
        "post-logout operation fails closed",
    )?;
    check_eq(
        client.session().derivation_count(),
        1,
        "no silent re-derivation after logout",
    )?;
    Ok(())
}

/// Presenting a session token bound to Device A with a DPoP proof signed by
/// Device B yields `403 DPOP_DEVICE_MISMATCH` -> `CliError::DpopDeviceMismatch`,
/// locks the local session, zeroizes the cached token, and never retries or
/// falls back to an unsigned bearer request.
#[tokio::test]
async fn mismatched_device_returns_dpop_device_mismatch_and_locks_session() -> TestResult {
    let state = build_app_state()?;
    let device_a =
        seed_device_bound_session_with_totp(&state, "xdev", "device-alpha", 0x51).await?;
    let server = spawn_http_server(build_router(state)).await?;

    // Client configured as Device B holding Device A's intercepted token.
    let device_b_key = SigningKey::from_bytes(&[0x99u8; 32]);
    let cfg = ApiClientConfig::new(&server.base_url, None, "device-beta")
        .map_err(|e| TestFailure(format!("config: {e}")))?;
    let mut client = VeilApiClient::new(cfg).map_err(|e| TestFailure(format!("client: {e}")))?;
    client
        .unlock_session(&vault_passphrase(), &device_b_key, Duration::from_secs(300))
        .map_err(|e| TestFailure(format!("unlock: {e}")))?;
    client.set_access_token(device_a.bearer_token.clone());

    let code = totp_code_string(&device_a.totp_seed, now_epoch_seconds())?;
    let res = client.confirm_totp(&code).await;
    check_eq(
        res.err(),
        Some(CliError::DpopDeviceMismatch),
        "mismatched device must surface DpopDeviceMismatch",
    )?;
    check_eq(
        client.session().state(),
        VaultState::Locked,
        "session must lock on DPOP_DEVICE_MISMATCH",
    )?;
    check(
        !client.has_access_token(),
        "cached token must be zeroized on DPOP_DEVICE_MISMATCH",
    )?;

    // Subsequent operations fail closed with VaultSessionLocked (no fallback).
    let after_lock = client.confirm_totp(&code).await;
    check_eq(
        after_lock.err(),
        Some(CliError::VaultSessionLocked),
        "post-mismatch call must fail closed with VaultSessionLocked",
    )?;
    check_eq(
        client.session().derivation_count(),
        1,
        "no silent re-derivation after mismatch lock",
    )?;
    Ok(())
}

/// After a single passphrase unlock, repeated workspace/document key-access
/// operations (seal -> unwrap/open round trips) and multiple auto-DPoP
/// authenticated requests all succeed with `derivation_count() == 1`, and all
/// fail closed with `VaultSessionLocked` after lock/logout and
/// `VaultSessionExpired` after TTL expiry (with `has_access_token() == false`).
#[tokio::test]
async fn single_unlock_serves_repeated_key_access_and_auto_dpop_requests() -> TestResult {
    let state = build_app_state()?;
    let seeded = seed_device_bound_session_with_totp(&state, "seal", "device-seal", 0x83).await?;
    let server = spawn_http_server(build_router(state)).await?;

    let cfg = ApiClientConfig::new(&server.base_url, None, seeded.device_id.as_str())
        .map_err(|e| TestFailure(format!("config: {e}")))?;
    let mut client = VeilApiClient::new(cfg).map_err(|e| TestFailure(format!("client: {e}")))?;
    client
        .unlock_session(
            &vault_passphrase(),
            &seeded.signing_key,
            Duration::from_secs(300),
        )
        .map_err(|e| TestFailure(format!("unlock: {e}")))?;
    client.set_access_token(seeded.bearer_token.clone());
    check_eq(
        client.session().derivation_count(),
        1,
        "exactly one derivation after unlock",
    )?;

    // Repeated workspace/document key-access round trips: seal_session_key ->
    // unwrap_session_key / open_sealed_blob, all served without re-prompting.
    let workspace_key = Zeroizing::new(random_hex(32)?);
    let document_key = Zeroizing::new(random_hex(16)?);
    let workspace_key_bytes = Zeroizing::new(workspace_key.as_bytes().to_vec());
    let document_key_bytes = Zeroizing::new(document_key.as_bytes().to_vec());
    let sealed_ws = client
        .seal_session_key(workspace_key.as_bytes())
        .map_err(|e| TestFailure(format!("seal workspace key: {e}")))?;
    let sealed_doc = client
        .seal_session_key(document_key.as_bytes())
        .map_err(|e| TestFailure(format!("seal document key: {e}")))?;
    check(
        sealed_ws.len() > 28,
        "sealed workspace blob carries payload",
    )?;
    check(
        sealed_doc.len() > 28,
        "sealed document blob carries payload",
    )?;

    for _ in 0..4 {
        let ws_len = client
            .unwrap_session_key(&sealed_ws, |plain| {
                check_eq(
                    plain.as_slice().to_vec(),
                    workspace_key_bytes.as_slice().to_vec(),
                    "workspace key round trip",
                )
                .map_err(|_| CliError::verification_failed("workspace key round trip"))?;
                Ok(plain.len())
            })
            .map_err(|e| TestFailure(format!("unwrap workspace key: {e}")))?;
        check_eq(ws_len, workspace_key_bytes.len(), "workspace key len")?;

        let doc_len = client
            .open_sealed_blob(&sealed_doc, |plain| {
                check_eq(
                    plain.as_slice().to_vec(),
                    document_key_bytes.as_slice().to_vec(),
                    "document key round trip",
                )
                .map_err(|_| CliError::verification_failed("document key round trip"))?;
                Ok(plain.len())
            })
            .map_err(|e| TestFailure(format!("open document key: {e}")))?;
        check_eq(doc_len, document_key_bytes.len(), "document key len")?;

        let cap_len = client
            .with_unwrapped_capability(|cap| Ok(cap.len()))
            .map_err(|e| TestFailure(format!("with_unwrapped_capability: {e}")))?;
        check_eq(cap_len, 32, "capability length")?;

        let key_len = client
            .with_device_signing_key(|key| Ok(key.as_bytes().len()))
            .map_err(|e| TestFailure(format!("with_device_signing_key: {e}")))?;
        check_eq(key_len, 32, "device signing key length")?;
    }

    // Multiple auto-DPoP authenticated requests against the live server.
    let code = totp_code_string(&seeded.totp_seed, now_epoch_seconds())?;
    let confirm_json = client
        .send_authenticated_request(
            reqwest::Method::POST,
            auth_routes::TOTP_CONFIRM,
            None,
            Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({ "code": code.as_str() }))
                    .map_err(|_| TestFailure("serialize body".to_owned()))?,
            ),
        )
        .await
        .map_err(|e| TestFailure(format!("send_authenticated_request confirm: {e}")))?;
    check_eq(
        confirm_json
            .get("confirmed")
            .and_then(serde_json::Value::as_bool),
        Some(true),
        "auto-DPoP request reaches the server",
    )?;
    let _echo = client
        .send_authenticated_request(
            reqwest::Method::GET,
            "/v1/auth/totp/confirm",
            None,
            Zeroizing::new(Vec::new()),
        )
        .await; // Any typed error is fine; the session must stay unlocked.
    check_eq(
        client.session().state(),
        VaultState::Unlocked,
        "session stays unlocked through auto-DPoP requests",
    )?;
    check_eq(
        client.session().derivation_count(),
        1,
        "no additional Argon2id derivations across the whole session",
    )?;

    // Expired session (TTL zero) fails closed: the first post-expiry check
    // reports VaultSessionExpired and transitions the session to Locked
    // (zeroizing the cached access token), so subsequent checks report
    // VaultSessionLocked — the intended fail-closed lifecycle.
    client
        .unlock_session(&vault_passphrase(), &seeded.signing_key, Duration::ZERO)
        .map_err(|e| TestFailure(format!("unlock zero ttl: {e}")))?;
    client.set_access_token(Zeroizing::new("stale-token".to_owned()));
    check_eq(
        client.seal_session_key(b"x").err(),
        Some(CliError::VaultSessionExpired),
        "first expired check fails closed with VaultSessionExpired",
    )?;
    check_eq(
        client.unwrap_session_key(&sealed_ws, |_| Ok(())).err(),
        Some(CliError::VaultSessionLocked),
        "post-expiry unwrap fails closed with VaultSessionLocked",
    )?;
    check_eq(
        client.open_sealed_blob(&sealed_ws, |_| Ok(())).err(),
        Some(CliError::VaultSessionLocked),
        "post-expiry open fails closed with VaultSessionLocked",
    )?;
    check_eq(
        client
            .send_authenticated_request(
                reqwest::Method::POST,
                auth_routes::TOTP_CONFIRM,
                None,
                Zeroizing::new(Vec::new()),
            )
            .await
            .err(),
        Some(CliError::VaultSessionLocked),
        "post-expiry auto-DPoP request fails closed with VaultSessionLocked",
    )?;
    check_eq(
        client.session().state(),
        VaultState::Locked,
        "expired session transitions to locked",
    )?;
    check(
        !client.has_access_token(),
        "expired session zeroizes cached token",
    )?;

    // Re-unlock, then lock_session/logout: all key access fails closed with
    // VaultSessionLocked.
    client
        .unlock_session(
            &vault_passphrase(),
            &seeded.signing_key,
            Duration::from_secs(300),
        )
        .map_err(|e| TestFailure(format!("re-unlock: {e}")))?;
    client.lock_session();
    check_eq(
        client.seal_session_key(b"x").err(),
        Some(CliError::VaultSessionLocked),
        "locked seal fails closed",
    )?;
    check_eq(
        client.unwrap_session_key(&sealed_ws, |_| Ok(())).err(),
        Some(CliError::VaultSessionLocked),
        "locked unwrap fails closed",
    )?;
    check_eq(
        client
            .send_authenticated_request(
                reqwest::Method::POST,
                auth_routes::TOTP_CONFIRM,
                None,
                Zeroizing::new(Vec::new()),
            )
            .await
            .err(),
        Some(CliError::VaultSessionLocked),
        "locked auto-DPoP request fails closed",
    )?;
    check_eq(
        client.session().derivation_count(),
        3,
        "exactly one derivation per explicit unlock, never silently re-derived",
    )?;
    Ok(())
}

/// Locked and expired vault sessions fail closed for every client operation.
#[tokio::test]
async fn locked_and_expired_sessions_fail_closed() -> TestResult {
    let state = build_app_state()?;
    let server = spawn_http_server(build_router(state)).await?;
    let cfg = ApiClientConfig::with_bootstrap_bearer(
        &server.base_url,
        None,
        "device-lock",
        Some(TEST_BOOTSTRAP_BEARER),
    )
    .map_err(|e| TestFailure(format!("config: {e}")))?;
    let mut client = VeilApiClient::new(cfg).map_err(|e| TestFailure(format!("client: {e}")))?;
    let pw = Zeroizing::new("secret-password".to_owned());
    let code = Zeroizing::new("123456".to_owned());

    // Locked session rejects every post-unlock operation before any request is
    // sent. NOTE: the bootstrap login path is intentionally exempt — Step 1
    // precedes Step 3 unlock, so `login` must reach the network while the
    // vault session is still locked.
    check_eq(
        client.login("alice", &pw).await.err(),
        Some(CliError::ApiError {
            status: 401,
            code: "UNAUTHORIZED".into(),
        }),
        "locked bootstrap login reaches the network (Step 1 precedes Step 3)",
    )?;
    check_eq(
        client.confirm_totp(&code).await.err(),
        Some(CliError::VaultSessionLocked),
        "locked confirm_totp",
    )?;
    check_eq(
        client.step_up_totp(&code, 60).await.err(),
        Some(CliError::VaultSessionLocked),
        "locked step_up_totp",
    )?;
    check_eq(
        client.refresh(Some(&code), None).await.err(),
        Some(CliError::VaultSessionLocked),
        "locked refresh",
    )?;
    check_eq(
        client.logout(Some(&code), None).await.err(),
        Some(CliError::VaultSessionLocked),
        "locked logout",
    )?;

    // Expired session (TTL == 0) locks, zeroizes token, and fails closed.
    let device_key = SigningKey::from_bytes(&[0x61u8; 32]);
    client
        .unlock_session(&vault_passphrase(), &device_key, Duration::ZERO)
        .map_err(|e| TestFailure(format!("unlock zero ttl: {e}")))?;
    client.set_access_token(Zeroizing::new("stale-token".to_owned()));
    check_eq(
        client.confirm_totp(&code).await.err(),
        Some(CliError::VaultSessionExpired),
        "expired confirm_totp",
    )?;
    check_eq(
        client.session().state(),
        VaultState::Locked,
        "expired session transitions to locked",
    )?;
    check(
        !client.has_access_token(),
        "expired session zeroizes cached token",
    )?;
    check_eq(
        client.session().derivation_count(),
        1,
        "derivation_count stays 1",
    )?;
    Ok(())
}

/// Zero-leak `Debug`/`Display` invariant across config, client, and session.
#[test]
fn debug_and_display_never_leak_secrets() -> TestResult {
    let server_ca = generate_ca_and_leaf("Veil Secret CA Marker")?;
    let cfg = ApiClientConfig::with_bootstrap_bearer(
        "https://example.invalid",
        Some(server_ca.ca_pem),
        "device-redaction",
        Some("super-secret-bootstrap-bearer"),
    )
    .map_err(|e| TestFailure(format!("config: {e}")))?;
    let cfg_dbg = format!("{cfg:?}");
    check(
        !cfg_dbg.contains("super-secret-bootstrap-bearer"),
        "ApiClientConfig Debug must not leak bootstrap bearer",
    )?;
    check(
        !cfg_dbg.contains("BEGIN CERTIFICATE"),
        "ApiClientConfig Debug must not leak CA PEM",
    )?;

    let mut client = VeilApiClient::new(cfg).map_err(|e| TestFailure(format!("client: {e}")))?;
    let device_key = SigningKey::from_bytes(&[0x71u8; 32]);
    let passphrase = Zeroizing::new(b"ultra-secret-vault-passphrase".to_vec());
    client
        .unlock_session(&passphrase, &device_key, Duration::from_secs(300))
        .map_err(|e| TestFailure(format!("unlock: {e}")))?;
    client.set_access_token(Zeroizing::new("ultra-secret-session-token".to_owned()));

    let client_dbg = format!("{client:?}");
    let session_dbg = format!("{:?}", client.session());
    for secret in [
        "super-secret-bootstrap-bearer",
        "ultra-secret-vault-passphrase",
        "ultra-secret-session-token",
    ] {
        check(
            !client_dbg.contains(secret),
            "VeilApiClient Debug must not leak secret",
        )?;
        check(
            !session_dbg.contains(secret),
            "VaultSession Debug must not leak secret",
        )?;
    }
    Ok(())
}

/// Bidirectional `(method, path)` parity of `auth_routes` against both
/// `docs/openapi/veil-server-v1.json` and `veil_server::mounted_routes()`.
#[test]
fn auth_routes_bidirectional_openapi_parity() -> TestResult {
    let client_routes: BTreeSet<(&'static str, &'static str)> = BTreeSet::from([
        ("POST", auth_routes::LOGIN),
        ("POST", auth_routes::REFRESH),
        ("POST", auth_routes::LOGOUT),
        ("POST", auth_routes::TOTP_CONFIRM),
        ("POST", auth_routes::TOTP_STEP_UP),
    ]);
    // Server/provisioning auth routes intentionally outside VeilApiClient.
    let server_only_auth_routes: BTreeSet<(&'static str, &'static str)> = BTreeSet::from([
        ("POST", "/v1/auth/register"),
        ("POST", "/v1/auth/totp/enroll"),
    ]);

    let openapi_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/openapi/veil-server-v1.json");
    let raw = std::fs::read_to_string(&openapi_path)
        .map_err(|_| TestFailure("read openapi spec".to_owned()))?;
    let spec: serde_json::Value =
        serde_json::from_str(&raw).map_err(|_| TestFailure("parse openapi json".to_owned()))?;
    let paths = spec
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| TestFailure("openapi missing paths object".to_owned()))?;

    let mut openapi_auth_routes: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, methods_val) in paths {
        if !path.starts_with("/v1/auth/") {
            continue;
        }
        let methods = methods_val
            .as_object()
            .ok_or_else(|| TestFailure("openapi path entry not object".to_owned()))?;
        for method in methods.keys() {
            openapi_auth_routes.insert((method.to_ascii_uppercase(), path.clone()));
        }
    }

    let expected_auth_routes: BTreeSet<(String, String)> = client_routes
        .iter()
        .chain(server_only_auth_routes.iter())
        .map(|(m, p)| ((*m).to_owned(), (*p).to_owned()))
        .collect();
    check_eq(
        openapi_auth_routes,
        expected_auth_routes.clone(),
        "bidirectional parity between auth_routes and OpenAPI /v1/auth/*",
    )?;

    let mounted_auth_routes: BTreeSet<(String, String)> = mounted_routes()
        .into_iter()
        .filter(|(_, p)| p.starts_with("/v1/auth/"))
        .map(|(m, p)| (m.to_owned(), p.to_owned()))
        .collect();
    check_eq(
        mounted_auth_routes,
        expected_auth_routes,
        "bidirectional parity between auth_routes and veil_server::mounted_routes()",
    )?;
    Ok(())
}
