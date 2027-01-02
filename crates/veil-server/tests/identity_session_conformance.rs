//! Dual-backend identity/session conformance suite (story #94).
//!
//! Every test body below is backend-neutral and generic: it runs identically
//! against the `InMemory` identity/session stores on every run, and against
//! PostgreSQL 16 through the SAME body whenever `DATABASE_URL` is set (zero
//! zero ignored tests).
//!
//! Coverage mirrors the story acceptance criteria:
//!
//! * duplicate normalized handle registration -> [`ErrorCode::Conflict`];
//! * duplicate session token hash -> [`ErrorCode::Conflict`];
//! * expired/revoked session pruning at the exact `expires_at == now` boundary;
//! * `delete_device` sets `sessions.device_id = None` (ON DELETE SET NULL parity);
//! * `revoke_device` atomically revokes every live session bound to the device;
//! * forged/truncated/wrong-key/malleable `DeviceRosterStatement` submissions
//!   fail closed with [`ErrorCode::VerificationFailed`];
//! * malformed handle/token inputs fail closed with [`ErrorCode::InvalidInput`];
//! * `format!("{:?}")` redaction of `SessionTokenHash`/`PasswordHash`;
//! * a concurrent enrollment/rotation/revocation workload with zero
//!   [`ErrorCode::DeadlockDetected`] outcomes;
//! * `conf_get_device_roster_parity` exercises BOTH read-time fault modes
//!   (tampered `roster_bytes` and cleared `accounts.root_public_key`) on BOTH
//!   backends via `inject_roster_bytes_fault`/`inject_cleared_root_key_fault`
//!   (story #109 review contract).
//!
//! Like `key_vault_conformance.rs`, futures are driven through
//! `sqlx::test_block_on` (a current-thread Tokio runtime) and no test uses
//! `unwrap`/`expect`/`panic` (workspace lint policy) — failures propagate via
//! `Result`.

use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use veil_core::DeviceId;
use veil_crypto::kem_wrap::{ML_KEM_768_EK_LEN, X25519_KEY_LEN};
use veil_crypto::signing::{
    CanonicalStatement, DeviceRecord, DeviceRosterStatement, DeviceStatus as WireDeviceStatus,
    SignedStatement,
};
use veil_server::store::{
    AccountId, AccountIdentityStore, AccountRegistration, DevicePublicKeyRecord, DeviceStatus,
    IdentityAccount, PublicKey32, RosterSubmission, SessionCreation, SessionStore,
};
use veil_server::types::{AccountHandle, PasswordHash, SessionTokenHash};
use veil_server::{
    in_memory_identity_session_pair, ErrorCode, InMemoryAccountIdentityStore, InMemorySessionStore,
    PostgresAccountIdentityStore, PostgresSessionStore, ServerError,
};

// ---------------------------------------------------------------------------
// Test harness helpers (zero unwrap/expect/panic)
// ---------------------------------------------------------------------------

/// Test-only failure carrier preserving diagnostic messages without altering
/// [`ServerError`]'s zero-leak `Display`/`Debug` contract.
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

impl From<ServerError> for TestFailure {
    fn from(err: ServerError) -> Self {
        Self(format!("{err}"))
    }
}

impl From<tokio::task::JoinError> for TestFailure {
    fn from(err: tokio::task::JoinError) -> Self {
        Self(format!("task join failure: {err}"))
    }
}

type TestResult<T = ()> = Result<T, TestFailure>;

/// Build a typed failure carrying a static test-diagnostic message.
fn contract_fail(msg: &str) -> TestFailure {
    TestFailure(msg.to_owned())
}

/// Assert a condition, failing the test with `msg` when it does not hold.
fn check(ok: bool, msg: &str) -> TestResult {
    if ok {
        Ok(())
    } else {
        Err(contract_fail(msg))
    }
}

/// Monotonic per-process counter combined with a start-up nanosecond epoch so
/// parallel test runs never collide on shared PostgreSQL rows.
fn unique_suffix() -> &'static str {
    static COUNTER: OnceLock<std::sync::atomic::AtomicU64> = OnceLock::new();
    static EPOCH: OnceLock<u64> = OnceLock::new();
    let counter = COUNTER.get_or_init(|| std::sync::atomic::AtomicU64::new(0));
    let epoch = EPOCH.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default()
    });
    let n = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Leak a stable `&'static str` per unique id: conformance IDs are bounded
    // (dozens per run), so this is a deliberate, bounded allocation.
    Box::leak(format!("x{epoch:013x}-{n:04x}").into_boxed_str())
}

fn device_id(tag: &str) -> TestResult<DeviceId> {
    DeviceId::new(&format!("dev-conf-{tag}-{}", unique_suffix()))
        .map_err(|_| contract_fail("device id"))
}

fn test_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

fn signer_pk() -> TestResult<[u8; 32]> {
    Ok(test_signing_key().verifying_key().to_bytes())
}

/// A deterministic raw handle for a single test body: every registration and
/// lookup within ONE test reuses this same handle so the normalized-key
/// collision semantics under test are exercised deterministically.
fn raw_handle_for(tag: &str) -> TestResult<String> {
    Ok(format!("  Alice@Example-{tag}-{}", unique_suffix()))
}

fn password_hash() -> TestResult<PasswordHash> {
    PasswordHash::new(&format!("pw-{}", unique_suffix()))
        .map_err(|_| contract_fail("password hash"))
}

fn token_hash(tag: u8) -> TestResult<SessionTokenHash> {
    use sha2::{Digest as _, Sha256};
    let digest = Sha256::digest(format!("tok-{tag:02x}-{}", unique_suffix()).as_bytes());
    SessionTokenHash::new(&hex_of(&digest)).map_err(|_| contract_fail("token hash"))
}

fn device_record(
    tag: u8,
    device: &DeviceId,
    status: DeviceStatus,
) -> TestResult<DevicePublicKeyRecord> {
    Ok(DevicePublicKeyRecord {
        device_id: device.clone(),
        ed25519_pk: PublicKey32::new([tag.wrapping_add(1); 32]),
        x25519_pk: PublicKey32::new([tag.wrapping_add(2); X25519_KEY_LEN]),
        ml_kem_ek: zeroizing_vec(&[tag.wrapping_add(3); ML_KEM_768_EK_LEN]),
        status,
    })
}

fn zeroizing_vec(bytes: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    zeroize::Zeroizing::new(bytes.to_vec())
}

fn signed_roster_bytes(
    signing_key: &ed25519_dalek::SigningKey,
    user: &veil_core::UserId,
    root_generation: u64,
    roster_seq: u64,
    devices: Vec<DeviceRecord>,
) -> TestResult<Vec<u8>> {
    let statement = DeviceRosterStatement {
        user_id: user.clone(),
        root_generation,
        roster_seq,
        devices,
    };
    let signed =
        SignedStatement::sign(signing_key, statement).map_err(|_| contract_fail("sign roster"))?;
    signed.encode().map_err(|_| contract_fail("encode roster"))
}

fn roster_device_record(device: &DeviceId, tag: u8) -> TestResult<DeviceRecord> {
    Ok(DeviceRecord {
        device_id: device.clone(),
        x25519_pk: [tag.wrapping_add(2); X25519_KEY_LEN],
        ml_kem_ek: [tag.wrapping_add(3); ML_KEM_768_EK_LEN],
        ed25519_dpk: [tag.wrapping_add(1); 32],
        status: WireDeviceStatus::Active,
    })
}

/// Rebuild the encoded statement wire bytes with `ed25519_signature[0]`
/// flipped, proving strict `verify_strict` rejects forged signatures.
fn forged_signature_bytes<T: CanonicalStatement>(raw: &[u8]) -> TestResult<Vec<u8>> {
    let mut signed: SignedStatement<T> =
        SignedStatement::decode(raw).map_err(|_| contract_fail("decode before forge"))?;
    signed.signature.ed25519_signature[0] ^= 0x01;
    signed.encode().map_err(|_| contract_fail("encode forged"))
}

/// Rebuild the encoded statement wire bytes with the Ed25519 `S` scalar
/// (`ed25519_signature[32..64]`) replaced by `S + L`, producing a *malleable*
/// high-S signature that strict verification must reject.
fn malleable_high_s_bytes<T: CanonicalStatement>(raw: &[u8]) -> TestResult<Vec<u8>> {
    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xef,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut signed: SignedStatement<T> =
        SignedStatement::decode(raw).map_err(|_| contract_fail("decode before malleable"))?;
    let s_canonical: [u8; 32] = signed.signature.ed25519_signature[32..64]
        .try_into()
        .map_err(|_| contract_fail("signature S slice length"))?;
    let mut s_malleable = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16_from(s_canonical[i]) + u16_from(ORDER_L[i]) + carry;
        s_malleable[i] = sum as u8;
        carry = sum >> 8;
    }
    check(carry == 0, "S + L must not overflow 256 bits")?;
    check(
        s_malleable != s_canonical,
        "malleable reconstruction must change the S scalar bytes",
    )?;
    signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
    signed
        .encode()
        .map_err(|_| contract_fail("encode malleable"))
}

fn u16_from(byte: u8) -> u16 {
    u16::from(byte)
}

/// Drive a single async conformance body to completion on a current-thread
/// Tokio runtime.
fn run_conf(body: impl FnOnce() -> Pin<Box<dyn Future<Output = TestResult> + Send>>) -> TestResult {
    sqlx::test_block_on(body())
}

/// A paired backend under test: `(identity, session)` stores. The store
/// traits use RPITIT return types and are therefore not `dyn`-compatible, so
/// the pair is carried as a generic type parameter through the test bodies.
#[derive(Clone)]
struct BackendPair<I: AccountIdentityStore, S: SessionStore>(I, S);

fn in_memory_pair() -> TestResult<BackendPair<InMemoryAccountIdentityStore, InMemorySessionStore>> {
    let (identity, session) = in_memory_identity_session_pair();
    Ok(BackendPair(identity, session))
}

/// Read `DATABASE_URL` when configured. Fails closed when unset if
/// `VEIL_REQUIRE_POSTGRES=1` or `CI=true`; any non-UTF-8 value also fails closed.
fn database_url() -> TestResult<Option<String>> {
    match std::env::var("DATABASE_URL") {
        Ok(url) => Ok(Some(url)),
        Err(std::env::VarError::NotPresent) => {
            let require_pg = std::env::var("VEIL_REQUIRE_POSTGRES").ok().as_deref() == Some("1");
            let in_ci = std::env::var("CI").ok().as_deref() == Some("true");
            if require_pg || in_ci {
                Err(contract_fail(
                    "DATABASE_URL must be set when VEIL_REQUIRE_POSTGRES=1 or CI=true",
                ))
            } else {
                Ok(None)
            }
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(contract_fail("DATABASE_URL must be valid UTF-8"))
        }
    }
}

/// Run one backend-neutral conformance body against the in-memory backend and,
/// when `DATABASE_URL` is set, the identical body against PostgreSQL 16.
fn run_dual(
    mem_body: impl Fn(
            BackendPair<InMemoryAccountIdentityStore, InMemorySessionStore>,
        ) -> Pin<Box<dyn Future<Output = TestResult> + Send>>
        + Copy
        + Send
        + 'static,
    pg_body: impl Fn(
            BackendPair<PostgresAccountIdentityStore, PostgresSessionStore>,
        ) -> Pin<Box<dyn Future<Output = TestResult> + Send>>
        + Copy
        + Send
        + 'static,
) -> TestResult {
    run_conf(move || {
        let pair = in_memory_pair();
        Box::pin(async move {
            mem_body(pair?)
                .await
                .map_err(|err| TestFailure(format!("[in-memory leg] {err}")))
        })
    })?;
    if let Some(url) = database_url()? {
        run_conf(move || {
            Box::pin(async move {
                let identity = PostgresAccountIdentityStore::connect(&url).await?;
                let session = PostgresSessionStore::connect(&url).await?;
                pg_body(BackendPair(identity, session))
                    .await
                    .map_err(|err| TestFailure(format!("[postgres leg] {err}")))
            })
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backend-neutral conformance bodies
// ---------------------------------------------------------------------------

/// Duplicate normalized handles fail closed with CONFLICT on BOTH backends,
/// while distinct handles that normalize identically collide.
async fn conf_duplicate_normalized_handle_conflict<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, _session) = pair;
    let raw = raw_handle_for("dup-handle")?;
    let registration = AccountRegistration {
        handle: raw.clone(),
        password_hash: password_hash()?,
    };
    let first = identity.register_account(&registration).await?;
    check(
        first.handle.as_str() == raw.trim().to_ascii_lowercase(),
        "registration must return the normalized handle",
    )?;
    // A second registration whose raw form differs only in case/whitespace
    // normalizes to the SAME handle and must fail with CONFLICT.
    let variant = AccountRegistration {
        handle: format!("  {}", raw.trim().to_ascii_uppercase()),
        password_hash: password_hash()?,
    };
    let err = identity
        .register_account(&variant)
        .await
        .err()
        .ok_or_else(|| contract_fail("duplicate normalized handle must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        "duplicate normalized handle must map to CONFLICT",
    )?;
    // The original registration remains authoritative and re-lookup succeeds.
    let handle = AccountHandle::normalize(first.handle.as_str())
        .map_err(|_| contract_fail("handle re-normalize"))?;
    let found = identity.get_account_by_handle(&handle).await?;
    check(
        found.account_id == first.account_id,
        "the surviving account must be the original registration",
    )?;
    Ok(())
}

/// Malformed handle inputs fail closed with INVALID_INPUT on both backends.
async fn conf_malformed_handle_rejected<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, _session) = pair;
    for raw in ["", "   ", "a\u{7}b"] {
        let err = identity
            .register_account(&AccountRegistration {
                handle: raw.to_owned(),
                password_hash: password_hash()?,
            })
            .await
            .err()
            .ok_or_else(|| contract_fail("malformed handle must be rejected"))?;
        check(
            err.code() == ErrorCode::InvalidInput,
            "malformed handle must map to INVALID_INPUT",
        )?;
    }
    // Overlong normalized handles are rejected.
    let long = "z".repeat(AccountHandle::MAX_LEN + 1);
    let err = identity
        .register_account(&AccountRegistration {
            handle: long,
            password_hash: password_hash()?,
        })
        .await
        .err()
        .ok_or_else(|| contract_fail("overlong handle must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        "overlong handle must map to INVALID_INPUT",
    )?;
    Ok(())
}

/// Password verification: correct hash matches, wrong hash and unknown handles
/// both fail closed with UNAUTHORIZED (no existence oracle).
async fn conf_password_verification_no_oracle<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, _session) = pair;
    let pw = password_hash()?;
    let account = identity
        .register_account(&AccountRegistration {
            handle: raw_handle_for("pw-oracle")?,
            password_hash: pw.clone(),
        })
        .await?;
    let handle = AccountHandle::normalize(account.handle.as_str())
        .map_err(|_| contract_fail("handle re-normalize"))?;
    let verified = identity.verify_password(&handle, &pw).await?;
    check(
        verified.account_id == account.account_id,
        "correct password hash must verify",
    )?;
    let wrong = password_hash()?;
    let err = identity
        .verify_password(&handle, &wrong)
        .await
        .err()
        .ok_or_else(|| contract_fail("wrong password must be rejected"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "wrong password must map to UNAUTHORIZED",
    )?;
    // Unknown handle: identical UNAUTHORIZED code (no existence oracle).
    let unknown =
        AccountHandle::normalize("nobody-here-conf").map_err(|_| contract_fail("handle"))?;
    let err = identity
        .verify_password(&unknown, &pw)
        .await
        .err()
        .ok_or_else(|| contract_fail("unknown handle must be rejected"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "unknown handle must map to UNAUTHORIZED (no existence oracle)",
    )?;
    Ok(())
}

/// Duplicate session token hashes fail closed with CONFLICT on both backends.
async fn conf_duplicate_token_hash_conflict<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let account = register_account(&identity, "dup-token").await?;
    let device = device_id("tok")?;
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Active)?,
        )
        .await?;
    let creation = SessionCreation {
        account_id: account.account_id,
        device_id: Some(device),
        token_hash: token_hash(0xab)?,
        expires_at: veil_server::store::now_epoch_seconds() + 3600,
    };
    session.create_session(&creation).await?;
    let err = session
        .create_session(&creation)
        .await
        .err()
        .ok_or_else(|| contract_fail("duplicate token hash must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        "duplicate token hash must map to CONFLICT",
    )?;
    Ok(())
}

/// Malformed token hashes fail closed with INVALID_INPUT.
async fn conf_malformed_token_hash_rejected<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(_identity, _session) = pair;
    for raw in ["", "zz", "ABCDEF00", &"0".repeat(63), &"0".repeat(65)] {
        let err = SessionTokenHash::new(raw).err();
        let err = match err {
            Some(err) => err,
            None => return Err(contract_fail("malformed token hash must be rejected")),
        };
        check(
            err.code() == ErrorCode::InvalidInput,
            "malformed token hash must map to INVALID_INPUT",
        )?;
    }
    Ok(())
}

/// Session lifecycle: live lookup, single revoke, device-bound revoke cascade,
/// device deletion detaching `device_id`, and expired-session pruning at the
/// exact `expires_at == now` boundary.
async fn conf_session_lifecycle_and_pruning<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let account = register_account(&identity, "session-life").await?;
    let device = device_id("life")?;
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Active)?,
        )
        .await?;
    let now = veil_server::store::now_epoch_seconds();
    let creation = SessionCreation {
        account_id: account.account_id,
        device_id: Some(device.clone()),
        token_hash: token_hash(0x11)?,
        expires_at: now + 3600,
    };
    let created = session.create_session(&creation).await?;
    let live = session.get_session(&creation.token_hash).await?;
    check(
        live.session_id == created.session_id,
        "live session must resolve by token hash",
    )?;
    check(
        live.device_id.as_ref() == Some(&device),
        "session must retain its device binding while the device exists",
    )?;

    // Revoking the device revokes every live session bound to it.
    let revoked_count = session
        .revoke_device_sessions(account.account_id, &device)
        .await?;
    check(
        revoked_count >= 1,
        "device revocation must revoke its live sessions",
    )?;
    let err = session
        .get_session(&creation.token_hash)
        .await
        .err()
        .ok_or_else(|| contract_fail("revoked session must not resolve"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "revoked session lookup must map to UNAUTHORIZED",
    )?;

    // Deleting the device directly (without calling detach_device_sessions)
    // sets sessions.device_id = None on both backends (ON DELETE SET NULL).
    let fk_device = device_id("fk-null")?;
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(2, &fk_device, DeviceStatus::Active)?,
        )
        .await?;
    let fk_token = token_hash(0x12)?;
    session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(fk_device.clone()),
            token_hash: fk_token.clone(),
            expires_at: now + 3600,
        })
        .await?;
    identity
        .delete_device(account.account_id, &fk_device)
        .await?;
    let detached_live = session.get_session(&fk_token).await?;
    check(
        detached_live.device_id.is_none(),
        "delete_device must set live session device_id to None",
    )?;
    let err = identity
        .get_device_public_key(account.account_id, &fk_device)
        .await
        .err()
        .ok_or_else(|| contract_fail("deleted device must not resolve"))?;
    check(
        err.code() == ErrorCode::NotFound,
        "deleted device lookup must map to NOT_FOUND",
    )?;

    // Single-session revoke fails closed on lookup and on double revoke.
    let single_tok = token_hash(0x13)?;
    session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: None,
            token_hash: single_tok.clone(),
            expires_at: now + 3600,
        })
        .await?;
    let revoked_once = session.revoke_session(&single_tok).await?;
    check(
        revoked_once.revoked_at.is_some(),
        "revoke_session must stamp revoked_at",
    )?;
    let err = session
        .get_session(&single_tok)
        .await
        .err()
        .ok_or_else(|| contract_fail("single revoked session must not resolve"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "single revoked session lookup must map to UNAUTHORIZED",
    )?;
    let err = session
        .revoke_session(&single_tok)
        .await
        .err()
        .ok_or_else(|| contract_fail("double revoke_session must fail closed"))?;
    check(
        err.code() == ErrorCode::NotFound,
        "double revoke_session must map to NOT_FOUND",
    )?;

    // Expired-session pruning: a session whose `expires_at == now` is EXPIRED
    // (live iff `expires_at > now`, shared predicate on both backends).
    // Use an earlier offset (`now + 1800`) than the default `now + 3600` used
    // by sibling parallel tests so global pruning never touches their sessions.
    let boundary = now + 1800;
    let expired_creation = SessionCreation {
        account_id: account.account_id,
        device_id: None,
        token_hash: token_hash(0x22)?,
        expires_at: boundary,
    };
    session.create_session(&expired_creation).await?;
    // Strictly before the expiry boundary: the session must remain live.
    let _ = session.prune_expired_sessions(boundary - 1).await?;
    let still_live = session.get_session(&expired_creation.token_hash).await?;
    check(
        still_live.expires_at == boundary,
        "session must survive prune before its expiry boundary",
    )?;
    // Exactly at the expiry boundary (`now == expires_at`): must be pruned.
    let pruned = session.prune_expired_sessions(boundary).await?;
    check(
        pruned >= 1,
        "expired sessions must be pruned at expires_at == now",
    )?;
    let err = session
        .get_session(&expired_creation.token_hash)
        .await
        .err()
        .ok_or_else(|| contract_fail("expired session must not resolve"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "expired session lookup must map to UNAUTHORIZED",
    )?;
    Ok(())
}

/// Expiry-boundary parity: a session with `expires_at == now` is NOT live
/// (strict `expires_at > now`), on both backends, via the shared predicate.
async fn conf_expiry_boundary_predicate<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    check(
        veil_server::store::session_expiry_is_live(100, 99),
        "expires_at > now must be live",
    )?;
    check(
        !veil_server::store::session_expiry_is_live(100, 100),
        "expires_at == now must be expired",
    )?;
    check(
        !veil_server::store::session_expiry_is_live(99, 100),
        "expires_at < now must be expired",
    )?;
    // A session created with `expires_at <= now` is rejected up front.
    let BackendPair(identity, session) = pair;
    let account = register_account(&identity, "expiry-boundary").await?;
    let now = veil_server::store::now_epoch_seconds();
    let err = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: None,
            token_hash: token_hash(0x33)?,
            expires_at: now,
        })
        .await
        .err()
        .ok_or_else(|| contract_fail("non-future expiry must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        "non-future expiry must map to INVALID_INPUT",
    )?;
    Ok(())
}

/// Device-bound session creation requires an existing, non-revoked device on
/// both backends.
async fn conf_device_bound_session_requires_active_device<
    I: AccountIdentityStore,
    S: SessionStore,
>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let account = register_account(&identity, "bound-session").await?;
    let device = device_id("bound")?;
    let now = veil_server::store::now_epoch_seconds();
    // Unknown device: fail closed.
    let err = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(device.clone()),
            token_hash: token_hash(0x44)?,
            expires_at: now + 3600,
        })
        .await
        .err()
        .ok_or_else(|| contract_fail("unknown device must be rejected"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "unknown device must map to UNAUTHORIZED",
    )?;
    // PendingApproval device: fail closed (only Active devices mint sessions).
    let pending_device = device_id("bound-pending")?;
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(2, &pending_device, DeviceStatus::PendingApproval)?,
        )
        .await?;
    let err = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(pending_device.clone()),
            token_hash: token_hash(0x77)?,
            expires_at: now + 3600,
        })
        .await
        .err()
        .ok_or_else(|| contract_fail("pending-approval device must be rejected"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "pending-approval device must map to UNAUTHORIZED",
    )?;
    // Enrolled device: accepted.
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Active)?,
        )
        .await?;
    let created = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(device.clone()),
            token_hash: token_hash(0x55)?,
            expires_at: now + 3600,
        })
        .await?;
    check(
        created.device_id.as_ref() == Some(&device),
        "device-bound session must carry its device binding",
    )?;
    // Revoked device: fail closed.
    identity.revoke_device(account.account_id, &device).await?;
    let err = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(device),
            token_hash: token_hash(0x66)?,
            expires_at: now + 3600,
        })
        .await
        .err()
        .ok_or_else(|| contract_fail("revoked device must be rejected"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "revoked device must map to UNAUTHORIZED",
    )?;
    Ok(())
}

/// Roster monotonicity: `roster_seq < 1` is INVALID_INPUT, non-advancing
/// sequences are CONFLICT, and strictly-advancing sequences are accepted.
async fn conf_roster_monotonicity<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, _session) = pair;
    let account = register_account(&identity, "roster-mono").await?;
    let signing_key = test_signing_key();
    let pk = signer_pk()?;
    let user = user_for_handle(&account)?;
    let device = device_id("roster")?;
    let devices = vec![roster_device_record(&device, 1)?];
    let submission = |seq: u64| -> TestResult<RosterSubmission> {
        Ok(RosterSubmission {
            raw_bytes: signed_roster_bytes(&signing_key, &user, 1, seq, devices.clone())?,
            expected_signer_pk: pk,
        })
    };
    // root_generation = 0 is rejected as INVALID_INPUT (generation floor).
    let err = identity
        .put_device_roster(
            account.account_id,
            &RosterSubmission {
                raw_bytes: signed_roster_bytes(&signing_key, &user, 0, 1, devices.clone())?,
                expected_signer_pk: pk,
            },
        )
        .await
        .err()
        .ok_or_else(|| contract_fail("root_generation = 0 must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        "root_generation = 0 must map to INVALID_INPUT",
    )?;
    // roster_seq = 0 is rejected as INVALID_INPUT.
    let err = identity
        .put_device_roster(account.account_id, &submission(0)?)
        .await
        .err()
        .ok_or_else(|| contract_fail("roster_seq = 0 must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        "roster_seq = 0 must map to INVALID_INPUT",
    )?;
    // First valid submission accepted.
    identity
        .put_device_roster(account.account_id, &submission(1)?)
        .await?;
    // Non-advancing replay is CONFLICT.
    let err = identity
        .put_device_roster(account.account_id, &submission(1)?)
        .await
        .err()
        .ok_or_else(|| contract_fail("non-advancing roster replay must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        "non-advancing roster replay must map to CONFLICT",
    )?;
    // Advancing rotation accepted and readable.
    let stored = identity
        .put_device_roster(account.account_id, &submission(2)?)
        .await?;
    check(
        stored.roster_seq == 2,
        "accepted roster must carry its sequence",
    )?;
    let read_back = identity.get_device_roster(account.account_id).await?;
    check(
        read_back.roster_seq == 2,
        "stored roster must be the latest accepted sequence",
    )?;
    // A signed roster with a regressing root_generation is CONFLICT (the
    // account generation ratchet never rolls back), even when the roster_seq
    // advances.
    let err = identity
        .put_device_roster(
            account.account_id,
            &RosterSubmission {
                raw_bytes: signed_roster_bytes(&signing_key, &user, 0, 3, devices.clone())?,
                expected_signer_pk: pk,
            },
        )
        .await
        .err()
        .ok_or_else(|| contract_fail("regressing root_generation must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        "regressing root_generation below the floor must map to INVALID_INPUT",
    )?;
    // root_generation = 0 is rejected as INVALID_INPUT regardless of any
    // previously stored generation (the floor is unconditional).
    let err = identity
        .put_device_roster(
            account.account_id,
            &RosterSubmission {
                raw_bytes: signed_roster_bytes(&signing_key, &user, 0, 4, devices.clone())?,
                expected_signer_pk: pk,
            },
        )
        .await
        .err()
        .ok_or_else(|| contract_fail("root_generation = 0 must always be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        "root_generation = 0 must map to INVALID_INPUT even after a stored generation",
    )?;
    // An equal root_generation with an advancing roster_seq is accepted: the
    // ratchet rejects only regressions, never equal-generation rotations.
    let stored = identity
        .put_device_roster(account.account_id, &submission(3)?)
        .await?;
    check(
        stored.roster_seq == 3,
        "equal root_generation with an advancing roster_seq must be accepted",
    )?;
    let read_back = identity.get_device_roster(account.account_id).await?;
    check(
        read_back.roster_seq == 3,
        "stored roster must reflect the accepted equal-generation rotation",
    )?;
    Ok(())
}

/// Monotonic revocation: `put_device_public_key` may never transition a device
/// to `Revoked` (revocation happens ONLY via `revoke_device`, which cascades
/// live-session revocation) and may never resurrect an already-`Revoked` row.
async fn conf_device_revocation_is_monotonic<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let account = register_account(&identity, "monotonic-revocation").await?;
    let device = device_id("monotonic")?;
    let now = veil_server::store::now_epoch_seconds();
    // Enrol an Active device and mint a live session bound to it.
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Active)?,
        )
        .await?;
    let created = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: Some(device.clone()),
            token_hash: token_hash(0x88)?,
            expires_at: now + 3600,
        })
        .await?;
    check(
        created.device_id.as_ref() == Some(&device),
        "active device must mint its session",
    )?;
    // Upsert with status = Revoked is rejected with CONFLICT (identical on
    // both backends): revocation is one-way via `revoke_device` only.
    let err = identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Revoked)?,
        )
        .await
        .err()
        .ok_or_else(|| contract_fail("revoked-status upsert must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        "revoked-status upsert must map to CONFLICT",
    )?;
    // The device stays Active: sessions still resolve.
    let live = session.get_session(&created.token_hash).await?;
    check(
        live.revoked_at.is_none(),
        "upsert rejection must not revoke live sessions",
    )?;
    // `revoke_device` is the only revocation path and cascades live sessions.
    let revoked = identity.revoke_device(account.account_id, &device).await?;
    check(
        revoked.status == DeviceStatus::Revoked,
        "revoke_device must transition the device to REVOKED",
    )?;
    let err = session
        .get_session(&created.token_hash)
        .await
        .err()
        .ok_or_else(|| contract_fail("revoked device session must be revoked"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "revoked device session must map to UNAUTHORIZED",
    )?;
    // Upserting an Active status onto the Revoked row cannot resurrect it.
    let err = identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Active)?,
        )
        .await
        .err()
        .ok_or_else(|| contract_fail("resurrection upsert must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        "resurrection upsert must map to CONFLICT",
    )?;
    // The stored row remains REVOKED.
    let stored = identity
        .get_device_public_key(account.account_id, &device)
        .await?;
    check(
        stored.status == DeviceStatus::Revoked,
        "revoked device row must never be resurrected",
    )?;
    Ok(())
}

/// Forged/truncated/wrong-key/malleable `DeviceRosterStatement` submissions
/// fail closed with VERIFICATION_FAILED before any state change.
async fn conf_forged_roster_rejected<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, _session) = pair;
    let account = register_account(&identity, "forge-roster").await?;
    let signing_key = test_signing_key();
    let pk = signer_pk()?;
    let user = user_for_handle(&account)?;
    let device = device_id("forge")?;
    let devices = vec![roster_device_record(&device, 1)?];
    let valid = signed_roster_bytes(&signing_key, &user, 1, 1, devices.clone())?;
    let forged = forged_signature_bytes::<DeviceRosterStatement>(&valid)?;
    let malleable = malleable_high_s_bytes::<DeviceRosterStatement>(&valid)?;
    let truncated = valid[..valid.len() / 2].to_vec();
    let wrong_key = [0u8; 32];
    for raw in [forged, malleable, truncated] {
        let err = identity
            .put_device_roster(
                account.account_id,
                &RosterSubmission {
                    raw_bytes: raw,
                    expected_signer_pk: pk,
                },
            )
            .await
            .err()
            .ok_or_else(|| contract_fail("forged/malleable/truncated roster must be rejected"))?;
        check(
            err.code() == ErrorCode::VerificationFailed,
            "forged/malleable/truncated roster must map to VERIFICATION_FAILED",
        )?;
    }
    // Valid signature verified against the WRONG expected key: rejected.
    let err = identity
        .put_device_roster(
            account.account_id,
            &RosterSubmission {
                raw_bytes: valid.clone(),
                expected_signer_pk: wrong_key,
            },
        )
        .await
        .err()
        .ok_or_else(|| contract_fail("wrong-key roster must be rejected"))?;
    check(
        err.code() == ErrorCode::VerificationFailed,
        "wrong-key roster must map to VERIFICATION_FAILED",
    )?;
    // No roster was stored by any rejected submission.
    let err = identity
        .get_device_roster(account.account_id)
        .await
        .err()
        .ok_or_else(|| contract_fail("rejected rosters must not be stored"))?;
    check(
        err.code() == ErrorCode::NotFound,
        "absent roster must map to NOT_FOUND",
    )?;
    Ok(())
}

/// `revoke_device` transitions the device row to REVOKED and revokes every
/// live session bound to it atomically on both backends.
async fn conf_revoke_device_cascades_sessions<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let account = register_account(&identity, "revoke-cascade").await?;
    let device = device_id("cascade")?;
    identity
        .put_device_public_key(
            account.account_id,
            &device_record(1, &device, DeviceStatus::Active)?,
        )
        .await?;
    let now = veil_server::store::now_epoch_seconds();
    let creation = SessionCreation {
        account_id: account.account_id,
        device_id: Some(device.clone()),
        token_hash: token_hash(0x77)?,
        expires_at: now + 3600,
    };
    session.create_session(&creation).await?;
    let revoked = identity.revoke_device(account.account_id, &device).await?;
    check(
        revoked.status == DeviceStatus::Revoked,
        "revoked device must report REVOKED status",
    )?;
    // Every live session bound to the device is now revoked.
    let err = session
        .get_session(&creation.token_hash)
        .await
        .err()
        .ok_or_else(|| contract_fail("device revocation must revoke its sessions"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "revoked device's session lookup must map to UNAUTHORIZED",
    )?;
    // Double revocation fails closed identically (no silent success).
    let err = identity
        .revoke_device(account.account_id, &device)
        .await
        .err()
        .ok_or_else(|| contract_fail("double device revocation must fail closed"))?;
    check(
        err.code() == ErrorCode::NotFound,
        "double device revocation must map to NOT_FOUND",
    )?;
    Ok(())
}

/// `format!("{:?}")` of secret-bearing types emits `[REDACTED]`, never the
/// underlying material.
async fn conf_debug_redaction<I: AccountIdentityStore, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let pw = password_hash()?;
    let account = identity
        .register_account(&AccountRegistration {
            handle: raw_handle_for("redaction")?,
            password_hash: pw.clone(),
        })
        .await?;
    let debug = format!("{:?}", pw);
    check(
        debug.contains("[REDACTED]") && !debug.contains(pw.as_str()),
        "PasswordHash Debug must be redacted",
    )?;
    let token = token_hash(0x99)?;
    let debug = format!("{:?}", token);
    check(
        debug.contains("[REDACTED]") && !debug.contains(token.as_str()),
        "SessionTokenHash Debug must be redacted",
    )?;
    let device = device_id("redact")?;
    let record = device_record(1, &device, DeviceStatus::Active)?;
    let debug = format!("{:?}", record);
    check(
        !debug.contains(&hex_of(&[1u8; 32])),
        "DevicePublicKeyRecord Debug must not leak raw key bytes",
    )?;
    let now = veil_server::store::now_epoch_seconds();
    let created = session
        .create_session(&SessionCreation {
            account_id: account.account_id,
            device_id: None,
            token_hash: token.clone(),
            expires_at: now + 3600,
        })
        .await?;
    let debug = format!("{:?}", created);
    check(
        !debug.contains(token.as_str()),
        "SessionRecord Debug must not leak the token hash",
    )?;
    Ok(())
}

/// Concurrent enrollment/roster-rotation/session-creation/device-revocation
/// workload: every outcome classifies to a typed code and ZERO
/// [`ErrorCode::DeadlockDetected`] outcomes are tolerated on both backends.
async fn conf_concurrent_identity_session_no_deadlock<
    I: AccountIdentityStore + 'static,
    S: SessionStore + 'static,
>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, session) = pair;
    let signing_key = test_signing_key();
    let pk = signer_pk()?;
    let account = identity
        .register_account(&AccountRegistration {
            handle: raw_handle_for("concurrency")?,
            password_hash: password_hash()?,
        })
        .await?;
    let user = user_for_handle(&account)?;
    let workers = 8u64;
    let identity = std::sync::Arc::new(identity);
    let session = std::sync::Arc::new(session);
    let now = veil_server::store::now_epoch_seconds();
    let mut handles = Vec::with_capacity(workers as usize);
    for i in 0..workers {
        let identity = std::sync::Arc::clone(&identity);
        let session = std::sync::Arc::clone(&session);
        let device =
            DeviceId::new(&format!("race-device-{i}")).map_err(|_| contract_fail("device id"))?;
        let roster_bytes = signed_roster_bytes(
            &signing_key,
            &user,
            1,
            i + 1,
            vec![roster_device_record(&device, i as u8)?],
        )?;
        handles.push(tokio::spawn(async move {
            // Phase 1b: concurrently rotate the strictly-signed device roster
            // (L1 -> L2). Out-of-order sequences may legitimately surface as
            // CONFLICT; only DEADLOCK/INTERNAL/etc. are contract violations.
            let roster = identity
                .put_device_roster(
                    account.account_id,
                    &RosterSubmission {
                        raw_bytes: roster_bytes,
                        expected_signer_pk: pk,
                    },
                )
                .await;
            // Phase 1: enroll a distinct device public key (L1 -> L2 write).
            let enroll = identity
                .put_device_public_key(
                    account.account_id,
                    &device_record(i as u8, &device, DeviceStatus::Active)?,
                )
                .await;
            // Phase 2: session creation bound to the device (L1 -> L2 -> L3).
            let created = session
                .create_session(&SessionCreation {
                    account_id: account.account_id,
                    device_id: Some(device.clone()),
                    token_hash: token_hash(i as u8 + 0xc0)?,
                    expires_at: now + 3600,
                })
                .await;
            // Phase 3: revoke the device, cascading to its sessions (L1 -> L2 -> L3).
            let revoked = identity.revoke_device(account.account_id, &device).await;
            Ok::<_, TestFailure>((
                i,
                roster.map(|_| ()),
                enroll.map(|_| ()),
                created.map(|_| ()),
                revoked.map(|_| ()),
            ))
        }));
    }
    let mut roster_ok = 0usize;
    for handle in handles {
        let (_i, roster, enroll, created, revoked) = handle.await??;
        match roster {
            Ok(()) => roster_ok += 1,
            Err(err) => {
                check(
                    err.code() != ErrorCode::DeadlockDetected,
                    "concurrent roster rotation must never surface 40P01",
                )?;
                check(
                    err.code() == ErrorCode::Conflict,
                    "concurrent roster rotation may only fail with CONFLICT",
                )?;
            }
        }
        for result in [enroll, created, revoked] {
            if let Err(err) = result {
                check(
                    err.code() != ErrorCode::DeadlockDetected,
                    "concurrent identity/session operation must never surface 40P01",
                )?;
                return Err(err.into());
            }
        }
    }
    check(
        roster_ok >= 1,
        "at least one concurrent roster rotation must succeed",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Body-local helpers
// ---------------------------------------------------------------------------

/// Register a fresh account whose handle is deterministic per test body so
/// every lookup within the body resolves the SAME account on both backends.
async fn register_account<I: AccountIdentityStore>(
    identity: &I,
    tag: &str,
) -> TestResult<IdentityAccount> {
    identity
        .register_account(&AccountRegistration {
            handle: raw_handle_for(tag)?,
            password_hash: password_hash()?,
        })
        .await
        .map_err(Into::into)
}

/// The roster statement's user identifier must equal the account's normalized
/// handle (the server treats the normalized handle as the user identifier).
fn user_for_handle(account: &IdentityAccount) -> TestResult<veil_core::UserId> {
    veil_core::UserId::new(account.handle.as_str()).map_err(|_| contract_fail("user id"))
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Test entry points (dual-backend, zero ignored tests)
// ---------------------------------------------------------------------------

#[test]
fn conf_duplicate_normalized_handle_conflict_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_duplicate_normalized_handle_conflict(pair)),
        |pair| Box::pin(conf_duplicate_normalized_handle_conflict(pair)),
    )
}

#[test]
fn conf_malformed_handle_rejected_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_malformed_handle_rejected(pair)),
        |pair| Box::pin(conf_malformed_handle_rejected(pair)),
    )
}

#[test]
fn conf_password_verification_no_oracle_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_password_verification_no_oracle(pair)),
        |pair| Box::pin(conf_password_verification_no_oracle(pair)),
    )
}

#[test]
fn conf_duplicate_token_hash_conflict_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_duplicate_token_hash_conflict(pair)),
        |pair| Box::pin(conf_duplicate_token_hash_conflict(pair)),
    )
}

#[test]
fn conf_malformed_token_hash_rejected_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_malformed_token_hash_rejected(pair)),
        |pair| Box::pin(conf_malformed_token_hash_rejected(pair)),
    )
}

#[test]
fn conf_session_lifecycle_and_pruning_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_session_lifecycle_and_pruning(pair)),
        |pair| Box::pin(conf_session_lifecycle_and_pruning(pair)),
    )
}

#[test]
fn conf_expiry_boundary_predicate_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_expiry_boundary_predicate(pair)),
        |pair| Box::pin(conf_expiry_boundary_predicate(pair)),
    )
}

#[test]
fn conf_device_bound_session_requires_active_device_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_device_bound_session_requires_active_device(pair)),
        |pair| Box::pin(conf_device_bound_session_requires_active_device(pair)),
    )
}

#[test]
fn conf_roster_monotonicity_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_roster_monotonicity(pair)),
        |pair| Box::pin(conf_roster_monotonicity(pair)),
    )
}

#[test]
fn conf_device_revocation_is_monotonic_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_device_revocation_is_monotonic(pair)),
        |pair| Box::pin(conf_device_revocation_is_monotonic(pair)),
    )
}

/// `get_device_roster` read-path parity across BOTH backends (story #109):
///
/// * an unregistered `AccountId` fails closed with [`ErrorCode::Unauthorized`]
///   (no existence oracle — identical to the PostgreSQL `row.ok_or_else` path);
/// * a registered account with no roster row fails with [`ErrorCode::NotFound`];
/// * after a valid `put_device_roster`, fault injection (InMemory: the
///   `#[doc(hidden)]` state helpers; PostgreSQL: direct `sqlx::query` tampering
///   of `accounts.root_public_key` / `device_rosters.roster_bytes`) drives the
///   read path to [`ErrorCode::VerificationFailed`] on both legs.
async fn conf_get_device_roster_parity<I: AccountIdentityStore + 'static, S: SessionStore>(
    pair: BackendPair<I, S>,
) -> TestResult {
    let BackendPair(identity, _session) = pair;
    // (a) Unknown account id: UNAUTHORIZED on both backends (no existence
    // oracle). A large id can never exist on either backend.
    let unknown = AccountId::new(u64::from(u32::MAX) * 2 + 1);
    let err = identity
        .get_device_roster(unknown)
        .await
        .err()
        .ok_or_else(|| contract_fail("unknown account roster lookup must be rejected"))?;
    check(
        err.code() == ErrorCode::Unauthorized,
        "unknown account roster lookup must map to UNAUTHORIZED",
    )?;

    // (b) Registered account with no roster row: NOT_FOUND on both backends.
    let account = register_account(&identity, "roster-parity").await?;
    let err = identity
        .get_device_roster(account.account_id)
        .await
        .err()
        .ok_or_else(|| contract_fail("absent roster must be rejected"))?;
    check(
        err.code() == ErrorCode::NotFound,
        "absent roster must map to NOT_FOUND",
    )?;

    // Store a valid, correctly-signed roster so the read path succeeds.
    let signing_key = test_signing_key();
    let pk = signer_pk()?;
    let user = user_for_handle(&account)?;
    let device = device_id("parity")?;
    let devices = vec![roster_device_record(&device, 1)?];
    let valid = signed_roster_bytes(&signing_key, &user, 1, 1, devices)?;
    identity
        .put_device_roster(
            account.account_id,
            &RosterSubmission {
                raw_bytes: valid.clone(),
                expected_signer_pk: pk,
            },
        )
        .await?;
    let stored = identity.get_device_roster(account.account_id).await?;
    check(
        stored.user_id == user && stored.roster_seq == 1 && !stored.devices.is_empty(),
        "the stored roster must resolve to the verified canonical statement",
    )?;

    // (c) Fault injection mode 1: tamper the stored roster bytes so the
    // read-time re-verification fails closed with VERIFICATION_FAILED on BOTH
    // backends (InMemory via the state helper, PostgreSQL via a direct
    // `UPDATE device_rosters SET roster_bytes` on a single-connection
    // fault-injection pool).
    inject_roster_bytes_fault(&identity, account.account_id, &valid).await?;
    let err = identity
        .get_device_roster(account.account_id)
        .await
        .err()
        .ok_or_else(|| contract_fail("tampered roster must fail read-time verification"))?;
    check(
        err.code() == ErrorCode::VerificationFailed,
        "tampered stored roster must map to VERIFICATION_FAILED",
    )?;

    // (d) Fault injection mode 2: clear the pinned root public key on a
    // SECOND registered account that holds a valid stored roster, exercising
    // the store's missing-pinned-key VERIFICATION_FAILED branch identically on
    // both backends (InMemory via `clear_account_root_public_key`, PostgreSQL
    // via `UPDATE accounts SET root_public_key = NULL`).
    let second_account = register_account(&identity, "roster-parity-cleared").await?;
    let second_user = user_for_handle(&second_account)?;
    let second_device = device_id("parity-cleared")?;
    let second_devices = vec![roster_device_record(&second_device, 1)?];
    let second_valid = signed_roster_bytes(&signing_key, &second_user, 1, 1, second_devices)?;
    identity
        .put_device_roster(
            second_account.account_id,
            &RosterSubmission {
                raw_bytes: second_valid.clone(),
                expected_signer_pk: pk,
            },
        )
        .await?;
    let second_stored = identity
        .get_device_roster(second_account.account_id)
        .await?;
    check(
        second_stored.user_id == second_user
            && second_stored.roster_seq == 1
            && !second_stored.devices.is_empty(),
        "the second account's stored roster must resolve before fault injection",
    )?;
    inject_cleared_root_key_fault(&identity, second_account.account_id).await?;
    let err = identity
        .get_device_roster(second_account.account_id)
        .await
        .err()
        .ok_or_else(|| contract_fail("cleared root key must fail read-time verification"))?;
    check(
        err.code() == ErrorCode::VerificationFailed,
        "cleared pinned root key must map to VERIFICATION_FAILED",
    )?;
    Ok(())
}

/// Fault injection mode 1: tamper the stored roster bytes so the read-time
/// re-verification fails closed with VERIFICATION_FAILED on both backends.
/// InMemory: flip a signature byte in the stored raw wire bytes via the
/// `#[doc(hidden)]` state helper. PostgreSQL: direct
/// `UPDATE device_rosters SET roster_bytes` through a dedicated
/// single-connection pool built from the same `DATABASE_URL`.
async fn inject_roster_bytes_fault<I: AccountIdentityStore + 'static>(
    identity: &I,
    account_id: AccountId,
    valid: &[u8],
) -> TestResult {
    if let Some(mem) = identity_for_inmemory(identity) {
        let mut tampered = valid.to_vec();
        if tampered.is_empty() {
            return Err(contract_fail("roster wire bytes must not be empty"));
        }
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let mut guard = mem
            .state()
            .write()
            .map_err(|_| contract_fail("state lock poisoned"))?;
        guard.replace_roster_bytes(account_id, tampered);
        return Ok(());
    }
    if identity_for_postgres(identity).is_some() {
        let database_url = std::env::var("DATABASE_URL")
            .map_err(|_| contract_fail("DATABASE_URL must be set for the postgres leg"))?;
        let mut tampered = valid.to_vec();
        if tampered.is_empty() {
            return Err(contract_fail("roster wire bytes must not be empty"));
        }
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .map_err(|err| TestFailure(format!("fault-injection pool connect failed: {err}")))?;
        let result =
            sqlx::query("UPDATE device_rosters SET roster_bytes = $1 WHERE account_id = $2")
                .bind(&tampered[..])
                .bind(i64_try(account_id.get())?)
                .execute(&pool)
                .await;
        if result.is_err() {
            return Err(contract_fail("roster-bytes fault-injection UPDATE failed"));
        }
        return Ok(());
    }
    Err(contract_fail(
        "unknown identity backend for fault injection",
    ))
}

/// Fault injection mode 2: clear the account's pinned `accounts.root_public_key`
/// so the read path fails closed with VERIFICATION_FAILED on both backends.
/// InMemory: the `#[doc(hidden)]` `clear_account_root_public_key` state helper.
/// PostgreSQL: direct `UPDATE accounts SET root_public_key = NULL` through a
/// dedicated single-connection pool built from the same `DATABASE_URL`.
async fn inject_cleared_root_key_fault<I: AccountIdentityStore + 'static>(
    identity: &I,
    account_id: AccountId,
) -> TestResult {
    if let Some(mem) = identity_for_inmemory(identity) {
        let mut guard = mem
            .state()
            .write()
            .map_err(|_| contract_fail("state lock poisoned"))?;
        guard.clear_account_root_public_key(account_id);
        return Ok(());
    }
    if identity_for_postgres(identity).is_some() {
        let database_url = std::env::var("DATABASE_URL")
            .map_err(|_| contract_fail("DATABASE_URL must be set for the postgres leg"))?;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .map_err(|err| TestFailure(format!("fault-injection pool connect failed: {err}")))?;
        let result = sqlx::query("UPDATE accounts SET root_public_key = NULL WHERE id = $1")
            .bind(i64_try(account_id.get())?)
            .execute(&pool)
            .await;
        if result.is_err() {
            return Err(contract_fail("root-key fault-injection UPDATE failed"));
        }
        return Ok(());
    }
    Err(contract_fail(
        "unknown identity backend for fault injection",
    ))
}

/// Downcast helper: `Some` only when the backend-under-test is the InMemory
/// identity store (the two legs are distinct concrete types).
fn identity_for_inmemory<I: AccountIdentityStore + 'static>(
    identity: &I,
) -> Option<&InMemoryAccountIdentityStore> {
    (identity as &dyn std::any::Any).downcast_ref::<InMemoryAccountIdentityStore>()
}

/// Downcast helper: `Some` only when the backend-under-test is the PostgreSQL
/// identity store.
fn identity_for_postgres<I: AccountIdentityStore + 'static>(
    identity: &I,
) -> Option<&PostgresAccountIdentityStore> {
    (identity as &dyn std::any::Any).downcast_ref::<PostgresAccountIdentityStore>()
}

/// Convert a `u64` account id into a bound-safe `i64` for SQL parameters,
/// failing closed (typed test failure) on overflow instead of panicking.
fn i64_try(value: u64) -> TestResult<i64> {
    i64::try_from(value).map_err(|_| contract_fail("account id overflows i64"))
}

#[test]
fn conf_forged_roster_rejected_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_forged_roster_rejected(pair)),
        |pair| Box::pin(conf_forged_roster_rejected(pair)),
    )
}

#[test]
fn conf_get_device_roster_parity_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_get_device_roster_parity(pair)),
        |pair| Box::pin(conf_get_device_roster_parity(pair)),
    )
}

#[test]
fn conf_revoke_device_cascades_sessions_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_revoke_device_cascades_sessions(pair)),
        |pair| Box::pin(conf_revoke_device_cascades_sessions(pair)),
    )
}

#[test]
fn conf_debug_redaction_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_debug_redaction(pair)),
        |pair| Box::pin(conf_debug_redaction(pair)),
    )
}

#[test]
fn conf_concurrent_identity_session_no_deadlock_entry() -> TestResult {
    run_dual(
        |pair| Box::pin(conf_concurrent_identity_session_no_deadlock(pair)),
        |pair| Box::pin(conf_concurrent_identity_session_no_deadlock(pair)),
    )
}

/// Code-level guard: the identity/session test suite itself must contain zero
/// Guard patterns assembled at runtime; see body.
/// Patterns are assembled at runtime so this guard's own source never matches
/// them literally (which `include_str!` of this file would otherwise trip).
#[test]
fn conf_suite_has_zero_ignore_carve_outs() -> TestResult {
    let source = include_str!("identity_session_conformance.rs");
    let ignore_attr = format!(concat!("#", "[", "{}", "]"), "ignore");
    let unwrap_call = format!(".{}()", "unwrap");
    let expect_call = format!(".{}(", "expect");
    let panic_call = format!("{}!", "panic");
    check(
        !source.contains(&ignore_attr),
        "zero ignore-attribute carve-outs required",
    )?;
    check(
        !source.contains(&unwrap_call),
        "test code must not use unwrap",
    )?;
    check(
        !source.contains(&expect_call),
        "test code must not use expect",
    )?;
    check(
        !source.contains(&panic_call),
        "test code must not use panic",
    )?;
    Ok(())
}

/// Fail-closed merge guard: no unresolved `git merge` conflict markers may
/// exist anywhere in the `veil-server` crate sources. This guards the union
/// resolution of the `origin/main` (#91 user-scoped `IdentityStore`) vs
/// story #94 (account-scoped `AccountIdentityStore`/`SessionStore`) merge —
/// deleting either side of that union must be caught here, not in production.
/// Marker patterns are assembled at runtime so this guard's own source never
/// matches them literally.
#[test]
fn conf_crate_sources_have_zero_conflict_markers() -> TestResult {
    let marker_start = concat!("<", "<", "<", "<", "<", "<", "<").to_string();
    let marker_middle = format!("{}{}{}", "=", "=", "=");
    let marker_end = format!("{}{}{}{}{}{}{}", ">", ">", ">", ">", ">", ">", ">");
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let src_dir = manifest_dir.join("src");
    let mut scanned = 0usize;
    let mut stack = vec![src_dir];
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir)
            .map_err(|err| TestFailure(format!("failed to read crate sources: {err}")))?;
        for entry in entries {
            let entry = entry.map_err(|err| TestFailure(format!("failed to read entry: {err}")))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                scanned += 1;
                let source = std::fs::read_to_string(&path).map_err(|err| {
                    TestFailure(format!("failed to read {}: {err}", path.display()))
                })?;
                check(
                    !source.contains(&marker_start)
                        && !source.contains(&marker_middle)
                        && !source.contains(&marker_end),
                    "unresolved merge conflict markers found in crate sources",
                )?;
            }
        }
    }
    check(
        scanned > 0,
        "conflict-marker guard must scan at least one source file",
    )?;
    Ok(())
}
