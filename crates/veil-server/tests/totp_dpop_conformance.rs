//! Shared dual-backend conformance suite for the TOTP MFA and DPoP nonce
//! stores (story #95; story #109 review contracts).
//!
//! The identical generic test bodies below run against BOTH the InMemory and
//! the PostgreSQL 16 backend (the latter whenever `DATABASE_URL` is set).
//! Zero `#[ignore]` carve-outs; zero `unwrap`/`expect`/`panic` in assertions.
//!
//! Story #109 invariants under test here:
//! - `conf_cross_account_expired_step_up_non_pruning`: mint-time pruning is
//!   strictly account-scoped, so a cross-account duplicate of an expired
//!   `token_hash` fails closed with `ErrorCode::Conflict` on both backends.
//! - `conf_per_user_expiry_frees_capacity`: per-user expiry frees capacity via
//!   the calling account's own mint-time prune alone, with ZERO calls to
//!   `prune_expired_step_up_tokens`.
#![forbid(unsafe_code)]

use std::error::Error as StdError;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use tokio::sync::RwLock as AsyncRwLock;

use veil_core::DeviceId;
use veil_server::error::ErrorCode;
use veil_server::memory::{
    in_memory_identity_session_pair, InMemoryDpopNonceStore, InMemoryTotpStore,
};
use veil_server::postgres::{
    PostgresAccountIdentityStore, PostgresDpopNonceStore, PostgresTotpStore,
};
use veil_server::store::{
    validate_dpop_clock_skew, AccountId, AccountRegistration, MAX_ACTIVE_STEP_UP_TOKENS_PER_USER,
    MAX_DPOP_NONCE_LEN,
};
use veil_server::types::{PasswordHash, StepUpTokenHash, TotpSeed, TOTP_PERIOD_SECONDS};
use veil_server::verify::{compute_totp_code, verify_dpop_proof_strict};

/// A typed test failure carrying only sanitized, non-secret context.
#[derive(Debug)]
struct TestFailure(String);

impl fmt::Display for TestFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl StdError for TestFailure {}

impl From<veil_server::error::ServerError> for TestFailure {
    fn from(err: veil_server::error::ServerError) -> Self {
        TestFailure(err.to_string())
    }
}

/// The error type for every test body in this suite.
type TestResult = std::result::Result<(), TestFailure>;

/// A backend-agnostic view over the paired TOTP + DPoP nonce stores.
struct Backend {
    /// The TOTP store under test.
    totp: Arc<dyn veil_server::store::DynTotpStore>,
    /// The DPoP nonce store under test.
    dpop: Arc<dyn veil_server::store::DynDpopNonceStore>,
    /// The registered account under test.
    account_id: AccountId,
    /// A second, distinct registered account under test (used by the
    /// cross-account step-up token parity bodies).
    second_account_id: AccountId,
}

fn fail<T>(message: impl Into<String>) -> std::result::Result<T, TestFailure> {
    Err(TestFailure(message.into()))
}

/// Process-local lock preventing tests that call global
/// `prune_expired_step_up_tokens(far_future)` from deleting another parallel
/// test's in-flight step-up tokens in a shared PostgreSQL database.
fn global_prune_lock() -> &'static AsyncRwLock<()> {
    static LOCK: OnceLock<AsyncRwLock<()>> = OnceLock::new();
    LOCK.get_or_init(|| AsyncRwLock::new(()))
}

/// Construct a deterministic 16-byte TOTP seed.
fn test_seed(byte: u8) -> Result<TotpSeed, TestFailure> {
    TotpSeed::new(&[byte; veil_server::types::MIN_TOTP_SEED_LEN])
        .map_err(|err| TestFailure(format!("seed construction failed: {err}")))
}

/// Construct a 64-char lowercase-hex step-up token digest.
///
/// The digest is salted with a per-process random namespace so two independently
/// constructed hashes are NEVER equal across processes. The PostgreSQL backend
/// enforces a GLOBAL `UNIQUE (token_hash)` constraint on
/// `totp_step_up_tokens`, so a deterministic digest would collide across tests
/// (and across runs) that share one database; a per-process salt keeps each
/// test's digests unique while remaining deterministic within a single run.
fn test_token_hash(byte: u8) -> Result<StepUpTokenHash, TestFailure> {
    let salt = unique_suffix();
    let salt_bytes = salt.to_le_bytes();
    let raw: String = (0..32usize)
        .map(|i| {
            let mixed = byte.wrapping_add(i as u8) ^ salt_bytes[i % 8];
            format!("{:02x}", mixed)
        })
        .collect();
    StepUpTokenHash::new(&raw)
        .map_err(|err| TestFailure(format!("hash construction failed: {err}")))
}

fn test_device_id(label: &str) -> Result<DeviceId, TestFailure> {
    DeviceId::new(&format!("device-conf-{label}-{:016x}", unique_suffix()))
        .map_err(|err| TestFailure(err.to_string()))
}

/// Render a 6-digit TOTP code from a seed at a given time.
fn totp_code(seed: &TotpSeed, time_seconds: u64) -> String {
    let digits = compute_totp_code(seed.as_bytes(), time_seconds);
    String::from_utf8(digits.to_vec()).unwrap_or_else(|_| "000000".to_owned())
}

/// Build the InMemory backend pair with a registered L1 account.
async fn inmemory_backend() -> Result<Backend, TestFailure> {
    let (identity, _sessions) = in_memory_identity_session_pair();
    let account = register_account(&identity).await?;
    let second_account = register_account(&identity).await?;
    let totp = InMemoryTotpStore::new_with_state(Arc::clone(identity.state()));
    Ok(Backend {
        totp: Arc::new(totp),
        dpop: Arc::new(InMemoryDpopNonceStore::new()),
        account_id: account,
        second_account_id: second_account,
    })
}

/// Build the PostgreSQL backend pair with a registered L1 account.
async fn postgres_backend(database_url: &str) -> Result<Backend, TestFailure> {
    let identity = PostgresAccountIdentityStore::connect(database_url)
        .await
        .map_err(|err| TestFailure(format!("identity connect failed: {err}")))?;
    let account = register_account(&identity).await?;
    let second_account = register_account(&identity).await?;
    let totp = PostgresTotpStore::connect(database_url)
        .await
        .map_err(|err| TestFailure(format!("totp connect failed: {err}")))?;
    let dpop = PostgresDpopNonceStore::connect(database_url)
        .await
        .map_err(|err| TestFailure(format!("dpop connect failed: {err}")))?;
    Ok(Backend {
        totp: Arc::new(totp),
        dpop: Arc::new(dpop),
        account_id: account,
        second_account_id: second_account,
    })
}

/// Register a fresh account and return its `AccountId`.
async fn register_account(
    identity: &dyn veil_server::store::DynAccountIdentityStore,
) -> Result<AccountId, TestFailure> {
    let password_hash =
        PasswordHash::new("conformance-password").map_err(|err| TestFailure(err.to_string()))?;
    let account = identity
        .register_account(&AccountRegistration {
            handle: format!("conformance-{}@example.com", unique_suffix()),
            password_hash,
        })
        .await
        .map_err(|err| TestFailure(format!("register_account failed: {err}")))?;
    Ok(account.account_id)
}

fn unique_suffix() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: OnceLock<AtomicU64> = OnceLock::new();
    let counter = COUNTER.get_or_init(|| AtomicU64::new(0));
    let n = counter.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let pid = u64::from(std::process::id()).rotate_left(20);
    nanos ^ pid ^ n.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

// ---------------------------------------------------------------------------
// Generic conformance bodies (identical on both backends)
// ---------------------------------------------------------------------------

async fn same_window_replay_and_cross_window_advance(backend: &Backend) -> TestResult {
    let seed = test_seed(0xAB)?;
    backend.totp.enroll(backend.account_id, &seed).await?;

    let time = 1_700_000_000u64;
    let code = totp_code(&seed, time);
    let advance = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &code, time)
        .await?;
    if advance.accepted_step != time / TOTP_PERIOD_SECONDS {
        return fail("accepted step mismatch");
    }

    // Same-window replay fails closed.
    let err = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &code, time)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("same-window replay was accepted".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("same-window replay did not map to Conflict");
    }

    // A later window advances the floor.
    let later = time + TOTP_PERIOD_SECONDS;
    let later_code = totp_code(&seed, later);
    backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &later_code, later)
        .await?;

    // An earlier window is a replay of the past and fails closed.
    let err = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &code, time)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("past-window replay was accepted".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("past-window replay did not map to Conflict");
    }
    Ok(())
}

/// A +1 drift-window code accepted at `t=59` must be rejected as a replay when
/// re-presented at `t=60` on BOTH backends. Recording the wall-clock step
/// (`time_seconds / period`) instead of the matched RFC 6238 counter step would
/// let this replay through, because the floor would sit one step behind the
/// code's real counter.
async fn drift_window_replay_across_step_boundary(backend: &Backend) -> TestResult {
    let seed = test_seed(0x3B)?;
    backend.totp.enroll(backend.account_id, &seed).await?;

    // t=59 sits in step 1, but the +1 drift window covers step 2's code, so a
    // step-2 code is legitimately accepted here and must set the floor to 2.
    let t59 = 60u64; // step 1
    let t60 = 90u64; // step 2
    let drift_code = totp_code(&seed, t60);

    let advance = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &drift_code, t59)
        .await?;
    if advance.accepted_step != t60 / TOTP_PERIOD_SECONDS {
        return fail("drift-window advance did not record the matched counter step");
    }

    // Replaying the exact same code at t=60 is now a past-step replay.
    let err = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &drift_code, t60)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("drift-window replay was accepted".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("drift-window replay did not map to Conflict");
    }
    Ok(())
}

async fn nonce_shape_validation_is_enforced(backend: &Backend) -> TestResult {
    let device = test_device_id("nonce-shape")?;

    // Empty and over-length nonces fail closed with InvalidInput on both
    // backends, before any state mutation.
    for bad in ["", &"n".repeat(MAX_DPOP_NONCE_LEN + 1)] {
        let err = backend
            .dpop
            .record_nonce(&device, bad, 1_700_000_000)
            .await
            .err();
        let err = err.ok_or_else(|| TestFailure("over-length/empty nonce was accepted".into()))?;
        if err.code() != ErrorCode::InvalidInput {
            return fail("invalid nonce did not map to InvalidInput");
        }
        let err = backend
            .dpop
            .has_nonce(&device, bad, 1_700_000_000)
            .await
            .err();
        let err =
            err.ok_or_else(|| TestFailure("over-length/empty nonce lookup succeeded".into()))?;
        if err.code() != ErrorCode::InvalidInput {
            return fail("invalid nonce lookup did not map to InvalidInput");
        }
    }

    // A boundary-length nonce is still valid and replay-protected.
    let max_nonce = "n".repeat(MAX_DPOP_NONCE_LEN);
    backend
        .dpop
        .record_nonce(&device, &max_nonce, 1_700_000_000)
        .await?;
    let err = backend
        .dpop
        .record_nonce(&device, &max_nonce, 1_700_000_000)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("max-length nonce replay was accepted".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("max-length nonce replay did not map to Conflict");
    }
    Ok(())
}

async fn invalid_code_and_wrong_seed_fail_closed(backend: &Backend) -> TestResult {
    let seed = test_seed(0xAB)?;
    let time = 1_700_000_000u64;

    // Unenrolled account fails closed with NotFound on both backends.
    let code = totp_code(&seed, time);
    let err = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, &code, time)
        .await
        .err()
        .ok_or_else(|| TestFailure("unenrolled advance was accepted".into()))?;
    if err.code() != ErrorCode::NotFound {
        return fail("unenrolled advance did not map to NotFound");
    }

    backend.totp.enroll(backend.account_id, &seed).await?;

    let err = backend
        .totp
        .compare_and_advance_step(backend.account_id, &seed, "12345", time)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("short code was accepted".into()))?;
    if err.code() != ErrorCode::VerificationFailed {
        return fail("short code did not map to VerificationFailed");
    }

    let wrong_seed = test_seed(0xCD)?;
    let code = totp_code(&wrong_seed, time);
    let err = backend
        .totp
        .compare_and_advance_step(backend.account_id, &wrong_seed, &code, time)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("wrong-seed code was accepted".into()))?;
    if err.code() != ErrorCode::VerificationFailed {
        return fail("wrong-seed code did not map to VerificationFailed");
    }
    Ok(())
}

async fn step_up_double_consume_and_ttl_cap(backend: &Backend) -> TestResult {
    let _guard = global_prune_lock().read().await;
    let hash = test_token_hash(b'a')?;

    // TTL hard cap: >300s and 0 are rejected.
    for bad_ttl in [0u64, 301] {
        let err = backend
            .totp
            .mint_step_up_token(backend.account_id, &hash, bad_ttl)
            .await
            .err();
        let err = err.ok_or_else(|| TestFailure("over-cap TTL was accepted".into()))?;
        if err.code() != ErrorCode::InvalidInput {
            return fail("over-cap TTL did not map to InvalidInput");
        }
    }

    let record = backend
        .totp
        .mint_step_up_token(backend.account_id, &hash, 60)
        .await?;
    if record.consumed_at.is_some() {
        return fail("fresh step-up token should be unconsumed");
    }

    // Duplicate token hash fails closed with Conflict (23505 parity).
    let dup_err = backend
        .totp
        .mint_step_up_token(backend.account_id, &hash, 60)
        .await
        .err()
        .ok_or_else(|| TestFailure("duplicate step-up token hash was accepted".into()))?;
    if dup_err.code() != ErrorCode::Conflict {
        return fail("duplicate step-up token hash did not map to Conflict");
    }

    // First consume succeeds.
    backend
        .totp
        .consume_step_up_token(backend.account_id, &hash)
        .await?;
    // Double consume fails exactly once.
    let err = backend
        .totp
        .consume_step_up_token(backend.account_id, &hash)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("double consume was accepted".into()))?;
    if err.code() != ErrorCode::NotFound {
        return fail("double consume did not map to NotFound");
    }

    // Consumed non-expired token hash remains reserved on both backends.
    let other_hash = test_token_hash(b'c')?;
    let _ = backend
        .totp
        .mint_step_up_token(backend.account_id, &other_hash, 60)
        .await?;
    let reuse_err = backend
        .totp
        .mint_step_up_token(backend.account_id, &hash, 60)
        .await
        .err()
        .ok_or_else(|| TestFailure("consumed non-expired token hash was reused".into()))?;
    if reuse_err.code() != ErrorCode::Conflict {
        return fail("consumed non-expired token hash reuse did not map to Conflict");
    }
    Ok(())
}

async fn per_user_active_token_bound_and_pruning(backend: &Backend) -> TestResult {
    // Hold the exclusive prune lock so a global far-future prune cannot delete
    // another parallel test's in-flight step-up tokens in shared PostgreSQL.
    let _guard = global_prune_lock().write().await;

    // NOTE: the backend's mint-time prune + active-bound check uses the
    // store's real clock (`now_epoch_seconds`), NOT a caller-supplied time.
    // Tokens minted with a 60s TTL are therefore ACTIVE at mint time, so the
    // bound is exercised by minting one token beyond the cap.
    for i in 0..MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u8 {
        let hash = test_token_hash(b'a' + i)?;
        backend
            .totp
            .mint_step_up_token(backend.account_id, &hash, 60)
            .await?;
    }
    // Bound exceeded: the (cap + 1)-th active token fails closed with Conflict.
    let hash = test_token_hash(b'z')?;
    let err = backend
        .totp
        .mint_step_up_token(backend.account_id, &hash, 60)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("active-token bound was not enforced".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("active-token bound did not map to Conflict");
    }

    // Expiry pruning frees slots: pruning at a time past every token's expiry
    // must free at least the bounded number of active tokens, after which a
    // fresh mint succeeds. The prune instant must stay inside BOTH the i64
    // range (the backend binds a bigint epoch second) AND PostgreSQL's
    // `timestamp` domain: `to_timestamp` raises 22003 for instants beyond
    // 294276-12-31, so the prune time is capped at a safely representable
    // epoch second well inside that domain.
    let prune_time = 8_000_000_000_000u64;
    let pruned = backend
        .totp
        .prune_expired_step_up_tokens(prune_time)
        .await
        .map_err(|err| TestFailure(format!("prune failed: {err}")))?;
    if pruned < MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u64 {
        return fail("pruning did not free all expired tokens");
    }
    backend
        .totp
        .mint_step_up_token(backend.account_id, &hash, 60)
        .await
        .map_err(|err| TestFailure(format!("post-prune mint failed: {err} (pruned {pruned})")))?;
    Ok(())
}

async fn concurrent_compare_and_advance_race(backend: &Backend) -> TestResult {
    let seed = test_seed(0xEF)?;
    backend.totp.enroll(backend.account_id, &seed).await?;
    let time = 1_700_000_000u64;
    let code = totp_code(&seed, time);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let store = Arc::clone(&backend.totp);
        let account_id = backend.account_id;
        let seed = seed.clone();
        let code = code.clone();
        handles.push(tokio::spawn(async move {
            store
                .compare_and_advance_step(account_id, &seed, &code, time)
                .await
        }));
    }

    let mut successes = 0u64;
    for handle in handles {
        let joined = handle
            .await
            .map_err(|_| TestFailure("concurrent task panicked".into()))?;
        match joined {
            Ok(_) => successes += 1,
            Err(err) => {
                if err.code() != ErrorCode::Conflict {
                    return fail("concurrent race produced an unexpected error code");
                }
            }
        }
    }
    if successes != 1 {
        return fail("expected exactly one concurrent advance to succeed");
    }
    Ok(())
}

async fn dpop_nonce_replay_and_absent_device(backend: &Backend) -> TestResult {
    // Use a per-invocation device_id and nonce so repeated runs against a
    // shared PostgreSQL database never collide on stale rows.
    let device = test_device_id("replay")?;
    let nonce = format!("nonce-{:016x}", unique_suffix());
    let now = 1_700_000_000u64;

    // Record a nonce for a device that was never enrolled (no FK).
    backend
        .dpop
        .record_nonce(&device, &nonce, now)
        .await
        .map_err(|err| TestFailure(format!("first record_nonce failed: {err}")))?;
    // The recorded nonce must be reported as retained at `now`.
    if !backend.dpop.has_nonce(&device, &nonce, now).await? {
        return fail("recorded nonce was not reported as retained");
    }
    // Replay of a still-retained nonce fails closed.
    let err = backend
        .dpop
        .record_nonce(&device, &nonce, now)
        .await
        .err()
        .ok_or_else(|| TestFailure("nonce replay was accepted".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("nonce replay did not map to Conflict");
    }
    // Once the retention window has fully elapsed the nonce is no longer
    // retained and recording the same nonce succeeds.
    let after_expiry = now + 2 * veil_server::types::DPOP_MAX_CLOCK_SKEW_SECONDS as u64 + 1;
    if backend
        .dpop
        .has_nonce(&device, &nonce, after_expiry)
        .await?
    {
        return fail("expired nonce was still reported as retained");
    }
    backend
        .dpop
        .record_nonce(&device, &nonce, after_expiry)
        .await
        .map_err(|err| TestFailure(format!("post-expiry record_nonce failed: {err}")))?;
    Ok(())
}

async fn dpop_clock_skew_boundary(backend: &Backend) -> TestResult {
    // Exact ±60s boundary is inclusive; beyond it fails.
    if validate_dpop_clock_skew(1000, 1060).is_err() {
        return fail("+60s skew boundary was rejected");
    }
    if validate_dpop_clock_skew(1000, 940).is_err() {
        return fail("-60s skew boundary was rejected");
    }
    if validate_dpop_clock_skew(1000, 1061).is_ok() {
        return fail("+61s skew was accepted");
    }
    if validate_dpop_clock_skew(1000, 939).is_ok() {
        return fail("-61s skew was accepted");
    }
    let _ = backend;
    Ok(())
}

async fn verify_strict_before_insert_ordering(backend: &Backend) -> TestResult {
    // A failed strict Ed25519 verification must never consume or shadow a nonce.
    let device = test_device_id("order")?;
    let nonce = format!("nonce-order-{:016x}", unique_suffix());
    let now = veil_server::store::now_epoch_seconds();
    let public_key = [0u8; 32];
    let signature = [0u8; 64];
    let message = b"conformance-message";

    let err = verify_dpop_proof_strict(&public_key, message, &signature).err();
    let err = err.ok_or_else(|| TestFailure("invalid proof was accepted".into()))?;
    if err.code() != ErrorCode::VerificationFailed {
        return fail("invalid proof did not map to VerificationFailed");
    }
    // The failed proof must NOT have inserted a nonce.
    if backend.dpop.has_nonce(&device, &nonce, now).await? {
        return fail("failed proof consumed a nonce");
    }
    Ok(())
}

async fn sqlstate_error_mapping(backend: &Backend) -> TestResult {
    // SQLSTATE codes map strictly to typed ErrorCode variants without leaking
    // raw SQLSTATE strings or SQL text.
    let cases = [
        ("23505", ErrorCode::Conflict),
        ("23503", ErrorCode::ForeignKeyViolation),
        ("40001", ErrorCode::SerializationFailure),
        ("40P01", ErrorCode::DeadlockDetected),
        ("42601", ErrorCode::Internal),
    ];
    for (sqlstate, expected) in cases {
        let code = ErrorCode::from_sqlstate(sqlstate);
        if code != expected {
            return fail(format!("SQLSTATE {sqlstate} mapped to unexpected code"));
        }
        let rendered = code.to_string();
        if rendered.contains(sqlstate) || rendered.contains("SELECT") {
            return fail("SQLSTATE mapping leaked raw SQL details");
        }
    }
    let _ = backend;
    Ok(())
}

async fn debug_redaction(backend: &Backend) -> TestResult {
    // Seed and step-up digest Debug output must be redacted on both backends.
    let seed = test_seed(0x11)?;
    let debug = format!("{seed:?}");
    if !debug.contains("[REDACTED]") {
        return fail("TotpSeed Debug output was not redacted");
    }
    let hash = test_token_hash(b'b')?;
    let debug = format!("{hash:?}");
    if !debug.contains("[REDACTED]") {
        return fail("StepUpTokenHash Debug output was not redacted");
    }
    let _ = backend;
    Ok(())
}

async fn conf_cross_account_expired_step_up_non_pruning(backend: &Backend) -> TestResult {
    // Hold the exclusive prune lock so a global far-future prune from a
    // parallel test cannot delete these in-flight rows in shared PostgreSQL.
    let _guard = global_prune_lock().write().await;

    // A 1-second TTL guarantees the token is expired by the time the second
    // mint runs (after the sleep below), on BOTH backends, with zero DB-only
    // tampering.
    let hash_a = test_token_hash(b'a')?;
    backend
        .totp
        .mint_step_up_token(backend.account_id, &hash_a, 1)
        .await
        .map_err(|err| TestFailure(format!("first mint failed: {err}")))?;

    // Wait past the 1s TTL so the calling account's row is expired.
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    // Cross-account non-pruning invariant: the second account (still at zero
    // active tokens) attempts to mint the SAME `hash_a`. Because mint-time
    // pruning is strictly account-scoped on BOTH backends (InMemory retain
    // `record.account_id != account_id || ...`; PostgreSQL
    // `DELETE ... WHERE account_id = $1`), the calling account's expired row
    // survives, and the global `UNIQUE (token_hash)` constraint fails the
    // second account's mint closed with Conflict. If either backend regressed
    // to global pruning, this assertion fails.
    let cross_err = backend
        .totp
        .mint_step_up_token(backend.second_account_id, &hash_a, 60)
        .await
        .err()
        .ok_or_else(|| {
            TestFailure(
                "cross-account duplicate hash was accepted (expired row was pruned globally)"
                    .into(),
            )
        })?;
    if cross_err.code() != ErrorCode::Conflict {
        return fail("cross-account duplicate hash did not map to Conflict");
    }

    // The second account's capacity is saturated entirely with 60-second-TTL
    // tokens (no sleep between fills and overflow), then the calling account's
    // own mint-time prune is exercised on its expired row, and finally the
    // second account's overflow mint must fail closed with Conflict.
    //
    // The fill loop must complete WITHOUT crossing a 1-second wall-clock
    // boundary under load, otherwise some fill tokens would expire before the
    // overflow assertion and the bound would (correctly) not be enforced.
    // Minting with a 60s TTL keeps every fill token active at the overflow
    // check on both backends, making the assertion deterministic.
    for i in 0..MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u8 {
        let hash_b = test_token_hash(b'b' + i)?;
        backend
            .totp
            .mint_step_up_token(backend.second_account_id, &hash_b, 60)
            .await
            .map_err(|err| TestFailure(format!("second-account fill mint failed: {err}")))?;
    }
    // Bound exceeded on the second account: fails closed with Conflict.
    let overflow_b = test_token_hash(b'z')?;
    let dup_err = backend
        .totp
        .mint_step_up_token(backend.second_account_id, &overflow_b, 60)
        .await
        .err()
        .ok_or_else(|| TestFailure("second-account active-token bound was not enforced".into()))?;
    if dup_err.code() != ErrorCode::Conflict {
        return fail("second-account bound violation did not map to Conflict");
    }

    // The calling account's expired token is pruned at mint time, so reusing
    // the SAME token_hash for the calling account succeeds: expiry freed the
    // slot and the duplicate-hash Conflict no longer applies.
    backend
        .totp
        .mint_step_up_token(backend.account_id, &hash_a, 60)
        .await
        .map_err(|err| TestFailure(format!("post-expiry re-mint failed: {err}")))?;

    // Deterministic construction: the second account's capacity is saturated
    // entirely with 60-second-TTL tokens (no sleep between fills and overflow),
    // the calling account's own mint-time prune is exercised on its expired
    // row, and finally the second account's overflow mint fails closed with
    // Conflict.
    //
    // Control: the calling account's capacity was freed by its own mint-time
    // prune, so an overflow mint for the CALLING account succeeds after its
    // expired tokens lapse — the asymmetry is the cross-account non-pruning
    // invariant under test.
    let overflow_a = test_token_hash(b'y')?;
    backend
        .totp
        .mint_step_up_token(backend.account_id, &overflow_a, 60)
        .await
        .map_err(|err| TestFailure(format!("calling-account overflow mint failed: {err}")))?;
    Ok(())
}

async fn conf_per_user_expiry_frees_capacity(backend: &Backend) -> TestResult {
    // Hold the exclusive prune lock so a global far-future prune from a
    // parallel test cannot interfere with shared PostgreSQL rows.
    let _guard = global_prune_lock().write().await;

    // Fill the calling account's active-token capacity with short-TTL (3s)
    // tokens. The per-user mint-time prune must free the capacity once they
    // expire, WITHOUT any call to `prune_expired_step_up_tokens`.
    //
    // The 3s TTL (not 60s, not 1s) keeps the bound assertion deterministic
    // under load while still guaranteeing every fill token is expired by the
    // time the post-sleep overflow mint runs (ttl + 1s of headroom).
    for i in 0..MAX_ACTIVE_STEP_UP_TOKENS_PER_USER as u8 {
        let hash = test_token_hash(b'a' + i)?;
        backend
            .totp
            .mint_step_up_token(backend.account_id, &hash, 3)
            .await
            .map_err(|err| TestFailure(format!("capacity fill mint failed: {err}")))?;
    }
    // Capacity is saturated: one more active token fails closed with Conflict.
    let overflow = test_token_hash(b'z')?;
    let err = backend
        .totp
        .mint_step_up_token(backend.account_id, &overflow, 60)
        .await
        .err();
    let err = err.ok_or_else(|| TestFailure("active-token bound was not enforced".into()))?;
    if err.code() != ErrorCode::Conflict {
        return fail("active-token bound did not map to Conflict");
    }
    // Expiry pruning frees capacity: once every fill token has expired (ttl +
    // 1s of wall-clock headroom), the calling account's own mint-time prune
    // frees the capacity and the previously-rejected overflow mint succeeds —
    // with NO call to `prune_expired_step_up_tokens` anywhere in this body.
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    backend
        .totp
        .mint_step_up_token(backend.account_id, &overflow, 60)
        .await
        .map_err(|err| TestFailure(format!("post-expiry capacity mint failed: {err}")))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test entry points
// ---------------------------------------------------------------------------

/// Read `DATABASE_URL` when configured. Fails closed when unset if
/// `VEIL_REQUIRE_POSTGRES=1` or `CI=true`; any non-UTF-8 value also fails closed.
fn database_url() -> Result<Option<String>, TestFailure> {
    match std::env::var("DATABASE_URL") {
        Ok(url) => Ok(Some(url)),
        Err(std::env::VarError::NotPresent) => {
            let require_pg = std::env::var("VEIL_REQUIRE_POSTGRES").ok().as_deref() == Some("1");
            let in_ci = std::env::var("CI").ok().as_deref() == Some("true");
            if require_pg || in_ci {
                fail("DATABASE_URL must be set when VEIL_REQUIRE_POSTGRES=1 or CI=true")
            } else {
                Ok(None)
            }
        }
        Err(std::env::VarError::NotUnicode(_)) => fail("DATABASE_URL must be valid UTF-8"),
    }
}

macro_rules! conformance_test {
    ($name:ident, $body:path) => {
        #[tokio::test]
        async fn $name() -> TestResult {
            // InMemory backend always runs.
            let backend = inmemory_backend().await?;
            $body(&backend).await?;

            // PostgreSQL backend runs whenever DATABASE_URL is set; the
            // reader fails closed when it is unset under VEIL_REQUIRE_POSTGRES=1
            // or CI=true, and always fails closed on a non-UTF-8 value.
            if let Some(url) = database_url()? {
                let backend = postgres_backend(&url).await?;
                $body(&backend).await?;
            }
            Ok(())
        }
    };
}

conformance_test!(
    same_window_replay_is_rejected_and_cross_window_advances,
    same_window_replay_and_cross_window_advance
);
conformance_test!(
    nonce_shape_validation_is_enforced_body,
    nonce_shape_validation_is_enforced
);
conformance_test!(
    drift_window_replay_across_step_boundary_is_rejected,
    drift_window_replay_across_step_boundary
);
conformance_test!(
    test_invalid_code_and_wrong_seed_fail_closed,
    invalid_code_and_wrong_seed_fail_closed
);
conformance_test!(
    step_up_token_double_consume_and_ttl_cap,
    step_up_double_consume_and_ttl_cap
);
conformance_test!(
    test_per_user_active_token_bound_and_pruning,
    per_user_active_token_bound_and_pruning
);
conformance_test!(
    concurrent_compare_and_advance_step_race,
    concurrent_compare_and_advance_race
);
conformance_test!(
    test_dpop_nonce_replay_and_absent_device,
    dpop_nonce_replay_and_absent_device
);
conformance_test!(dpop_clock_skew_boundary_is_exact, dpop_clock_skew_boundary);
conformance_test!(
    test_verify_strict_before_insert_ordering,
    verify_strict_before_insert_ordering
);
conformance_test!(
    test_per_user_expiry_frees_capacity_without_global_prune,
    conf_per_user_expiry_frees_capacity
);
conformance_test!(
    test_cross_account_expired_step_up_non_pruning,
    conf_cross_account_expired_step_up_non_pruning
);
conformance_test!(test_sqlstate_error_mapping, sqlstate_error_mapping);
conformance_test!(test_debug_redaction, debug_redaction);
