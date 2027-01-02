#![forbid(unsafe_code)]

//! Issue #91 — IdentityStore dual-backend conformance suite.
//!
//! Enforces IDENTICAL behavior of the [`veil_server::store::IdentityStore`]
//! contract across the in-memory backend (always) and the PostgreSQL backend
//! (when `DATABASE_URL` is set) through the same generic test bodies — zero
//! `#[ignore]` carve-outs. Fails closed under `VEIL_REQUIRE_POSTGRES=1` or
//! `CI=true` when `DATABASE_URL` is unset.
//!
//! Covered invariants:
//! - TOFU first pin wins; identical re-pin is idempotent; conflicting re-pin
//!   of the same `(user_id, root_generation)` tuple is rejected with
//!   `CONFLICT` and never mutates the pinned key.
//! - `roster_seq` strict monotonicity across generations (no rollback, no
//!   duplicate replay).
//! - Forged / truncated / trailing-byte / malleable high-S / wrong-key /
//!   unexpected-`pq_signature` `DeviceRosterStatement` bytes are rejected with
//!   `VERIFICATION_FAILED` and leak zero store state.
//! - Unknown user lookups fail closed with `NOT_FOUND`.
//! - Weak (all-zero / low-order identity point) root keys are rejected with
//!   `INVALID_INPUT`.

use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use ed25519_dalek::SigningKey;
use veil_core::{DeviceId, UserId};
use veil_crypto::signing::{DeviceRecord, DeviceRosterStatement, DeviceStatus, SignedStatement};
use veil_server::error::ErrorCode;
use veil_server::store::DynIdentityStore;
use veil_server::{InMemoryIdentityStore, PostgresIdentityStore};

// ---------------------------------------------------------------------------
// Test harness helpers (zero unwrap/expect/panic)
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

impl From<veil_server::error::ServerError> for TestFailure {
    fn from(err: veil_server::error::ServerError) -> Self {
        TestFailure(format!("{err}"))
    }
}

type TestResult<T = ()> = Result<T, TestFailure>;

fn fail(msg: impl Into<String>) -> TestFailure {
    TestFailure(msg.into())
}

fn check(ok: bool, msg: impl Into<String>) -> TestResult {
    if ok {
        Ok(())
    } else {
        Err(fail(msg))
    }
}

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
    Box::leak(format!("h{epoch:013x}x{n:04x}").into_boxed_str())
}

fn unique_user_id() -> TestResult<UserId> {
    // The generated suffix is validated BEFORE wrapping it in a UserId so a
    // malformed generated id surfaces its real reason instead of the opaque
    // "invalid generated user id" sentinel.
    let suffix = unique_suffix();
    veil_core::validate("UserId", &format!("user-identity-{suffix}"))
        .map_err(|e| fail(format!("generated user id rejected: {e}")))?;
    UserId::new(&format!("user-identity-{suffix}")).map_err(|e| fail(format!("{e}")))
}

fn unique_device_id() -> TestResult<DeviceId> {
    // The generated suffix is validated BEFORE wrapping it in a DeviceId so a
    // malformed generated id surfaces its real reason instead of an opaque
    // failure.
    let suffix = unique_suffix();
    veil_core::validate("DeviceId", &format!("device-identity-{suffix}"))
        .map_err(|e| fail(format!("generated device id rejected: {e}")))?;
    DeviceId::new(&format!("device-identity-{suffix}")).map_err(|e| fail(format!("{e}")))
}

/// Deterministic zero-filled fixed array of any length (inferred from context).
fn zeros<const N: usize>() -> [u8; N] {
    [0u8; N]
}

fn signer_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn signer_pk(signer: &SigningKey) -> [u8; 32] {
    signer.verifying_key().to_bytes()
}

/// Build a canonical strictly-signed `DeviceRosterStatement` wire envelope for
/// `user` under `root_generation` with `roster_seq`, signed by `signer`.
fn signed_roster_bytes(
    signer: &SigningKey,
    user: &UserId,
    root_generation: u64,
    roster_seq: u64,
    device_count: usize,
) -> TestResult<Vec<u8>> {
    let devices = (0..device_count)
        .map(|i| {
            Ok(DeviceRecord {
                device_id: unique_device_id()?,
                x25519_pk: zeros(),
                ml_kem_ek: zeros(),
                ed25519_dpk: zeros(),
                status: if i % 2 == 0 {
                    DeviceStatus::Active
                } else {
                    DeviceStatus::Revoked
                },
            })
        })
        .collect::<TestResult<Vec<DeviceRecord>>>()?;
    let statement = DeviceRosterStatement {
        user_id: user.clone(),
        root_generation,
        roster_seq,
        devices,
    };
    SignedStatement::sign(signer, statement)
        .map_err(|_| fail("sign device roster statement"))?
        .encode()
        .map_err(|_| fail("encode signed device roster statement"))
}

/// Rebuild the encoded `DeviceRosterStatement` wire bytes with the Ed25519 `S`
/// scalar replaced by `S + L`, producing a *malleable* high-S signature that
/// still frame-decodes but must fail `verify_strict`.
fn malleable_high_s_roster_bytes(
    signer: &SigningKey,
    user: &UserId,
    root_generation: u64,
    roster_seq: u64,
) -> TestResult<Vec<u8>> {
    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xef,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let raw = signed_roster_bytes(signer, user, root_generation, roster_seq, 1)?;
    let mut signed: SignedStatement<DeviceRosterStatement> =
        SignedStatement::decode(&raw).map_err(|_| fail("decode before malleable"))?;
    let s_canonical: [u8; 32] = signed.signature.ed25519_signature[32..64]
        .try_into()
        .map_err(|_| fail("signature S slice length"))?;
    // S + L (little-endian): since S < L < 2^253, there is no 2^256 overflow.
    let mut s_malleable = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(s_canonical[i]) + u16::from(ORDER_L[i]) + carry;
        s_malleable[i] = sum as u8;
        carry = sum >> 8;
    }
    check(carry == 0, "S + L must not overflow 256 bits")?;
    check(
        s_malleable != s_canonical,
        "malleable reconstruction must change the S scalar bytes",
    )?;
    signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
    let out = signed
        .encode()
        .map_err(|_| fail("encode malleable device roster statement"))?;
    // Ensure wire framing still decodes cleanly so strict verification is what
    // rejects it.
    let _: SignedStatement<DeviceRosterStatement> =
        SignedStatement::decode(&out).map_err(|_| fail("malleable framing decode"))?;
    Ok(out)
}

/// Corrupt one byte of the Ed25519 signature payload in place (the final
/// signature byte, immediately before the trailing 1-byte `pq_flag`), leaving
/// the wire framing intact. Only strict Ed25519 verification can reject it.
fn forged_signature_roster_bytes(
    signer: &SigningKey,
    user: &UserId,
    root_generation: u64,
    roster_seq: u64,
) -> TestResult<Vec<u8>> {
    let raw = signed_roster_bytes(signer, user, root_generation, roster_seq, 1)?;
    let mut signed: SignedStatement<DeviceRosterStatement> =
        SignedStatement::decode(&raw).map_err(|_| fail("decode before forgery"))?;
    check(
        signed.signature.ed25519_signature.len() == 64,
        "Ed25519 signature must be 64 bytes before forgery",
    )?;
    let original = signed.signature.ed25519_signature[63];
    let corrupted_byte = if original == 0 { 1u8 } else { 0u8 };
    signed.signature.ed25519_signature[63] = corrupted_byte;
    let forged = signed
        .encode()
        .map_err(|_| fail("encode forged statement"))?;
    // Framing must still decode cleanly so we prove strict verification rejects.
    let _: SignedStatement<DeviceRosterStatement> =
        SignedStatement::decode(&forged).map_err(|_| fail("forged framing decode"))?;
    Ok(forged)
}

/// Replace the trailing `pq_flag = 0` byte with `1` + a length-prefixed PQ
/// payload to simulate an unexpected `pq_signature.is_some()` envelope under
/// `SignatureAlgorithm::Ed25519`.
fn unexpected_pq_roster_bytes(
    signer: &SigningKey,
    user: &UserId,
    root_generation: u64,
    roster_seq: u64,
) -> TestResult<Vec<u8>> {
    let raw = signed_roster_bytes(signer, user, root_generation, roster_seq, 1)?;
    check(
        raw.last() == Some(&0u8),
        "encoded Ed25519 statement must end with pq_flag = 0",
    )?;
    let mut with_pq = raw[..raw.len() - 1].to_vec();
    with_pq.push(1u8);
    with_pq.extend_from_slice(&4u32.to_be_bytes());
    with_pq.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    Ok(with_pq)
}

// ---------------------------------------------------------------------------
// Backend factories & dual-runner harness
// ---------------------------------------------------------------------------

/// Read `DATABASE_URL` when configured. Fails closed when unset if
/// `VEIL_REQUIRE_POSTGRES=1` or `CI=true`; any non-UTF-8 value also fails closed.
fn database_url() -> TestResult<Option<String>> {
    match std::env::var("DATABASE_URL") {
        Ok(url) => Ok(Some(url)),
        Err(std::env::VarError::NotPresent) => {
            let require_pg = std::env::var("VEIL_REQUIRE_POSTGRES").ok().as_deref() == Some("1");
            let in_ci = std::env::var("CI").ok().as_deref() == Some("true");
            if require_pg || in_ci {
                Err(fail(
                    "DATABASE_URL must be set when VEIL_REQUIRE_POSTGRES=1 or CI=true",
                ))
            } else {
                Ok(None)
            }
        }
        Err(std::env::VarError::NotUnicode(_)) => Err(fail("DATABASE_URL must be valid UTF-8")),
    }
}

/// Run one backend-neutral conformance body against the in-memory backend and,
/// when `DATABASE_URL` is set, the identical body against PostgreSQL 16.
fn run_dual(
    mem_body: impl Fn(InMemoryIdentityStore) -> Pin<Box<dyn Future<Output = TestResult> + Send>>,
    pg_body: impl Fn(PostgresIdentityStore) -> Pin<Box<dyn Future<Output = TestResult> + Send>>
        + Copy
        + Send
        + 'static,
) -> TestResult {
    let mem_store = InMemoryIdentityStore::new();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| fail("build tokio runtime"))?;
    rt.block_on(mem_body(mem_store))?;
    if let Some(url) = database_url()? {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| fail("build tokio runtime"))?;
        rt.block_on(async move {
            let store = PostgresIdentityStore::connect(&url).await?;
            pg_body(store).await
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Conformance bodies (identical for both backends)
// ---------------------------------------------------------------------------

/// TOFU first pin wins; identical re-pin is idempotent; the pinned key is
/// retrievable for the exact `(user_id, root_generation)` tuple.
async fn conf_tofu_first_pin_and_idempotent_repin(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let signer = signer_from_seed(0x31);
    let pk = signer_pk(&signer);

    let pinned = store
        .pin_identity_root(&user, 1, &pk)
        .await
        .map_err(|e| fail(format!("first pin failed: {e}")))?;
    check(pinned.root_pk == pk, "pinned root_pk mismatch")?;
    check(pinned.root_generation == 1, "pinned generation mismatch")?;
    check(pinned.user_id == user, "pinned user mismatch")?;

    // Identical re-pin is an idempotent no-op.
    let repinned = store
        .pin_identity_root(&user, 1, &pk)
        .await
        .map_err(|e| fail(format!("identical re-pin failed: {e}")))?;
    check(repinned.root_pk == pk, "re-pin changed the root_pk")?;

    // Retrieval returns the pinned key.
    let fetched = store
        .get_identity_root(&user, 1)
        .await
        .map_err(|e| fail(format!("get_identity_root failed: {e}")))?;
    check(fetched.root_pk == pk, "fetched root_pk mismatch")?;
    check(fetched.root_generation == 1, "fetched generation mismatch")?;
    Ok(())
}

/// A conflicting re-pin of the same `(user_id, root_generation)` tuple is
/// rejected with `CONFLICT` and never mutates the already-pinned key.
async fn conf_conflicting_pin_rejected(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let first = signer_from_seed(0x41);
    let second = signer_from_seed(0x42);
    let first_pk = signer_pk(&first);
    let second_pk = signer_pk(&second);

    store
        .pin_identity_root(&user, 1, &first_pk)
        .await
        .map_err(|e| fail(format!("first pin failed: {e}")))?;

    let err = store
        .pin_identity_root(&user, 1, &second_pk)
        .await
        .err()
        .ok_or_else(|| fail("conflicting re-pin must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        format!("conflicting re-pin must be CONFLICT, got {}", err.code()),
    )?;

    // Zero leakage: the original TOFU pin is still authoritative.
    let fetched = store
        .get_identity_root(&user, 1)
        .await
        .map_err(|e| fail(format!("get_identity_root failed: {e}")))?;
    check(
        fetched.root_pk == first_pk,
        "conflicting re-pin mutated the pinned root_pk",
    )?;
    Ok(())
}

/// Weak (all-zero / low-order identity point) root keys and invalid root
/// generations are rejected with `INVALID_INPUT` on every backend, before any
/// lock is acquired.
async fn conf_weak_root_and_bad_generation_rejected(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;

    // All-zero key is the low-order identity point: weak, must be rejected.
    let err = store
        .pin_identity_root(&user, 1, &zeros())
        .await
        .err()
        .ok_or_else(|| fail("all-zero root_pk must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        format!("all-zero root_pk must be INVALID_INPUT, got {}", err.code()),
    )?;

    // A signed roster bound to root_generation = 0 is rejected even when the
    // caller supplies the all-zero expected root key: generation 0 is reserved
    // for the "unpinned" state and can never anchor a real identity chain.
    let signer = signer_from_seed(0x45);
    let raw_gen_zero = signed_roster_bytes(&signer, &user, 0, 1, 1)?;
    let err = store
        .put_device_roster(&user, &raw_gen_zero, &signer_pk(&signer))
        .await
        .err()
        .ok_or_else(|| fail("roster with root_generation = 0 must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        format!(
            "roster with root_generation = 0 must be INVALID_INPUT, got {}",
            err.code()
        ),
    )?;
    // Zero leakage: the rejected roster left no state behind.
    let err = store
        .get_latest_device_roster(&user)
        .await
        .err()
        .ok_or_else(|| fail("rejected generation-0 roster must leak zero state"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!(
            "rejected generation-0 roster must leave the roster empty, got {}",
            err.code()
        ),
    )?;

    // root_generation < 1 is out of domain.
    let signer = signer_from_seed(0x43);
    let err = store
        .pin_identity_root(&user, 0, &signer_pk(&signer))
        .await
        .err()
        .ok_or_else(|| fail("root_generation = 0 must be rejected"))?;
    check(
        err.code() == ErrorCode::InvalidInput,
        format!(
            "root_generation = 0 must be INVALID_INPUT, got {}",
            err.code()
        ),
    )?;

    // Zero leakage: no root was pinned by any rejected attempt.
    let err = store
        .get_identity_root(&user, 1)
        .await
        .err()
        .ok_or_else(|| fail("unpinned user must be NOT_FOUND"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!("unpinned user must be NOT_FOUND, got {}", err.code()),
    )?;
    Ok(())
}

/// Unknown user lookups fail closed with `NOT_FOUND` on both backends.
async fn conf_unknown_user_fails_closed(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let err = store
        .get_identity_root(&user, 1)
        .await
        .err()
        .ok_or_else(|| fail("unknown user root lookup must be NOT_FOUND"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!("unknown user must be NOT_FOUND, got {}", err.code()),
    )?;

    let err = store
        .get_latest_device_roster(&user)
        .await
        .err()
        .ok_or_else(|| fail("unknown user roster lookup must be NOT_FOUND"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!("unknown user roster must be NOT_FOUND, got {}", err.code()),
    )?;
    Ok(())
}

/// `roster_seq` strict monotonicity: increasing sequences persist and are
/// readable; a duplicate replay and a rollback are rejected with `CONFLICT`;
/// the latest roster always reflects the highest stored sequence.
async fn conf_roster_seq_monotonicity(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let signer = signer_from_seed(0x51);
    let pk = signer_pk(&signer);
    store
        .pin_identity_root(&user, 1, &pk)
        .await
        .map_err(|e| fail(format!("pin root failed: {e}")))?;

    // Strictly increasing sequences persist in order.
    for seq in [1u64, 2, 5, 6] {
        let raw = signed_roster_bytes(&signer, &user, 1, seq, 2)?;
        let record = store
            .put_device_roster(&user, &raw, &pk)
            .await
            .map_err(|e| {
                fail(format!(
                    "put roster seq {seq} failed: {e} / user={} / raw_len={}",
                    user.as_str(),
                    raw.len()
                ))
            })?;
        check(record.roster_seq == seq, "persisted roster_seq mismatch")?;
        check(
            record.statement_raw_bytes == raw,
            "persisted statement bytes must be the exact verified wire bytes",
        )?;
    }

    // Duplicate replay of an existing sequence: CONFLICT, no mutation.
    let replay = signed_roster_bytes(&signer, &user, 1, 2, 2)?;
    let err = store
        .put_device_roster(&user, &replay, &pk)
        .await
        .err()
        .ok_or_else(|| fail("duplicate roster_seq replay must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        format!("duplicate replay must be CONFLICT, got {}", err.code()),
    )?;

    // Rollback to a lower sequence: CONFLICT, no mutation. The backend
    // contract resolves the pinned root for the statement's generation
    // (memory: keyed (user, generation) lookup; postgres:
    // `WHERE root_generation = $gen FOR UPDATE`), so the rollback statement's
    // generation must be pinned for the monotonicity check to apply — pin it
    // first, then prove the strictly-lower sequence is rejected.
    store
        .pin_identity_root(&user, 2, &pk)
        .await
        .map_err(|e| fail(format!("pin generation 2 failed: {e}")))?;
    let rollback = signed_roster_bytes(&signer, &user, 2, 3, 2)?;
    let err = store
        .put_device_roster(&user, &rollback, &pk)
        .await
        .err()
        .ok_or_else(|| fail("roster_seq rollback must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        format!("rollback must be CONFLICT, got {}", err.code()),
    )?;

    // Latest roster reflects the highest stored sequence (6).
    let latest = store
        .get_latest_device_roster(&user)
        .await
        .map_err(|e| fail(format!("get_latest_device_roster failed: {e}")))?;
    check(latest.roster_seq == 6, "latest roster_seq must be 6")?;
    check(
        latest.root_generation == 1,
        "latest root_generation mismatch",
    )?;
    Ok(())
}

/// Forged, truncated, trailing-byte, malleable high-S, wrong-key, and
/// unexpected-`pq_signature` `DeviceRosterStatement` bytes are rejected with
/// `VERIFICATION_FAILED` and leak zero store state.
async fn conf_bad_statement_rejection_matrix(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let signer = signer_from_seed(0x61);
    let pk = signer_pk(&signer);
    store
        .pin_identity_root(&user, 1, &pk)
        .await
        .map_err(|e| fail(format!("pin root failed: {e}")))?;

    let good = signed_roster_bytes(&signer, &user, 1, 1, 1)?;
    let forged = forged_signature_roster_bytes(&signer, &user, 1, 1)?;
    let malleable = malleable_high_s_roster_bytes(&signer, &user, 1, 1)?;
    let wrong_key = signed_roster_bytes(&signer_from_seed(0x62), &user, 1, 1, 1)?;
    let pq_slot = unexpected_pq_roster_bytes(&signer, &user, 1, 1)?;
    let truncated = good[..good.len() - 1].to_vec();
    let mut trailing = good.clone();
    trailing.push(0x00);

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("forged signature", forged),
        ("malleable high-S signature", malleable),
        ("wrong signing key", wrong_key),
        ("unexpected pq_signature slot", pq_slot),
        ("truncated bytes", truncated),
        ("trailing bytes", trailing),
    ];
    for (name, bytes) in cases {
        let err = store
            .put_device_roster(&user, &bytes, &pk)
            .await
            .err()
            .ok_or_else(|| fail(format!("{name} statement must be rejected")))?;
        check(
            err.code() == ErrorCode::VerificationFailed,
            format!(
                "{name} statement must be VERIFICATION_FAILED, got {}",
                err.code()
            ),
        )?;
    }

    // Zero leakage: no rejected statement mutated store state.
    let err = store
        .get_latest_device_roster(&user)
        .await
        .err()
        .ok_or_else(|| fail("rejected statements must leak zero roster state"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!(
            "rejected statements must leave the roster empty, got {}",
            err.code()
        ),
    )?;
    Ok(())
}

/// A statement bound to a root generation other than the one pinned for the
/// user is rejected fail-closed: the backend contract resolves the pinned root
/// for the statement's generation, and an unpinned generation yields
/// `NOT_FOUND` (a roster can only extend the pinned root chain).
async fn conf_root_generation_mismatch_rejected(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let signer = signer_from_seed(0x71);
    let pk = signer_pk(&signer);
    store
        .pin_identity_root(&user, 1, &pk)
        .await
        .map_err(|e| fail(format!("pin root failed: {e}")))?;

    // Statement bound to a DIFFERENT root generation: rejected fail-closed.
    // Both backends resolve the pinned root for the statement's generation
    // (memory: keyed lookup of (user, statement.root_generation); postgres:
    // `WHERE root_generation = $gen FOR UPDATE`), so a generation that was
    // never pinned surfaces as NOT_FOUND on BOTH backends (exact parity);
    // when the generation IS pinned but the caller-supplied expected key does
    // not bind to it, the backend rejects with CONFLICT. Either way the
    // statement is rejected fail-closed and the store state is never mutated.
    let mismatched = signed_roster_bytes(&signer, &user, 2, 1, 1)?;
    let err = store
        .put_device_roster(&user, &mismatched, &pk)
        .await
        .err()
        .ok_or_else(|| fail("root-generation mismatch must be rejected"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!(
            "unpinned root generation must be NOT_FOUND on both backends, got {}",
            err.code()
        ),
    )?;

    // Zero leakage: no roster was persisted.
    let err = store
        .get_latest_device_roster(&user)
        .await
        .err()
        .ok_or_else(|| fail("mismatched statement must leak zero roster state"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!(
            "mismatched statement must leave the roster empty, got {}",
            err.code()
        ),
    )?;
    Ok(())
}

/// Identity binding: a `DeviceRosterStatement` whose signed transcript names
/// user A can never be appended to user B's roster chain. Both backends reject
/// the cross-user write fail-closed, and the rendered error text leaks NO key
/// material, NO raw statement bytes, and NO user identifier.
async fn conf_cross_user_statement_rejected(store: &dyn DynIdentityStore) -> TestResult {
    let user_a = unique_user_id()?;
    let user_b = unique_user_id()?;
    let signer = signer_from_seed(0x81);
    let pk = signer_pk(&signer);
    store
        .pin_identity_root(&user_a, 1, &pk)
        .await
        .map_err(|e| fail(format!("pin root A failed: {e}")))?;
    store
        .pin_identity_root(&user_b, 1, &pk)
        .await
        .map_err(|e| fail(format!("pin root B failed: {e}")))?;

    // Statement signed for user A, posted under user B's storage key.
    let statement_signed_for_a = signed_roster_bytes(&signer, &user_a, 1, 1, 1)?;
    let err = store
        .put_device_roster(&user_b, &statement_signed_for_a, &pk)
        .await
        .err()
        .ok_or_else(|| fail("cross-user statement must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        format!("cross-user statement must be CONFLICT, got {}", err.code()),
    )?;

    // Error-rendering leakage: the rendered error text must contain NONE of the
    // signer key material, NONE of the raw statement bytes, and NONE of the
    // user identifiers.
    let rendered = format!("{err}");
    let pk_hex = hex::encode(pk);
    check(
        !rendered.contains(&pk_hex),
        "rejection error must never render the signer key material",
    )?;
    check(
        !rendered.contains(user_a.as_str()) && !rendered.contains(user_b.as_str()),
        "rejection error must never render user identifiers",
    )?;
    // Raw statement bytes must not appear in the rendered error (checked as a
    // hex substring, the only shape a byte-sequence leak could take in a
    // string-rendered error).
    let raw_hex = hex::encode(&statement_signed_for_a);
    check(
        !rendered.contains(&raw_hex),
        "rejection error must never render raw statement bytes",
    )?;

    // Zero leakage: user B's roster chain is untouched.
    let err = store
        .get_latest_device_roster(&user_b)
        .await
        .err()
        .ok_or_else(|| fail("cross-user write must leak zero roster state"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!(
            "cross-user write must leave user B's roster empty, got {}",
            err.code()
        ),
    )?;
    Ok(())
}

/// No plaintext/key/filename leakage in error renderings: every rejection
/// error produced by the store contract renders ONLY its stable typed error
/// code — never key material, raw statement bytes, or user identifiers —
/// identically on both backends.
async fn conf_error_rendering_leaks_no_secrets(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let signer = signer_from_seed(0x91);
    let pk = signer_pk(&signer);
    store
        .pin_identity_root(&user, 1, &pk)
        .await
        .map_err(|e| fail(format!("pin root failed: {e}")))?;

    let forged = forged_signature_roster_bytes(&signer, &user, 1, 1)?;
    let wrong_key = signed_roster_bytes(&signer_from_seed(0x92), &user, 1, 1, 1)?;
    let malleable = malleable_high_s_roster_bytes(&signer, &user, 1, 1)?;
    let other_user = unique_user_id()?;
    let other_pk = signer_pk(&signer_from_seed(0x93));

    let cases: Vec<(&str, veil_server::error::ServerError)> = vec![
        (
            "forged signature",
            store
                .put_device_roster(&user, &forged, &pk)
                .await
                .err()
                .ok_or_else(|| fail("forged statement must be rejected"))?,
        ),
        (
            "wrong signing key",
            store
                .put_device_roster(&user, &wrong_key, &pk)
                .await
                .err()
                .ok_or_else(|| fail("wrong-key statement must be rejected"))?,
        ),
        (
            "malleable high-S signature",
            store
                .put_device_roster(&user, &malleable, &pk)
                .await
                .err()
                .ok_or_else(|| fail("malleable statement must be rejected"))?,
        ),
        (
            "conflicting root pin",
            store
                .pin_identity_root(&user, 1, &other_pk)
                .await
                .err()
                .ok_or_else(|| fail("conflicting re-pin must be rejected"))?,
        ),
    ];
    let pk_hex = hex::encode(pk);
    let other_pk_hex = hex::encode(other_pk);
    for (name, err) in cases {
        let rendered = format!("{err}");
        check(
            !rendered.contains(&pk_hex) && !rendered.contains(&other_pk_hex),
            format!("{name} rejection error must never render key material"),
        )?;
        check(
            !rendered.contains(user.as_str()) && !rendered.contains(other_user.as_str()),
            format!("{name} rejection error must never render user identifiers"),
        )?;
        check(
            !rendered.contains("SELECT")
                && !rendered.contains("INSERT")
                && !rendered.contains("postgres://"),
            format!("{name} rejection error must never render SQL text"),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Test entry points (dual-backend, zero #[ignore])
// ---------------------------------------------------------------------------

#[test]
fn conf_tofu_first_pin_and_idempotent_repin_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_tofu_first_pin_and_idempotent_repin(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_tofu_first_pin_and_idempotent_repin(&store).await })
        },
    )
}

#[test]
fn conf_conflicting_pin_rejected_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_conflicting_pin_rejected(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_conflicting_pin_rejected(&store).await })
        },
    )
}

#[test]
fn conf_weak_root_and_bad_generation_rejected_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_weak_root_and_bad_generation_rejected(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_weak_root_and_bad_generation_rejected(&store).await })
        },
    )
}

#[test]
fn conf_unknown_user_fails_closed_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_unknown_user_fails_closed(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_unknown_user_fails_closed(&store).await })
        },
    )
}

#[test]
fn conf_roster_seq_monotonicity_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_roster_seq_monotonicity(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_roster_seq_monotonicity(&store).await })
        },
    )
}

#[test]
fn conf_bad_statement_rejection_matrix_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_bad_statement_rejection_matrix(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_bad_statement_rejection_matrix(&store).await })
        },
    )
}

#[test]
fn conf_root_generation_mismatch_rejected_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_root_generation_mismatch_rejected(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_root_generation_mismatch_rejected(&store).await })
        },
    )
}

#[test]
fn conf_cross_user_statement_rejected_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_cross_user_statement_rejected(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_cross_user_statement_rejected(&store).await })
        },
    )
}

/// Root-pk pinning parity: when (user, generation) IS pinned but the
/// caller-supplied `expected_root_pk` does not bind to the pinned root, both
/// backends reject with `CONFLICT` and mutate zero state.
async fn conf_wrong_expected_root_pk_conflict(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let signer_a = signer_from_seed(0xA1);
    let signer_b = signer_from_seed(0xA2);
    let pk_a = signer_pk(&signer_a);
    let pk_b = signer_pk(&signer_b);
    store
        .pin_identity_root(&user, 1, &pk_a)
        .await
        .map_err(|e| fail(format!("pin root failed: {e}")))?;

    // Valid statement signed by an UNPINNED key (pk_b), bound to the pinned
    // generation 1: the caller supplies pk_b as expected_root_pk, but the
    // pinned root for (user, 1) is pk_a, so both backends must reject with
    // CONFLICT — the in-memory backend must not silently accept an unpinned
    // key.
    let raw_b = signed_roster_bytes(&signer_b, &user, 1, 1, 1)?;
    let err = store
        .put_device_roster(&user, &raw_b, &pk_b)
        .await
        .err()
        .ok_or_else(|| fail("wrong expected root_pk must be rejected"))?;
    check(
        err.code() == ErrorCode::Conflict,
        format!(
            "wrong expected root_pk must be CONFLICT on both backends, got {}",
            err.code()
        ),
    )?;

    // Zero mutation: no roster was persisted.
    let err = store
        .get_latest_device_roster(&user)
        .await
        .err()
        .ok_or_else(|| fail("rejected roster must leak zero state"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!(
            "rejected roster must leave the roster empty, got {}",
            err.code()
        ),
    )?;
    Ok(())
}

#[test]
fn conf_wrong_expected_root_pk_conflict_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_wrong_expected_root_pk_conflict(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_wrong_expected_root_pk_conflict(&store).await })
        },
    )
}

#[test]
fn conf_error_rendering_leaks_no_secrets_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_error_rendering_leaks_no_secrets(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_error_rendering_leaks_no_secrets(&store).await })
        },
    )
}

/// `get_latest_identity_root` parity: unknown user fails closed with
/// `NOT_FOUND`; generation 1 returns gen-1 root; pinning generation 2 advances
/// the latest root returned on both backends identically.
async fn conf_get_latest_identity_root_parity(store: &dyn DynIdentityStore) -> TestResult {
    let user = unique_user_id()?;
    let err = store
        .get_latest_identity_root(&user)
        .await
        .err()
        .ok_or_else(|| fail("unpinned user must return NOT_FOUND"))?;
    check(
        err.code() == ErrorCode::NotFound,
        format!("expected NOT_FOUND, got {}", err.code()),
    )?;

    let signer1 = signer_from_seed(0xB1);
    let pk1 = signer_pk(&signer1);
    store.pin_identity_root(&user, 1, &pk1).await?;
    let latest1 = store.get_latest_identity_root(&user).await?;
    check(
        latest1.root_generation == 1 && latest1.root_pk == pk1,
        "latest root after gen 1 pin must be gen 1",
    )?;

    let signer2 = signer_from_seed(0xB2);
    let pk2 = signer_pk(&signer2);
    store.pin_identity_root(&user, 2, &pk2).await?;
    let latest2 = store.get_latest_identity_root(&user).await?;
    check(
        latest2.root_generation == 2 && latest2.root_pk == pk2,
        "latest root after gen 2 pin must advance to gen 2",
    )?;
    Ok(())
}

#[test]
fn conf_get_latest_identity_root_parity_entry() -> TestResult {
    run_dual(
        |store: InMemoryIdentityStore| {
            Box::pin(async move { conf_get_latest_identity_root_parity(&store).await })
        },
        |store: PostgresIdentityStore| {
            Box::pin(async move { conf_get_latest_identity_root_parity(&store).await })
        },
    )
}
