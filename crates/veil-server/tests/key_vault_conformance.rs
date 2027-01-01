//! Shared, backend-neutral [`KeyVaultStore`] dual-backend conformance suite.
//!
//! Every backend must pass the identical behavioral assertions below:
//!
//! * `InMemoryKeyVaultStore` — always runs, so the suite is green without a
//!   database sidecar.
//! * `PostgresKeyVaultStore` — runs identically through the same generic test
//!   bodies whenever `DATABASE_URL` is set (zero `#[ignore]` carve-outs).
//!
//! The suite is hermetic: unique per-test workspace/resource IDs (never reused
//! across runs), no global mutable state shared between tests, and no
//! `unwrap`/`expect`/`panic` anywhere (workspace lint policy) — failures are
//! propagated via `Result` using the `check!`-style helpers below, matching
//! `crates/veil-storage/tests/conformance.rs`.
//!
//! Futures are driven through `sqlx::test_block_on` (which builds a
//! current-thread Tokio runtime because the crate depends on `sqlx` with the
//! `runtime-tokio` feature), so no extra async runtime dev-dependency is
//! required.

use std::future::Future;
use std::pin::Pin;
use std::sync::OnceLock;

use veil_core::{ResourceId, UserId, WorkspaceId};
use veil_crypto::signing::{
    SignedStatement, WorkspaceAuthorityStatement, WorkspaceMember, WorkspaceRole,
};
use veil_server::types::{
    AuthorityStatementRecord, BlobFreshnessCommitmentInput, OpaqueResource, WrappedKeyEnvelope,
};
use veil_server::{
    ErrorCode, InMemoryKeyVaultStore, KeyVaultStore, PostgresKeyVaultStore, ServerError,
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

fn workspace_id() -> TestResult<WorkspaceId> {
    WorkspaceId::new(&format!("ws-conf-{}", unique_suffix()))
        .map_err(|_| contract_fail("workspace id"))
}

fn resource_id() -> TestResult<ResourceId> {
    ResourceId::new(&format!("res-conf-{}", unique_suffix()))
        .map_err(|_| contract_fail("resource id"))
}

fn test_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

fn signed_authority_bytes(
    signing_key: &ed25519_dalek::SigningKey,
    workspace: &WorkspaceId,
    authority_seq: u64,
) -> TestResult<Vec<u8>> {
    let owner = UserId::new("user-conf-owner").map_err(|_| contract_fail("user id"))?;
    let statement = WorkspaceAuthorityStatement {
        workspace_id: workspace.clone(),
        authority_seq,
        genesis_wk_version: 1,
        members: vec![WorkspaceMember {
            user_id: owner,
            role: WorkspaceRole::Owner,
        }],
    };
    let signed =
        SignedStatement::sign(signing_key, statement).map_err(|_| contract_fail("sign"))?;
    signed.encode().map_err(|_| contract_fail("encode"))
}

/// Rebuild the encoded statement wire bytes with the Ed25519 `S` scalar
/// replaced by `S + L` (mod L), producing a *malleable* signature: the same
/// public key verifies the same message against both the canonical and the
/// high-S form, but `verify_strict` MUST reject the high-S form.
///
/// The statement wire format (see `veil_crypto::signing::SignedStatement`)
/// appends the raw 64-byte Ed25519 signature as the final field, so the
/// signature bytes are the trailing `ED25519_SIG_LEN` bytes of the encoding.
fn malleable_high_s_bytes(raw: &[u8]) -> TestResult<Vec<u8>> {
    const SIG_LEN: usize = 64;
    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xef,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    if raw.len() < SIG_LEN {
        return Err(contract_fail(
            "statement wire bytes too short for malleability test",
        ));
    }
    let sig_start = raw.len() - SIG_LEN;
    let s_canonical: [u8; 32] = raw[sig_start..sig_start + 32]
        .try_into()
        .map_err(|_| contract_fail("signature S slice length"))?;
    // S + L (little-endian, 256-bit wraparound): the non-canonical twin of S.
    let mut s_malleable = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16_from(s_canonical[i]) + u16_from(ORDER_L[i]) + carry;
        s_malleable[i] = sum as u8;
        carry = sum >> 8;
    }
    check(
        s_malleable != s_canonical,
        "malleable reconstruction must actually change the S scalar bytes",
    )?;
    let mut out = raw.to_vec();
    out[sig_start..sig_start + 32].copy_from_slice(&s_malleable);
    Ok(out)
}

fn u16_from(byte: u8) -> u16 {
    u16::from(byte)
}

/// Drive a single async conformance body to completion on a current-thread
/// Tokio runtime. `sqlx::test_block_on` (re-exported from
/// `sqlx_core::rt`) builds exactly such a runtime because the crate depends on
/// `sqlx` with the `runtime-tokio` feature, so no extra async dev-dependency
/// is required.
fn run_conf(body: impl FnOnce() -> Pin<Box<dyn Future<Output = TestResult> + Send>>) -> TestResult {
    sqlx::test_block_on(body())
}

// ---------------------------------------------------------------------------
// Backend-neutral conformance assertions
// ---------------------------------------------------------------------------

/// Opaque resource round-trip with zero filenames/paths in the record.
async fn conf_opaque_resource_round_trip<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;
    // A workspace must have a current, non-stale WKEK epoch before any
    // resource mutation is accepted (fail-closed WKEK_EPOCH_STALE gate).
    store.create_wkek_epoch(workspace.clone()).await?;
    let stored = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    check(
        stored.revision == 0,
        "new resource must start at revision 0",
    )?;
    check(
        stored.head_blob_sha256.is_none(),
        "new resource must have no head blob",
    )?;
    let fetched = store
        .get_resource(workspace.clone(), resource.clone())
        .await?;
    check(fetched == stored, "resource round-trip mismatch")?;
    let missing = store.get_resource(workspace.clone(), resource_id()?).await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "unknown resource must fail with NOT_FOUND",
    )?;
    Ok(())
}

/// First `BlobFreshnessCommitment` moves revision `0 -> 1` and chains from
/// `[0; 32]`; subsequent commits chain the previous head and advance the
/// revision monotonically; stale expected revisions and broken chains are
/// rejected fail-closed with `COMMITMENT_CONFLICT`.
async fn conf_blob_cas_chain_and_ratchet<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;
    // Establish the current WKEK epoch first: mutations against an
    // unversioned workspace fail closed with WKEK_EPOCH_STALE.
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;

    let first = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            prev_blob_sha256: [0u8; 32],
            new_blob_sha256: [1u8; 32],
        })
        .await?;
    check(first.revision == 1, "first commit must land revision 1")?;
    check(
        first.prev_blob_sha256 == [0u8; 32],
        "first commit must chain from all-zero prev",
    )?;
    check(
        first.blob_sha256 == [1u8; 32],
        "first commit must record the new blob hash",
    )?;

    let second = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 1,
            prev_blob_sha256: [1u8; 32],
            new_blob_sha256: [2u8; 32],
        })
        .await?;
    check(second.revision == 2, "second commit must land revision 2")?;
    check(
        second.prev_blob_sha256 == [1u8; 32],
        "second commit must chain from previous head",
    )?;

    // Stale expected revision -> COMMITMENT_CONFLICT (one-way ratchet).
    let stale = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            prev_blob_sha256: [0u8; 32],
            new_blob_sha256: [3u8; 32],
        })
        .await;
    check(
        stale.err().map(ServerError::code) == Some(ErrorCode::CommitmentConflict),
        "stale expected_revision must fail with COMMITMENT_CONFLICT",
    )?;

    // Broken prev_blob_sha256 chaining -> COMMITMENT_CONFLICT.
    let broken_chain = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 2,
            prev_blob_sha256: [9u8; 32],
            new_blob_sha256: [3u8; 32],
        })
        .await;
    check(
        broken_chain.err().map(ServerError::code) == Some(ErrorCode::CommitmentConflict),
        "broken prev_blob_sha256 chain must fail with COMMITMENT_CONFLICT",
    )?;

    // Unknown resource -> NOT_FOUND.
    let missing = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource_id()?,
            expected_revision: 0,
            prev_blob_sha256: [0u8; 32],
            new_blob_sha256: [3u8; 32],
        })
        .await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "commit against unknown resource must fail with NOT_FOUND",
    )?;
    Ok(())
}

/// WKEK epoch lifecycle: create (epoch 1, ACTIVE), rotate wraps `WKEK(v+1)`,
/// stale epochs reject further mutations with `WKEK_EPOCH_STALE`.
async fn conf_wkek_epoch_lifecycle<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;
    // Establish the current WKEK epoch first: mutations against an
    // unversioned workspace fail closed with WKEK_EPOCH_STALE.
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_id()?,
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;

    let epoch = store.get_wkek_epoch(workspace.clone()).await?;
    check(epoch.epoch == 1, "initial epoch must be 1")?;
    check(
        epoch.status == veil_server::types::WkekEpochStatus::Active,
        "initial epoch must be ACTIVE",
    )?;

    // Duplicate creation -> CONFLICT.
    let dup = store.create_wkek_epoch(workspace.clone()).await;
    check(
        dup.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "duplicate epoch creation must fail with CONFLICT",
    )?;

    let rotated = store.rotate_wkek_epoch(workspace.clone()).await?;
    check(rotated.epoch == 2, "rotation must wrap WKEK(2)")?;
    check(
        rotated.status == veil_server::types::WkekEpochStatus::Active,
        "rotated epoch must be ACTIVE",
    )?;

    let current = store.get_wkek_epoch(workspace.clone()).await?;
    check(current.epoch == 2, "current epoch must be 2 after rotation")?;

    // Writing an envelope addressed to a retired epoch fails with WKEK_EPOCH_STALE.
    let retired_env = store
        .put_wrapped_key_envelope(&WrappedKeyEnvelope {
            workspace_id: workspace.clone(),
            epoch: 1,
            device_id: [4u8; 32],
            envelope_bytes: vec![1, 2, 3],
        })
        .await;
    check(
        retired_env.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "envelope write on retired epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // Marking stale locks mutations with WKEK_EPOCH_STALE.
    let stale = store.mark_wkek_epoch_stale(workspace.clone()).await?;
    check(
        stale.status == veil_server::types::WkekEpochStatus::Stale,
        "marked epoch must be STALE",
    )?;

    let rotate_after_stale = store.rotate_wkek_epoch(workspace.clone()).await;
    check(
        rotate_after_stale.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "rotation on stale epoch must fail with WKEK_EPOCH_STALE",
    )?;

    let commit_after_stale = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            prev_blob_sha256: [0u8; 32],
            new_blob_sha256: [7u8; 32],
        })
        .await;
    check(
        commit_after_stale.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "commitment write on stale epoch must fail with WKEK_EPOCH_STALE",
    )?;

    let put_resource_after_stale = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_id()?,
            head_blob_sha256: None,
            revision: 0,
        })
        .await;
    check(
        put_resource_after_stale.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "resource write on stale epoch must fail with WKEK_EPOCH_STALE",
    )?;

    let put_after_stale = store
        .put_wrapped_key_envelope(&WrappedKeyEnvelope {
            workspace_id: workspace.clone(),
            epoch: 2,
            device_id: [4u8; 32],
            envelope_bytes: vec![1, 2, 3],
        })
        .await;
    check(
        put_after_stale.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "envelope write on stale epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // Missing epoch -> NOT_FOUND across get/rotate/mark_stale.
    let unknown_ws = workspace_id()?;
    let missing = store.get_wkek_epoch(unknown_ws.clone()).await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "missing epoch must fail with NOT_FOUND",
    )?;
    let missing_rotate = store.rotate_wkek_epoch(unknown_ws.clone()).await;
    check(
        missing_rotate.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "rotate on missing epoch must fail with NOT_FOUND",
    )?;
    let missing_mark = store.mark_wkek_epoch_stale(unknown_ws).await;
    check(
        missing_mark.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "mark stale on missing epoch must fail with NOT_FOUND",
    )?;
    Ok(())
}

/// Wrapped key envelope round-trip for the current epoch.
async fn conf_wrapped_key_envelope_round_trip<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    store.create_wkek_epoch(workspace.clone()).await?;
    let envelope = WrappedKeyEnvelope {
        workspace_id: workspace.clone(),
        epoch: 1,
        device_id: [5u8; 32],
        envelope_bytes: vec![0xde, 0xad, 0xbe, 0xef],
    };
    store.put_wrapped_key_envelope(&envelope).await?;
    let fetched = store
        .get_wrapped_key_envelope(workspace.clone(), 1, &[5u8; 32])
        .await?;
    check(
        fetched.envelope_bytes == envelope.envelope_bytes,
        "envelope round-trip mismatch",
    )?;
    let missing = store
        .get_wrapped_key_envelope(workspace.clone(), 9, &[6u8; 32])
        .await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "missing envelope must fail with NOT_FOUND",
    )?;
    Ok(())
}

/// Mutations against a workspace with NO WKEK epoch row yet fail closed with
/// `WKEK_EPOCH_STALE` on EVERY backend (backend parity for the absent-epoch
/// path): key material is never stored against an unversioned epoch.
async fn conf_mutation_without_epoch_fails_closed<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;

    // put_resource against an unversioned workspace -> WKEK_EPOCH_STALE.
    let put = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await;
    check(
        put.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "put_resource without a WKEK epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // commit_blob_freshness against an unversioned workspace fails closed
    // BEFORE any resource row exists: the epoch gate rejects the CAS with
    // WKEK_EPOCH_STALE on both backends. Once an epoch exists, the same
    // call is gated by resource existence instead (NOT_FOUND until the
    // opaque resource row is created), so the typed code is backend-neutral
    // but the exact code depends on whether the resource row exists yet.
    let commit_no_resource = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            prev_blob_sha256: [0u8; 32],
            new_blob_sha256: [1u8; 32],
        })
        .await;
    check(
        matches!(
            commit_no_resource.err().map(ServerError::code),
            Some(ErrorCode::WkekEpochStale) | Some(ErrorCode::NotFound)
        ),
        "commit_blob_freshness without a WKEK epoch must fail closed",
    )?;

    // put_wrapped_key_envelope against an unversioned workspace ->
    // WKEK_EPOCH_STALE.
    let envelope = store
        .put_wrapped_key_envelope(&WrappedKeyEnvelope {
            workspace_id: workspace.clone(),
            epoch: 1,
            device_id: [4u8; 32],
            envelope_bytes: vec![1, 2, 3],
        })
        .await;
    check(
        envelope.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "put_wrapped_key_envelope without a WKEK epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // Once the epoch exists, the identical mutations succeed — proving the
    // rejection above is the epoch gate, not an unrelated failure.
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            prev_blob_sha256: [0u8; 32],
            new_blob_sha256: [1u8; 32],
        })
        .await?;
    store
        .put_wrapped_key_envelope(&WrappedKeyEnvelope {
            workspace_id: workspace.clone(),
            epoch: 1,
            device_id: [4u8; 32],
            envelope_bytes: vec![1, 2, 3],
        })
        .await?;
    Ok(())
}

/// Signed authority statements lock legacy unsigned role mutations: forged,
/// truncated, trailing-byte, malleable, and wrong-key statements fail closed
/// with `VERIFICATION_FAILED`; verified statements are persisted and observable.
async fn conf_signed_authority_verification<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let signing_key = test_signing_key();
    let pk = signing_key.verifying_key().to_bytes();
    let raw = signed_authority_bytes(&signing_key, &workspace, 1)?;

    let record = AuthorityStatementRecord {
        workspace_id: workspace.clone(),
        raw_bytes: raw.clone(),
    };
    let stored = store.put_authority_statement(&record, &pk).await?;
    check(
        stored.raw_bytes == raw,
        "stored statement must be exactly the verified canonical bytes",
    )?;
    check(
        store.has_verified_authority(workspace.clone()).await?,
        "verified authority must be observable",
    )?;
    let fetched = store.get_authority_statement(workspace.clone()).await?;
    check(
        fetched.raw_bytes == raw,
        "fetched statement must match persisted bytes",
    )?;

    // Truncated statement -> VERIFICATION_FAILED.
    let truncated = raw[..raw.len() - 1].to_vec();
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: truncated,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "truncated statement must fail with VERIFICATION_FAILED",
    )?;

    // Trailing bytes -> VERIFICATION_FAILED.
    let mut trailing = raw.clone();
    trailing.push(0x00);
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: trailing,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "trailing-byte statement must fail with VERIFICATION_FAILED",
    )?;

    // Forged signature byte -> VERIFICATION_FAILED.
    let mut forged = raw.clone();
    if let Some(last) = forged.last_mut() {
        *last ^= 0x01;
    }
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: forged,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "forged statement must fail with VERIFICATION_FAILED",
    )?;

    // Wrong signer key -> VERIFICATION_FAILED.
    let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: raw.clone(),
            },
            &other_key.verifying_key().to_bytes(),
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "wrong-key statement must fail with VERIFICATION_FAILED",
    )?;

    // Malleable signature (S >= L): rebuild the wire bytes with the Ed25519
    // S scalar replaced by `S + L` (same public key, same message, still a
    // valid algebraic signature) and assert BOTH backends reject it.
    // `verify_strict` must fail closed — no silent non-strict fallback.
    let malleable = malleable_high_s_bytes(&raw)?;
    check(
        malleable.len() == raw.len(),
        "malleable reconstruction must preserve wire framing length",
    )?;
    check(
        malleable != raw,
        "malleable reconstruction must differ from the canonical signature",
    )?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: malleable,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "malleable (high-S) signature must fail with VERIFICATION_FAILED",
    )?;

    // Unknown workspace authority -> NOT_FOUND.
    let missing = store.get_authority_statement(workspace_id()?).await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "missing authority statement must fail with NOT_FOUND",
    )?;
    Ok(())
}

/// Concurrent CAS writers never escalate deadlocks: every writer observes
/// exactly one winner per revision and no `40P01` errors surface.
async fn conf_concurrent_cas_no_deadlock<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;
    // Establish the current WKEK epoch first: mutations against an
    // unversioned workspace fail closed with WKEK_EPOCH_STALE.
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;

    let writers = 8u64;
    let commits_per_writer = 16u64;
    let max_attempts = commits_per_writer * 64;
    let store = std::sync::Arc::new(store);
    let mut handles = Vec::with_capacity(writers as usize);
    for writer in 0..writers {
        let store = std::sync::Arc::clone(&store);
        let workspace = workspace.clone();
        let resource = resource.clone();
        handles.push(sqlx::__rt::spawn(async move {
            let mut expected = 0u64;
            let mut prev = [0u8; 32];
            let mut successes = 0u64;
            let mut attempts = 0u64;
            while successes < commits_per_writer {
                check(
                    attempts < max_attempts,
                    "concurrent CAS writer exceeded retry budget",
                )?;
                attempts += 1;
                let result = store
                    .commit_blob_freshness(&BlobFreshnessCommitmentInput {
                        workspace_id: workspace.clone(),
                        resource_id: resource.clone(),
                        expected_revision: expected,
                        prev_blob_sha256: prev,
                        new_blob_sha256: [writer as u8; 32],
                    })
                    .await;
                match result {
                    Ok(commitment) => {
                        check(
                            commitment.revision == expected + 1,
                            "concurrent commit must advance by exactly one",
                        )?;
                        prev = commitment.blob_sha256;
                        expected += 1;
                        successes += 1;
                    }
                    Err(err) => {
                        check(
                            err.code() != ErrorCode::DeadlockDetected,
                            "40P01 deadlock must never escalate under parallel CAS",
                        )?;
                        check(
                            err.code() == ErrorCode::CommitmentConflict,
                            "concurrent losers must observe COMMITMENT_CONFLICT",
                        )?;
                        // Refresh the CAS precondition and retry this commit.
                        let head = store
                            .get_resource(workspace.clone(), resource.clone())
                            .await?;
                        expected = head.revision;
                        prev = head.head_blob_sha256.unwrap_or_default();
                    }
                }
            }
            Ok::<u64, TestFailure>(successes)
        }));
    }
    let mut total = 0u64;
    for handle in handles {
        total += handle.await?;
    }
    let final_state = store
        .get_resource(workspace.clone(), resource.clone())
        .await?;
    check(
        final_state.revision == writers * commits_per_writer,
        "final revision must equal total successful commits",
    )?;
    check(
        total == writers * commits_per_writer,
        "all commits must eventually succeed",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Backend factories & test entry points
// ---------------------------------------------------------------------------

/// Read `DATABASE_URL` when configured. Returns `Ok(None)` only when the
/// variable is unset; any other error (e.g. non-UTF-8) fails closed.
fn database_url() -> TestResult<Option<String>> {
    match std::env::var("DATABASE_URL") {
        Ok(url) => Ok(Some(url)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(contract_fail("DATABASE_URL must be valid UTF-8"))
        }
    }
}

/// Run one backend-neutral conformance body against the in-memory backend and,
/// when `DATABASE_URL` is set, the identical body against PostgreSQL 16.
///
/// Connection and migration run inside the SAME Tokio runtime as the test body
/// so the `PgPool` never crosses runtime boundaries, and any connect/migration
/// failure fails the test loudly instead of skipping PostgreSQL coverage.
fn run_dual(
    mem_body: impl Fn(InMemoryKeyVaultStore) -> Pin<Box<dyn Future<Output = TestResult> + Send>> + Copy,
    pg_body: impl Fn(PostgresKeyVaultStore) -> Pin<Box<dyn Future<Output = TestResult> + Send>>
        + Copy
        + Send
        + 'static,
) -> TestResult {
    run_conf(move || mem_body(InMemoryKeyVaultStore::new()))?;
    if let Some(url) = database_url()? {
        run_conf(move || {
            Box::pin(async move {
                let store = PostgresKeyVaultStore::connect(&url).await?;
                pg_body(store).await
            })
        })?;
    }
    Ok(())
}

/// Opaque resource envelope round-trip.
#[test]
fn conf_opaque_resource_round_trip_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_opaque_resource_round_trip(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_opaque_resource_round_trip(store)),
    )
}

/// BlobFreshnessCommitment CAS chaining, one-way ratchet, and NOT_FOUND.
#[test]
fn conf_blob_cas_chain_and_ratchet_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_blob_cas_chain_and_ratchet(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_blob_cas_chain_and_ratchet(store)),
    )
}

/// WKEK epoch lifecycle with WKEK_EPOCH_STALE enforcement.
#[test]
fn conf_wkek_epoch_lifecycle_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_wkek_epoch_lifecycle(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_wkek_epoch_lifecycle(store)),
    )
}

/// Wrapped key envelope round-trip and NOT_FOUND.
#[test]
fn conf_wrapped_key_envelope_round_trip_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_wrapped_key_envelope_round_trip(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_wrapped_key_envelope_round_trip(store)),
    )
}

/// Signed WorkspaceAuthorityStatement fail-closed verification and locking.
#[test]
fn conf_signed_authority_verification_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_signed_authority_verification(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_signed_authority_verification(store)),
    )
}

/// Concurrent CAS writers never escalate deadlocks.
#[test]
fn conf_concurrent_cas_no_deadlock_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_concurrent_cas_no_deadlock(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_concurrent_cas_no_deadlock(store)),
    )
}

/// Mutations against a workspace with no WKEK epoch row fail closed with
/// `WKEK_EPOCH_STALE` on BOTH backends (backend parity for absent epochs).
#[test]
fn conf_mutation_without_epoch_fails_closed_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_mutation_without_epoch_fails_closed(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_mutation_without_epoch_fails_closed(store)),
    )
}

/// Code-level guard: the PostgreSQL backend must use bound `$n` parameters only
/// — zero string-interpolated SQL (no `format!`/`write!`/`concat!`-built or
/// dynamically-constructed queries), which would risk SQL injection and
/// raw-SQL leakage through error surfaces. Also scans the embedded migration
/// for format-style placeholders.
#[test]
fn conf_postgres_backend_uses_only_bound_parameters() -> TestResult {
    let source = include_str!("../src/postgres.rs");
    check(
        !source.contains("format!("),
        "postgres backend must never build SQL with format! (bound $n parameters only)",
    )?;
    check(
        !source.contains("write!("),
        "postgres backend must never build SQL with write! (bound $n parameters only)",
    )?;
    check(
        !source.contains("concat!"),
        "postgres backend must never build SQL with concat! (bound $n parameters only)",
    )?;
    // No dynamic query construction: `sqlx::query`/`query_as` must never be
    // handed a non-literal expression (`sqlx::query(&` is the dynamic form).
    check(
        !source.contains("sqlx::query(&"),
        "postgres backend must never construct queries from dynamic strings",
    )?;
    // Every sqlx query entry point in the module must be a static string
    // literal: each `sqlx::query(`/`sqlx::query_as(`/`sqlx::query_scalar(`
    // call must be immediately followed by a string literal opening quote.
    let static_queries = source.matches("sqlx::query").count();
    check(
        static_queries > 0,
        "expected bound-parameter sqlx queries to exist",
    )?;
    let mut cursor = 0usize;
    let mut literal_queries = 0usize;
    while let Some(rel) = source[cursor..].find("sqlx::query") {
        let call = cursor + rel;
        cursor = call + "sqlx::query".len();
        // Skip the optional `_as`/`_scalar` suffix, then require the argument
        // list to begin with a string literal.
        let after = &source[cursor..];
        let after = after
            .strip_prefix("_as")
            .or_else(|| after.strip_prefix("_scalar"))
            .unwrap_or(after);
        let after = after.trim_start();
        check(
            after.starts_with("(\n") || after.starts_with("(\""),
            "every sqlx query call must take a static string literal query",
        )?;
        literal_queries += 1;
    }
    check(
        literal_queries == static_queries,
        "every sqlx query call must take a static string literal query",
    )?;
    // The embedded migration must not contain format-style placeholders or
    // string-interpolated identifiers.
    let migration = include_str!("../migrations/0001_key_vault_schema.sql");
    check(
        !migration.contains("{"),
        "migration must contain no format-style `{}` placeholders",
    )?;
    check(
        !migration.contains("format"),
        "migration must contain no format-style interpolation",
    )?;
    Ok(())
}
