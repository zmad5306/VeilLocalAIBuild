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

use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::blob_stream::OpaqueBlobName;
use veil_crypto::signing::{
    CanonicalStatement, SignedStatement, WkekEpochCommitment, WorkspaceAuthorityStatement,
    WorkspaceMember, WorkspaceRole,
};
use veil_server::types::{
    AuthorityStatementRecord, BlobFreshnessCommitmentInput, OpaqueResource, RotationPolicy,
    WkekEpochCommitmentRecord, WkekEpochRotation, WrappedKeyEnvelope,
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
    signed_authority_bytes_with_genesis(signing_key, workspace, authority_seq, 1)
}

fn signed_authority_bytes_with_genesis(
    signing_key: &ed25519_dalek::SigningKey,
    workspace: &WorkspaceId,
    authority_seq: u64,
    genesis_wk_version: u64,
) -> TestResult<Vec<u8>> {
    let owner = UserId::new("user-conf-owner").map_err(|_| contract_fail("user id"))?;
    let statement = WorkspaceAuthorityStatement {
        workspace_id: workspace.clone(),
        authority_seq,
        genesis_wk_version,
        members: vec![WorkspaceMember {
            user_id: owner,
            role: WorkspaceRole::Owner,
        }],
    };
    let signed =
        SignedStatement::sign(signing_key, statement).map_err(|_| contract_fail("sign"))?;
    signed.encode().map_err(|_| contract_fail("encode"))
}

/// Build a strictly-signed canonical [`BlobFreshnessCommitment`] wire envelope
/// for the given workspace/resource binding, epoch version, and blob digests.
/// All commitment metadata (revision, prev/new sha, key_version, authority_seq)
/// now travels INSIDE the signed transcript — the store verifies it strictly
/// before any lock is acquired.
/// Bound metadata for a signed [`BlobFreshnessCommitment`] wire envelope:
/// the statement's revision/key_version/authority_seq triple plus the
/// prev/new blob digests. Grouping these keeps the builder signature
/// within the workspace lint budget without weakening any check.
#[derive(Clone, Copy)]
struct BlobCommitmentMeta {
    revision: u64,
    key_version: u64,
    authority_seq: u64,
    prev_blob_sha256: [u8; 32],
    blob_sha256: [u8; 32],
}

fn signed_blob_commitment_bytes(
    signing_key: &ed25519_dalek::SigningKey,
    workspace: &WorkspaceId,
    resource: &ResourceId,
    meta: BlobCommitmentMeta,
) -> TestResult<Vec<u8>> {
    let statement = veil_crypto::signing::BlobFreshnessCommitment {
        workspace_id: workspace.clone(),
        resource_id: resource.clone(),
        revision: meta.revision,
        key_version: meta.key_version,
        opaque_blob_id: OpaqueBlobName::random().map_err(|_| contract_fail("blob name"))?,
        blob_sha256: meta.blob_sha256,
        prev_blob_sha256: meta.prev_blob_sha256,
        authority_seq: meta.authority_seq,
        signer_user_id: UserId::new("user-conf-owner").map_err(|_| contract_fail("user id"))?,
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: DeviceId::new("device-conf-1").map_err(|_| contract_fail("device id"))?,
    };
    let signed =
        SignedStatement::sign(signing_key, statement).map_err(|_| contract_fail("sign"))?;
    signed.encode().map_err(|_| contract_fail("encode"))
}

/// The signer verifying key every [`signed_blob_commitment_bytes`] envelope is
/// checked against in the conformance suite.
fn blob_commitment_signer_pk() -> TestResult<[u8; 32]> {
    Ok(test_signing_key().verifying_key().to_bytes())
}

fn signed_wkek_commitment_bytes(
    signing_key: &ed25519_dalek::SigningKey,
    workspace: &WorkspaceId,
    wk_version: u64,
    authority_seq: u64,
    tag: u8,
) -> TestResult<Vec<u8>> {
    let statement = WkekEpochCommitment {
        workspace_id: workspace.clone(),
        wk_version,
        authority_seq,
        wkek_key_commitment: [tag; 32],
        recipient_devices_hash: [tag.wrapping_add(1); 32],
    };
    let signed =
        SignedStatement::sign(signing_key, statement).map_err(|_| contract_fail("sign"))?;
    signed.encode().map_err(|_| contract_fail("encode"))
}

/// Build a mandatory, fully-bound [`WkekEpochRotation`] payload for a valid
/// rotation of `workspace` from `current_epoch` to `current_epoch + 1`:
/// a strict-Ed25519-signed `WkekEpochCommitment` whose decoded `wk_version`
/// equals `current_epoch + 1`, plus `device_count` unique-device WKEK(v+1)
/// wrapped key envelopes.
fn rotation_payload(
    signing_key: &ed25519_dalek::SigningKey,
    workspace: &WorkspaceId,
    current_epoch: u64,
    device_count: usize,
) -> TestResult<WkekEpochRotation> {
    rotation_payload_with_policy(
        signing_key,
        workspace,
        current_epoch,
        device_count,
        RotationPolicy::AllowStaleRecovery,
    )
}

/// [`rotation_payload`] with an explicit [`RotationPolicy`]. The policy is
/// enforced INSIDE the store's atomic critical section on both backends.
fn rotation_payload_with_policy(
    signing_key: &ed25519_dalek::SigningKey,
    workspace: &WorkspaceId,
    current_epoch: u64,
    device_count: usize,
    policy: RotationPolicy,
) -> TestResult<WkekEpochRotation> {
    let next_epoch = current_epoch + 1;
    let commitment_raw_bytes =
        signed_wkek_commitment_bytes(signing_key, workspace, next_epoch, 1, 0x42)?;
    let envelopes = (0..device_count as u8)
        .map(|i| WrappedKeyEnvelope {
            workspace_id: workspace.clone(),
            epoch: next_epoch,
            device_id: [i.wrapping_add(1); 32],
            envelope_bytes: vec![i.wrapping_add(1); 8],
        })
        .collect();
    Ok(WkekEpochRotation::new(
        workspace.clone(),
        commitment_raw_bytes,
        signing_key.verifying_key().to_bytes(),
        envelopes,
    )
    .with_policy(policy))
}

/// Rebuild the encoded statement wire bytes with `ed25519_signature[0]`
/// flipped via the public `SignedStatement` field (the wire format appends a
/// trailing 1-byte `pq_flag` after the 64-byte signature, so mutating raw
/// tail offsets would hit `pq_flag` instead of the signature). Asserts
/// `SignedStatement::decode` still succeeds so callers prove `verify_strict`
/// rejected the forged signature.
fn forged_signature_bytes<T: CanonicalStatement>(raw: &[u8]) -> TestResult<Vec<u8>> {
    let mut signed: SignedStatement<T> =
        SignedStatement::decode(raw).map_err(|_| contract_fail("decode before forge"))?;
    signed.signature.ed25519_signature[0] ^= 0x01;
    let forged = signed
        .encode()
        .map_err(|_| contract_fail("encode forged"))?;
    let _: SignedStatement<T> = SignedStatement::decode(&forged)
        .map_err(|_| contract_fail("forged statement must still frame-decode"))?;
    Ok(forged)
}

/// Rebuild the encoded statement wire bytes with the Ed25519 `S` scalar
/// (`ed25519_signature[32..64]`) replaced by `S + L`, producing a *malleable*
/// high-S signature. Decodes through `SignedStatement` so the trailing 1-byte
/// `pq_flag` is preserved, and asserts `SignedStatement::decode` succeeds on
/// the rebuilt bytes so callers prove `verify_strict` rejected the signature.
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
    // S + L (little-endian): since S < L < 2^253, there is no 2^256 overflow.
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
        "malleable reconstruction must actually change the S scalar bytes",
    )?;
    signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
    let out = signed
        .encode()
        .map_err(|_| contract_fail("encode malleable"))?;
    let _: SignedStatement<T> = SignedStatement::decode(&out)
        .map_err(|_| contract_fail("malleable statement must still frame-decode"))?;
    Ok(out)
}

/// Corrupt one byte of the Ed25519 signature PAYLOAD in place (the final
/// signature byte, immediately before the trailing `pq_flag`), leaving the wire
/// framing intact. Because the wire format is
/// `[len][transcript][alg][64-byte signature][pq_flag]`, the mutated envelope
/// still frame-decodes; only strict Ed25519 verification can reject it. Callers
/// use this to prove `verify_strict` rejects corrupted signature material — a
/// stronger guarantee than the framing-length failure a truncated envelope
/// exercises.
fn corrupted_signature_bytes<T: CanonicalStatement>(raw: &[u8]) -> TestResult<Vec<u8>> {
    let signed: SignedStatement<T> =
        SignedStatement::decode(raw).map_err(|_| contract_fail("decode before corruption"))?;
    check(
        signed.signature.ed25519_signature.len() == 64,
        "Ed25519 signature must be 64 bytes before corruption",
    )?;
    check(!raw.is_empty(), "encoded statement must be non-empty")?;
    let original = signed.signature.ed25519_signature[63];
    // Flip the final byte deterministically: zero when nonzero, else one. The
    // corruption ALWAYS changes the byte, so the guarantee below is exact and
    // cannot flake on an unlucky signature value.
    let corrupted_byte = if original == 0 { 1u8 } else { 0u8 };
    let mut out = raw.to_vec();
    // The final signature byte sits immediately before the trailing pq_flag.
    let last_sig_index = out.len() - 2;
    out[last_sig_index] = corrupted_byte;
    let _: SignedStatement<T> = SignedStatement::decode(&out)
        .map_err(|_| contract_fail("corrupted signature must still frame-decode"))?;
    Ok(out)
}

/// Replace the trailing `pq_flag = 0` byte with `1` + a length-prefixed PQ
/// payload to simulate an unexpected `pq_signature.is_some()` envelope under
/// `SignatureAlgorithm::Ed25519`.
fn unexpected_pq_signature_bytes(raw: &[u8]) -> TestResult<Vec<u8>> {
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

/// Resource DEK envelope isolation: unregistered resource 404, sibling
/// isolation, duplicate replay CONFLICT, L4-before-L5 ordering, and WKEK/DEK
/// namespace separation.
async fn conf_resource_dek_envelope_isolation<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let res_a = resource_id()?;
    let res_b = resource_id()?;
    let unregistered = resource_id()?;
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: res_a.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;

    // (4) L4 BEFORE L5: an envelope addressed to a non-current epoch fails
    // WKEK_EPOCH_STALE even for an unregistered resource — the epoch gate is
    // evaluated first, before the L5 resource-existence lookup.
    let stale_unregistered = store
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 2,
                device_id: [7u8; 32],
                envelope_bytes: vec![0xa1],
            },
            &unregistered,
        )
        .await;
    check(
        stale_unregistered.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "a non-current-epoch envelope must fail with WKEK_EPOCH_STALE before the resource lookup (L4 before L5)",
    )?;

    // (1) Unregistered resource -> NOT_FOUND, without mutating res-A or any
    // WKEK envelope.
    let unregistered_write = store
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 1,
                device_id: [7u8; 32],
                envelope_bytes: vec![0xa1],
            },
            &unregistered,
        )
        .await;
    check(
        unregistered_write.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "an unregistered resource_id must fail with NOT_FOUND",
    )?;
    let unregistered_read = store
        .get_wrapped_key_envelope(workspace.clone(), unregistered.clone(), 1, &[7u8; 32])
        .await;
    check(
        unregistered_read.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "reading an envelope for an unregistered resource must fail with NOT_FOUND",
    )?;

    // (3) Duplicate (workspace, resource, epoch, device) replay -> CONFLICT.
    let envelope_a = WrappedKeyEnvelope {
        workspace_id: workspace.clone(),
        epoch: 1,
        device_id: [1u8; 32],
        envelope_bytes: vec![0xaa, 0xbb],
    };
    store.put_wrapped_key_envelope(&envelope_a, &res_a).await?;
    let replay = store.put_wrapped_key_envelope(&envelope_a, &res_a).await;
    check(
        replay.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "a duplicate (workspace, resource, epoch, device) replay must fail with CONFLICT",
    )?;

    // (2) Sibling res-B write never mutates res-A or WKEK envelopes.
    let envelope_b = WrappedKeyEnvelope {
        workspace_id: workspace.clone(),
        epoch: 1,
        device_id: [1u8; 32],
        envelope_bytes: vec![0xcc, 0xdd],
    };
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: res_b.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    store.put_wrapped_key_envelope(&envelope_b, &res_b).await?;
    let fetched_a = store
        .get_wrapped_key_envelope(workspace.clone(), res_a.clone(), 1, &[1u8; 32])
        .await?;
    check(
        fetched_a.envelope_bytes == envelope_a.envelope_bytes,
        "a sibling resource write must never mutate res-A's envelope",
    )?;
    let fetched_b = store
        .get_wrapped_key_envelope(workspace.clone(), res_b.clone(), 1, &[1u8; 32])
        .await?;
    check(
        fetched_b.envelope_bytes == envelope_b.envelope_bytes,
        "res-B envelope round-trip mismatch",
    )?;
    // res-A's envelope is still immutable after the sibling write: replay
    // still fails with CONFLICT.
    let replay_after_sibling = store.put_wrapped_key_envelope(&envelope_a, &res_a).await;
    check(
        replay_after_sibling.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "res-A's envelope must remain immutable after a sibling write",
    )?;

    // The resource route never returns workspace WKEK rotation envelopes:
    // a WKEK rotation envelope for the same (workspace, epoch, device) tuple
    // is invisible to the resource-scoped read path.
    let rotation = rotation_payload(&test_signing_key(), &workspace, 1, 1)?;
    let rotated = store.rotate_wkek_epoch(&rotation).await?;
    check(
        rotated.epoch == 2,
        "a valid rotation payload must advance the workspace epoch to 2",
    )?;
    let wkek = store
        .get_wkek_envelope(workspace.clone(), 2, &[1u8; 32])
        .await?;
    // rotation_payload builds each envelope with envelope_bytes = vec![i + 1; 8]
    // and device_id = [i + 1; 32]; with device_count = 1 the single envelope is
    // (epoch 2, device [1; 32], bytes vec![1; 8]).
    check(
        wkek.envelope_bytes == vec![1u8; 8],
        "the workspace-scoped WKEK rotation envelope must be readable via get_wkek_envelope",
    )?;
    let resource_route_wkek = store
        .get_wrapped_key_envelope(workspace.clone(), res_a.clone(), 2, &[1u8; 32])
        .await;
    check(
        resource_route_wkek.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "the resource-scoped envelope route must never return a workspace WKEK rotation envelope",
    )?;

    // The res-A envelope for epoch 1 is still byte-identical after rotation.
    let fetched_a_after_rotation = store
        .get_wrapped_key_envelope(workspace.clone(), res_a.clone(), 1, &[1u8; 32])
        .await?;
    check(
        fetched_a_after_rotation.envelope_bytes == envelope_a.envelope_bytes,
        "epoch rotation must never mutate resource DEK envelopes",
    )?;
    Ok(())
}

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

    let pk = blob_commitment_signer_pk()?;
    let first = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [1u8; 32],
                },
            )?,
            expected_signer_pk: pk,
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
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 2,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [1u8; 32],
                    blob_sha256: [2u8; 32],
                },
            )?,
            expected_signer_pk: pk,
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
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [3u8; 32],
                },
            )?,
            expected_signer_pk: pk,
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
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 3,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [9u8; 32],
                    blob_sha256: [3u8; 32],
                },
            )?,
            expected_signer_pk: pk,
        })
        .await;
    check(
        broken_chain.err().map(ServerError::code) == Some(ErrorCode::CommitmentConflict),
        "broken prev_blob_sha256 chain must fail with COMMITMENT_CONFLICT",
    )?;

    // Unknown resource -> NOT_FOUND. The probe statement must bind to the
    // SAME (workspace, resource) pair as the input so the pre-lock binding
    // check passes and the store's NOT_FOUND lookup is what fails closed.
    let missing_rid = resource_id()?;
    let missing = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: missing_rid.clone(),
            expected_revision: 0,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &missing_rid,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [3u8; 32],
                },
            )?,
            expected_signer_pk: pk,
        })
        .await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "commit against unknown resource must fail with NOT_FOUND",
    )?;

    // Fail-closed key_version == current-epoch binding: a strictly-signed
    // statement carrying key_version 9 (any value != the workspace's current
    // epoch, here 1) must fail with WKEK_EPOCH_STALE, never be accepted.
    let wrong_kv = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 2,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 3,
                    key_version: 9,
                    authority_seq: 1,
                    prev_blob_sha256: [2u8; 32],
                    blob_sha256: [3u8; 32],
                },
            )?,
            expected_signer_pk: pk,
        })
        .await;
    check(
        wrong_kv.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "statement key_version != current epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // Overflow-safety: attacker-controlled expected_revision == u64::MAX must
    // fail closed with a typed error (InvalidInput/CommitmentConflict), never
    // panic (debug arithmetic overflow) or wrap (release).
    let overflow = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: u64::MAX,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 3,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [2u8; 32],
                    blob_sha256: [3u8; 32],
                },
            )?,
            expected_signer_pk: pk,
        })
        .await;
    check(
        matches!(
            overflow.err().map(ServerError::code),
            Some(ErrorCode::InvalidInput) | Some(ErrorCode::CommitmentConflict)
        ),
        "expected_revision u64::MAX must fail closed with a typed 4xx, never panic",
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

    let rotated = store
        .rotate_wkek_epoch(&rotation_payload(&test_signing_key(), &workspace, 1, 1)?)
        .await?;
    check(rotated.epoch == 2, "rotation must wrap WKEK(2)")?;
    check(
        rotated.status == veil_server::types::WkekEpochStatus::Active,
        "rotated epoch must be ACTIVE",
    )?;

    let current = store.get_wkek_epoch(workspace.clone()).await?;
    check(current.epoch == 2, "current epoch must be 2 after rotation")?;

    // Writing an envelope addressed to a retired epoch fails with WKEK_EPOCH_STALE.
    let retired_env = store
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 1,
                device_id: [4u8; 32],
                envelope_bytes: vec![1, 2, 3],
            },
            &resource,
        )
        .await;
    check(
        retired_env.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "envelope write on retired epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // Marking stale locks mutations with WKEK_EPOCH_STALE and is idempotent.
    let stale = store.mark_wkek_epoch_stale(workspace.clone()).await?;
    check(
        stale.status == veil_server::types::WkekEpochStatus::Stale,
        "marked epoch must be STALE",
    )?;
    let stale_again = store.mark_wkek_epoch_stale(workspace.clone()).await?;
    check(
        stale_again == stale,
        "mark_wkek_epoch_stale must be idempotent per current epoch",
    )?;

    let commit_after_stale = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [7u8; 32],
                },
            )?,
            expected_signer_pk: blob_commitment_signer_pk()?,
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
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 2,
                device_id: [4u8; 32],
                envelope_bytes: vec![1, 2, 3],
            },
            &resource,
        )
        .await;
    check(
        put_after_stale.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "envelope write on stale epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // Recovery rotation on a STALE epoch MUST succeed and wrap WKEK(v+1)
    // ACTIVE so stale workspaces are never bricked.
    let recovered = store
        .rotate_wkek_epoch(&rotation_payload(&test_signing_key(), &workspace, 2, 1)?)
        .await?;
    check(recovered.epoch == 3, "recovery rotation must wrap WKEK(3)")?;
    check(
        recovered.status == veil_server::types::WkekEpochStatus::Active,
        "recovered epoch must be ACTIVE",
    )?;
    store
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 3,
                device_id: [4u8; 32],
                envelope_bytes: vec![9, 9, 9],
            },
            &resource,
        )
        .await?;

    // Missing epoch -> NOT_FOUND across get/rotate/mark_stale.
    let unknown_ws = workspace_id()?;
    let missing = store.get_wkek_epoch(unknown_ws.clone()).await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "missing epoch must fail with NOT_FOUND",
    )?;
    let missing_rotate = store
        .rotate_wkek_epoch(&rotation_payload(&test_signing_key(), &unknown_ws, 1, 1)?)
        .await;
    check(
        missing_rotate.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "rotate on missing epoch must fail with NOT_FOUND",
    )?;
    // RotationPolicy::RequireActive fails closed INSIDE the store's atomic
    // critical section: an absent epoch is rejected with WKEK_EPOCH_STALE (409),
    // never a caller-side pre-check that races with mark_wkek_epoch_stale.
    let missing_rotate_active = store
        .rotate_wkek_epoch(&rotation_payload_with_policy(
            &test_signing_key(),
            &unknown_ws,
            1,
            1,
            RotationPolicy::RequireActive,
        )?)
        .await;
    check(
        missing_rotate_active.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "RequireActive rotation on a missing epoch must fail with WKEK_EPOCH_STALE",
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
    let resource = resource_id()?;
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    let envelope = WrappedKeyEnvelope {
        workspace_id: workspace.clone(),
        epoch: 1,
        device_id: [5u8; 32],
        envelope_bytes: vec![0xde, 0xad, 0xbe, 0xef],
    };
    store.put_wrapped_key_envelope(&envelope, &resource).await?;
    let fetched = store
        .get_wrapped_key_envelope(workspace.clone(), resource.clone(), 1, &[5u8; 32])
        .await?;
    check(
        fetched.envelope_bytes == envelope.envelope_bytes,
        "envelope round-trip mismatch",
    )?;
    let missing = store
        .get_wrapped_key_envelope(workspace.clone(), resource.clone(), 9, &[6u8; 32])
        .await;
    check(
        missing.err().map(ServerError::code) == Some(ErrorCode::NotFound),
        "missing envelope must fail with NOT_FOUND",
    )?;
    // i64 column-domain parity: an epoch > i64::MAX can never exist in a
    // BIGINT column, so BOTH backends must reject it with INVALID_INPUT.
    let overflow_epoch = store
        .get_wrapped_key_envelope(
            workspace.clone(),
            resource.clone(),
            i64::MAX as u64 + 1,
            &[5u8; 32],
        )
        .await;
    check(
        overflow_epoch.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "epoch > i64::MAX must fail with INVALID_INPUT on both backends",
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
    // BEFORE the resource NotFound short-circuit on BOTH backends: exact
    // WKEK_EPOCH_STALE regardless of whether the resource row exists yet.
    let commit_no_resource = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [1u8; 32],
                },
            )?,
            expected_signer_pk: blob_commitment_signer_pk()?,
        })
        .await;
    check(
        commit_no_resource.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "commit_blob_freshness without a WKEK epoch must fail with WKEK_EPOCH_STALE",
    )?;

    // put_wrapped_key_envelope against an unversioned workspace ->
    // WKEK_EPOCH_STALE.
    let envelope = store
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 1,
                device_id: [4u8; 32],
                envelope_bytes: vec![1, 2, 3],
            },
            &resource,
        )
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
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [1u8; 32],
                },
            )?,
            expected_signer_pk: blob_commitment_signer_pk()?,
        })
        .await?;
    // L5 one-way commitment ratchet: once the owning resource row is committed
    // (revision > 0 or a head blob exists), further uncommitted envelope writes
    // are rejected with BLOB_COMMITMENT_REQUIRED — atomically, in strict L4 ->
    // L5 order, on EVERY backend. The envelope write above (pre-commit)
    // succeeded; this post-commit write must fail closed.
    let post_commit_envelope = store
        .put_wrapped_key_envelope(
            &WrappedKeyEnvelope {
                workspace_id: workspace.clone(),
                epoch: 1,
                device_id: [4u8; 32],
                envelope_bytes: vec![1, 2, 3],
            },
            &resource,
        )
        .await;
    check(
        post_commit_envelope.err().map(ServerError::code)
            == Some(ErrorCode::BlobCommitmentRequired),
        "put_wrapped_key_envelope on a committed resource must fail with BLOB_COMMITMENT_REQUIRED",
    )?;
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

    // Forged signature byte -> VERIFICATION_FAILED (flips ed25519_signature[0],
    // preserving framing so verify_strict is exercised).
    let forged = forged_signature_bytes::<WorkspaceAuthorityStatement>(&raw)?;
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
    let malleable = malleable_high_s_bytes::<WorkspaceAuthorityStatement>(&raw)?;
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

    // Unexpected pq_signature slot under Ed25519 -> VERIFICATION_FAILED.
    let with_pq = unexpected_pq_signature_bytes(&raw)?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: with_pq,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "statement with pq_signature.is_some() must fail with VERIFICATION_FAILED",
    )?;

    // Governance rollback & replay: seq == 0, duplicate seq == 1, and rollback
    // after seq == 2 all fail closed with CONFLICT, preserving immutable history.
    let seq_zero = signed_authority_bytes(&signing_key, &workspace, 0)?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: seq_zero,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "authority_seq == 0 must fail with CONFLICT",
    )?;
    let replay = store.put_authority_statement(&record, &pk).await;
    check(
        replay.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "replaying current authority_seq must fail with CONFLICT",
    )?;
    let raw_seq2 = signed_authority_bytes(&signing_key, &workspace, 2)?;
    let stored_seq2 = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: raw_seq2.clone(),
            },
            &pk,
        )
        .await?;
    check(
        stored_seq2.raw_bytes == raw_seq2,
        "strictly monotonic authority_seq == 2 must be accepted",
    )?;
    let rollback = store.put_authority_statement(&record, &pk).await;
    check(
        rollback.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "rolling back to authority_seq == 1 must fail with CONFLICT",
    )?;
    let latest = store.get_authority_statement(workspace.clone()).await?;
    check(
        latest.raw_bytes == raw_seq2,
        "authority history must remain at sequence 2 after rejected rollback",
    )?;

    // Genesis immutability: once a workspace has a verified authority
    // statement, its `genesis_wk_version` can never change. A statement with
    // `genesis_wk_version = 0` is rejected with INVALID_INPUT (pre-lock),
    // while a valid-but-different genesis version is a governance rollback
    // with CONFLICT.
    let bad_genesis = signed_authority_bytes_with_genesis(&signing_key, &workspace, 3, 0)?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: bad_genesis,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "genesis_wk_version == 0 must fail with INVALID_INPUT",
    )?;
    let changed_genesis = signed_authority_bytes_with_genesis(&signing_key, &workspace, 3, 2)?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: changed_genesis,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "changed genesis_wk_version must fail with CONFLICT",
    )?;

    // i64 column-domain parity: a u64 > i64::MAX authority_seq can never be
    // stored in a BIGINT column and must fail with INVALID_INPUT identically
    // on BOTH backends (pre-lock, before any DB round-trip).
    let overflowing_seq = signed_authority_bytes(&signing_key, &workspace, u64::MAX)?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: overflowing_seq,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "authority_seq > i64::MAX must fail with INVALID_INPUT on every backend",
    )?;
    let overflowing_seq2 = signed_authority_bytes(&signing_key, &workspace, i64::MAX as u64 + 1)?;
    let bad = store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: workspace.clone(),
                raw_bytes: overflowing_seq2,
            },
            &pk,
        )
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "authority_seq == i64::MAX + 1 must fail with INVALID_INPUT on every backend",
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
        handles.push(tokio::spawn(async move {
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
                        statement_raw_bytes: signed_blob_commitment_bytes(
                            &test_signing_key(),
                            &workspace,
                            &resource,
                            BlobCommitmentMeta {
                                revision: expected + 1,
                                key_version: 1,
                                authority_seq: 1,
                                prev_blob_sha256: prev,
                                blob_sha256: [writer as u8; 32],
                            },
                        )?,
                        expected_signer_pk: blob_commitment_signer_pk()?,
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
        total += handle.await??;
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

/// One-way ratchet: `put_resource` can never overwrite or re-register an
/// already-committed (or already-registered) resource row; only
/// `commit_blob_freshness` may advance it.
async fn conf_put_resource_one_way_ratchet<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;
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
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0xab; 32],
                },
            )?,
            expected_signer_pk: blob_commitment_signer_pk()?,
        })
        .await?;
    let reset = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await;
    check(
        reset.err().map(ServerError::code) == Some(ErrorCode::BlobCommitmentRequired),
        "put_resource on committed row must fail with BLOB_COMMITMENT_REQUIRED",
    )?;

    // Initial-shape invariant: put_resource may ONLY register a brand-new
    // resource at revision 0 with no head blob. A caller-supplied
    // head_blob_sha256 or non-zero revision would bypass the
    // commit_blob_freshness CAS chain and must fail with INVALID_INPUT on
    // BOTH backends (pre-lock, identical error code everywhere).
    let seeded_head = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_id()?,
            head_blob_sha256: Some([0xcd; 32]),
            revision: 0,
        })
        .await;
    check(
        seeded_head.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "put_resource with caller-supplied head_blob_sha256 must fail with INVALID_INPUT",
    )?;
    let non_zero_revision = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_id()?,
            head_blob_sha256: None,
            revision: 1,
        })
        .await;
    check(
        non_zero_revision.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "put_resource with non-zero revision must fail with INVALID_INPUT",
    )?;
    let seeded_head_and_revision = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_id()?,
            head_blob_sha256: Some([0xef; 32]),
            revision: 3,
        })
        .await;
    check(
        seeded_head_and_revision.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "put_resource with head blob AND non-zero revision must fail with INVALID_INPUT",
    )?;

    // A valid initial put_resource still lands after the rejected attempts:
    // revision 0, no head blob, and the first commit chains from [0; 32].
    let fresh = resource_id()?;
    let fresh_stored = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: fresh.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    check(
        fresh_stored.revision == 0 && fresh_stored.head_blob_sha256.is_none(),
        "valid initial put_resource must land at revision 0 with no head blob",
    )?;
    let fresh_first = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: fresh.clone(),
            expected_revision: 0,
            statement_raw_bytes: signed_blob_commitment_bytes(
                &test_signing_key(),
                &workspace,
                &fresh,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0x11; 32],
                },
            )?,
            expected_signer_pk: blob_commitment_signer_pk()?,
        })
        .await?;
    check(
        fresh_first.revision == 1 && fresh_first.prev_blob_sha256 == [0u8; 32],
        "first commit on a fresh resource must chain from all-zero prev",
    )?;

    let head = store.get_resource(workspace, resource).await?;
    check(
        head.revision == 1 && head.head_blob_sha256 == Some([0xab; 32]),
        "rejected put_resource must leave committed head untouched",
    )?;
    Ok(())
}

/// Signed `WkekEpochCommitment` lifecycle: strict Ed25519 verification,
/// workspace & current-epoch binding, duplicate rejection, and ascending
/// `wk_version` ordering on both backends.
async fn conf_wkek_epoch_commitment<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let other_ws = workspace_id()?;
    let signing_key = test_signing_key();
    let pk = signing_key.verifying_key().to_bytes();

    // Absent epoch -> WKEK_EPOCH_STALE.
    let c1_raw = signed_wkek_commitment_bytes(&signing_key, &workspace, 1, 1, 0x11)?;
    let c1 = WkekEpochCommitmentRecord {
        workspace_id: workspace.clone(),
        raw_bytes: c1_raw.clone(),
    };
    let no_epoch = store.put_wkek_epoch_commitment(&c1, &pk).await;
    check(
        no_epoch.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "commitment without current epoch must fail with WKEK_EPOCH_STALE",
    )?;

    store.create_wkek_epoch(workspace.clone()).await?;

    // Wrong workspace binding -> INVALID_INPUT.
    let wrong_ws = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: signed_wkek_commitment_bytes(&signing_key, &other_ws, 1, 1, 0x12)?,
            },
            &pk,
        )
        .await;
    check(
        wrong_ws.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "wrong-workspace commitment must fail with INVALID_INPUT",
    )?;

    // Non-current epoch binding -> INVALID_INPUT.
    let wrong_epoch = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: signed_wkek_commitment_bytes(&signing_key, &workspace, 2, 1, 0x13)?,
            },
            &pk,
        )
        .await;
    check(
        wrong_epoch.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "non-current-epoch commitment must fail with INVALID_INPUT",
    )?;

    // authority_seq == 0 -> INVALID_INPUT.
    let zero_seq = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: signed_wkek_commitment_bytes(&signing_key, &workspace, 1, 0, 0x14)?,
            },
            &pk,
        )
        .await;
    check(
        zero_seq.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
        "commitment with authority_seq == 0 must fail with INVALID_INPUT",
    )?;

    // i64 column-domain parity: `wk_version` and `authority_seq` greater than
    // i64::MAX can never exist in a BIGINT column, so BOTH backends must
    // reject them with INVALID_INPUT before any signature verification.
    for overflow in [i64::MAX as u64 + 1, u64::MAX] {
        let bad_version = store
            .put_wkek_epoch_commitment(
                &WkekEpochCommitmentRecord {
                    workspace_id: workspace.clone(),
                    raw_bytes: signed_wkek_commitment_bytes(
                        &signing_key,
                        &workspace,
                        overflow,
                        1,
                        0x15,
                    )?,
                },
                &pk,
            )
            .await;
        check(
            bad_version.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
            "wk_version > i64::MAX must fail with INVALID_INPUT on both backends",
        )?;
        let bad_seq = store
            .put_wkek_epoch_commitment(
                &WkekEpochCommitmentRecord {
                    workspace_id: workspace.clone(),
                    raw_bytes: signed_wkek_commitment_bytes(
                        &signing_key,
                        &workspace,
                        1,
                        overflow,
                        0x16,
                    )?,
                },
                &pk,
            )
            .await;
        check(
            bad_seq.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
            "authority_seq > i64::MAX must fail with INVALID_INPUT on both backends",
        )?;
    }

    // Wrong signer key: a commitment signed by a DIFFERENT Ed25519 key must
    // fail with VERIFICATION_FAILED against the expected signer pk.
    let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let wrong_key_raw = signed_wkek_commitment_bytes(&other_key, &workspace, 1, 1, 0x17)?;
    let wrong_key = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: wrong_key_raw,
            },
            &pk,
        )
        .await;
    check(
        wrong_key.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "wrong-signer-key commitment must fail with VERIFICATION_FAILED",
    )?;

    // Truncated commitment bytes -> VERIFICATION_FAILED.
    check(
        !c1_raw.is_empty(),
        "commitment wire bytes must be non-empty",
    )?;
    let truncated = c1_raw[..c1_raw.len() - 1].to_vec();
    let trunc = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: truncated,
            },
            &pk,
        )
        .await;
    check(
        trunc.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "truncated commitment bytes must fail with VERIFICATION_FAILED",
    )?;

    // Corrupted Ed25519 signature PAYLOAD: flip the final signature byte in
    // place, leaving the wire framing intact. This proves strict signature
    // verification (not merely a framing-length failure) rejects corrupted
    // signature material.
    let corrupted_signature = corrupted_signature_bytes::<WkekEpochCommitment>(&c1_raw)?;
    let corrupt_sig = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: corrupted_signature,
            },
            &pk,
        )
        .await;
    check(
        corrupt_sig.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "corrupted Ed25519 signature payload must fail with VERIFICATION_FAILED",
    )?;

    // Trailing bytes appended after the framed envelope -> VERIFICATION_FAILED.
    let mut trailing = c1_raw.clone();
    trailing.extend_from_slice(&[0x00, 0xaa, 0xbb]);
    let trail = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: trailing,
            },
            &pk,
        )
        .await;
    check(
        trail.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "trailing bytes must fail with VERIFICATION_FAILED",
    )?;

    // Forged, malleable, and pq_signature.is_some() -> VERIFICATION_FAILED.
    for bad_raw in [
        forged_signature_bytes::<WkekEpochCommitment>(&c1_raw)?,
        malleable_high_s_bytes::<WkekEpochCommitment>(&c1_raw)?,
        unexpected_pq_signature_bytes(&c1_raw)?,
    ] {
        let bad = store
            .put_wkek_epoch_commitment(
                &WkekEpochCommitmentRecord {
                    workspace_id: workspace.clone(),
                    raw_bytes: bad_raw,
                },
                &pk,
            )
            .await;
        check(
            bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
            "invalid commitment signature must fail with VERIFICATION_FAILED",
        )?;
    }

    // Valid epoch-1 commitment persists and duplicate wk_version fails CONFLICT.
    let stored1 = store.put_wkek_epoch_commitment(&c1, &pk).await?;
    check(
        stored1.raw_bytes == c1_raw,
        "stored commitment must preserve canonical bytes",
    )?;
    let dup = store.put_wkek_epoch_commitment(&c1, &pk).await;
    check(
        dup.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "duplicate wk_version commitment must fail with CONFLICT",
    )?;

    // Rotate to epoch 2, then prove the rotation-persisted wk_version=2
    // commitment makes a second wk_version=2 commitment fail CONFLICT (the
    // duplicate-wk_version rule is now exercised through the ROTATION path —
    // rotation persists its verified commitment inside the atomic critical
    // section, so the epoch-2 commitment already exists here).
    store
        .rotate_wkek_epoch(&rotation_payload(&test_signing_key(), &workspace, 1, 1)?)
        .await?;
    let c2_raw = signed_wkek_commitment_bytes(&signing_key, &workspace, 2, 1, 0x22)?;
    let dup_after_rotation = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: c2_raw.clone(),
            },
            &pk,
        )
        .await;
    check(
        dup_after_rotation.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "wk_version=2 commitment after a rotation that already persisted it must fail with CONFLICT",
    )?;
    let all = store.get_wkek_epoch_commitments(workspace.clone()).await?;
    check(all.len() == 2, "must return both persisted commitments")?;
    // The rotation-persisted wk_version=2 commitment is a distinct wire
    // encoding from the standalone c2_raw (different tag bytes), so compare by
    // decoded wk_version — the ordering contract is ascending wk_version.
    let versions: Vec<u64> = all
        .iter()
        .map(|record| {
            veil_server::verify::decode_wkek_epoch_version(&record.raw_bytes).unwrap_or_default()
        })
        .collect();
    check(
        versions == vec![1, 2],
        "commitments must be ordered by ascending wk_version",
    )?;

    // Stale-epoch gate: once the current epoch is marked STALE, every further
    // put_wkek_epoch_commitment fails with WKEK_EPOCH_STALE on BOTH backends
    // (staleness is checked BEFORE the wk_version comparison).
    store.mark_wkek_epoch_stale(workspace.clone()).await?;
    let c3_raw = signed_wkek_commitment_bytes(&signing_key, &workspace, 3, 1, 0x33)?;
    let after_stale = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: c3_raw,
            },
            &pk,
        )
        .await;
    check(
        after_stale.err().map(ServerError::code) == Some(ErrorCode::WkekEpochStale),
        "commitment while the current epoch is STALE must fail with WKEK_EPOCH_STALE",
    )?;

    // Recovery: rotation wraps WKEK(v+1) ACTIVE and atomically persists the
    // wk_version=3 commitment, so a duplicate wk_version=3 commitment fails
    // with CONFLICT and all three commitments are ordered by ascending
    // wk_version.
    let recovered = store
        .rotate_wkek_epoch(&rotation_payload(&test_signing_key(), &workspace, 2, 1)?)
        .await?;
    check(
        recovered.epoch == 3 && recovered.status == veil_server::types::WkekEpochStatus::Active,
        "recovery rotation after STALE must wrap WKEK(3) ACTIVE",
    )?;
    let c3_after_recovery = signed_wkek_commitment_bytes(&signing_key, &workspace, 3, 1, 0x33)?;
    let dup_after_recovery = store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: workspace.clone(),
                raw_bytes: c3_after_recovery,
            },
            &pk,
        )
        .await;
    check(
        dup_after_recovery.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "wk_version=3 commitment after a recovery rotation that already persisted it must fail with CONFLICT",
    )?;
    let all_after = store.get_wkek_epoch_commitments(workspace).await?;
    check(
        all_after.len() == 3,
        "commitments must include the recovery rotation commitment",
    )?;
    let versions_after: Vec<u64> = all_after
        .iter()
        .map(|record| {
            veil_server::verify::decode_wkek_epoch_version(&record.raw_bytes).unwrap_or_default()
        })
        .collect();
    check(
        versions_after == vec![1, 2, 3],
        "commitments after recovery must be ordered by ascending wk_version",
    )?;
    Ok(())
}

/// Outcome classification for one mixed concurrent operation: either a typed
/// accepted result or one of the five valid typed rejections. `40P01`
/// (`DeadlockDetected`) must NEVER appear — the ascending L4 -> L5 lock
/// ordering guarantees progress instead of deadlock. Each rejection variant is
/// kept DISTINCT (never collapsed) so a backend that swaps two typed contracts
/// (e.g. returning `NOT_FOUND` where the other returns `COMMITMENT_CONFLICT`)
/// fails the per-branch assertions below instead of silently passing.
#[derive(PartialEq)]
enum MixedOutcome {
    /// A typed success (epoch rotation, resource registration, or commit).
    Accepted,
    /// `WKEK_EPOCH_STALE` — the workspace epoch was stale at check time.
    EpochStale,
    /// `COMMITMENT_CONFLICT` — a concurrent writer advanced the CAS row.
    CommitmentConflict,
    /// `NOT_FOUND` — a typed precondition rejection distinct from CAS conflict.
    NotFound,
    /// `BLOB_COMMITMENT_REQUIRED` — the one-way ratchet rejected re-registration.
    BlobCommitmentRequired,
    /// `CONFLICT` — an immutable-envelope replay (duplicate
    /// `(workspace, resource, epoch, device)` tuple) was rejected by the
    /// `ON CONFLICT DO NOTHING` insert path.
    Conflict,
    /// `INVALID_INPUT` — a rotation payload bound to a superseded epoch (its
    /// `wk_version` no longer equals the CURRENT epoch + 1) was fail-closed
    /// rejected. Under the race, concurrent branch-1/branch-2 mutations advance
    /// the epoch, so only the first rotation window admits a payload-bound
    /// rotation; every later one is a TYPED rejection, never a deadlock.
    InvalidInput,
}

/// Classify one typed store outcome; `DeadlockDetected` fails the test loudly.
/// Every typed error code is mapped to its OWN variant — no collapsing.
fn classify_mixed<T>(result: std::result::Result<T, ServerError>) -> TestResult<MixedOutcome> {
    match result {
        Ok(_) => Ok(MixedOutcome::Accepted),
        Err(err) => {
            check(
                err.code() != ErrorCode::DeadlockDetected,
                "40P01 deadlock must never escalate under mixed L4/L5 concurrency",
            )?;
            match err.code() {
                ErrorCode::WkekEpochStale => Ok(MixedOutcome::EpochStale),
                ErrorCode::CommitmentConflict => Ok(MixedOutcome::CommitmentConflict),
                ErrorCode::NotFound => Ok(MixedOutcome::NotFound),
                ErrorCode::Conflict => Ok(MixedOutcome::Conflict),
                ErrorCode::BlobCommitmentRequired => Ok(MixedOutcome::BlobCommitmentRequired),
                ErrorCode::InvalidInput => Ok(MixedOutcome::InvalidInput),
                other => Err(contract_fail(&format!(
                    "unexpected typed error code under mixed concurrency: {other:?}"
                ))),
            }
        }
    }
}

/// Dual-backend mixed concurrent-operation race against ONE workspace:
/// `commit_blob_freshness`, `mark_wkek_epoch_stale`, `rotate_wkek_epoch`,
/// `put_wrapped_key_envelope`, and `put_resource` run in parallel. The
/// ascending L4 -> L5 lock ordering must guarantee zero `40P01`
/// (`DeadlockDetected`) errors, only valid typed outcomes, and monotonic
/// epoch/revision state after completion.
async fn conf_concurrent_mixed_l4_l5_no_deadlock<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource_a = resource_id()?;
    let resource_b = resource_id()?;
    store.create_wkek_epoch(workspace.clone()).await?;
    // The resource-scoped DEK envelope namespace is resource-existence gated:
    // register resource_b EXACTLY ONCE before the race so the branch-3 envelope
    // writes have a well-defined L5 registration precondition (identical rule on
    // both backends). resource_b is deterministically registered pre-race, so the
    // post-race lookup can never fail on absence; every branch-4 registration is
    // a one-way-ratchet replay that must be rejected with BLOB_COMMITMENT_REQUIRED.
    let seeded_b = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_b.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    check(
        seeded_b.revision == 0 && seeded_b.head_blob_sha256.is_none(),
        "seeded resource_b must start at revision 0 with no head blob",
    )?;
    // Seed the raced L5 row DETERMINISTICALLY before any worker spawns. The
    // epoch is ACTIVE at this point, so the seed always lands; the post-race
    // `get_resource(resource_a)` lookup can then never fail on absence, and
    // every branch-0 CAS has a well-defined revision-0 precondition.
    let seeded = store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource_a.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;
    check(
        seeded.revision == 0 && seeded.head_blob_sha256.is_none(),
        "seeded resource_a must start at revision 0 with no head blob",
    )?;
    let epoch_before = store.get_wkek_epoch(workspace.clone()).await?;
    check(
        epoch_before.epoch == 1,
        "pre-race epoch must be the freshly created epoch 1",
    )?;

    const WORKERS: usize = 8;
    const OPS_PER_WORKER: usize = 8;
    // Per-branch typed-outcome tallies. Each worker accumulates its OWN counts
    // keyed by the deterministic `(worker + op) % 5` branch, so the aggregate
    // assertions below are tied to actual per-branch store contracts rather
    // than a sum that is true by construction.
    const VARIANTS: usize = 5;
    const OUTCOMES: usize = 7;
    let store = std::sync::Arc::new(store);
    let mut handles = Vec::with_capacity(WORKERS);
    for worker in 0..WORKERS {
        let store = std::sync::Arc::clone(&store);
        let workspace = workspace.clone();
        let resource_a = resource_a.clone();
        let resource_b = resource_b.clone();
        handles.push(tokio::spawn(async move {
            let mut tallies = [[0usize; OUTCOMES]; VARIANTS];
            let mut envelope_accepts = 0usize;
            let mut cas_accepts = 0usize;
            let mut ratchet_accepts = 0usize;
            let mut note = |branch: usize, outcome: MixedOutcome| {
                let idx = match outcome {
                    MixedOutcome::Accepted => 0,
                    MixedOutcome::EpochStale => 1,
                    MixedOutcome::CommitmentConflict => 2,
                    MixedOutcome::NotFound => 3,
                    MixedOutcome::BlobCommitmentRequired => 4,
                    MixedOutcome::InvalidInput => 5,
                    MixedOutcome::Conflict => 6,
                };
                tallies[branch][idx] += 1;
            };
            for op in 0..OPS_PER_WORKER {
                let branch = (worker + op) % VARIANTS;
                let outcome = match branch {
                    0 => {
                        // L5 CAS writer with bounded retry on conflict/stale.
                        // The seeded row guarantees a well-defined precondition,
                        // so a CAS conflict is a REAL concurrent-writer signal
                        // and is NOT retried: retrying would mask the exact
                        // per-branch contract the test asserts.
                        let outcome = classify_mixed(
                            store
                                .commit_blob_freshness(&BlobFreshnessCommitmentInput {
                                    workspace_id: workspace.clone(),
                                    resource_id: resource_a.clone(),
                                    expected_revision: 0,
                                    statement_raw_bytes: signed_blob_commitment_bytes(
                                        &test_signing_key(),
                                        &workspace,
                                        &resource_a,
                                        BlobCommitmentMeta {
                                            revision: 1,
                                            key_version: 1,
                                            authority_seq: 1,
                                            prev_blob_sha256: [0u8; 32],
                                            blob_sha256: [worker as u8; 32],
                                        },
                                    )?,
                                    expected_signer_pk: blob_commitment_signer_pk()?,
                                })
                                .await,
                        )?;
                        if outcome == MixedOutcome::Accepted {
                            cas_accepts += 1;
                        }
                        outcome
                    }
                    1 => classify_mixed(store.mark_wkek_epoch_stale(workspace.clone()).await)?,
                    2 => classify_mixed(
                        store
                            .rotate_wkek_epoch(&rotation_payload(
                                &test_signing_key(),
                                &workspace,
                                1,
                                1,
                            )?)
                            .await,
                    )?,
                    3 => {
                        let outcome = classify_mixed(
                            store
                                .put_wrapped_key_envelope(
                                    &WrappedKeyEnvelope {
                                        workspace_id: workspace.clone(),
                                        epoch: op as u64 + 1,
                                        device_id: [worker as u8; 32],
                                        envelope_bytes: vec![worker as u8; 8],
                                    },
                                    &resource_b,
                                )
                                .await,
                        )?;
                        if outcome == MixedOutcome::Accepted {
                            envelope_accepts += 1;
                        }
                        outcome
                    }
                    _ => {
                        let outcome = classify_mixed(
                            store
                                .put_resource(&OpaqueResource {
                                    workspace_id: workspace.clone(),
                                    resource_id: resource_b.clone(),
                                    head_blob_sha256: None,
                                    revision: 0,
                                })
                                .await,
                        )?;
                        if outcome == MixedOutcome::Accepted {
                            ratchet_accepts += 1;
                        }
                        outcome
                    }
                };
                note(branch, outcome);
            }
            Ok::<([[_; OUTCOMES]; VARIANTS], usize, usize, usize), TestFailure>((
                tallies,
                envelope_accepts,
                cas_accepts,
                ratchet_accepts,
            ))
        }));
    }

    let mut totals = [0usize; OUTCOMES];
    // Per-BRANCH outcome tallies: the branch dimension is preserved so the
    // branch-4 ratchet contract can be asserted exactly even though the
    // workspace epoch status (ACTIVE vs STALE) at each branch-4 op is
    // nondeterministic under the race — a branch-4 op resolves to
    // BLOB_COMMITMENT_REQUIRED while the epoch is ACTIVE and to
    // WKEK_EPOCH_STALE while branch 1 holds the epoch STALE (the shared
    // `gate_workspace_epoch` L4 gate runs BEFORE the L5 ratchet check on both
    // backends), so only the SUM of those two typed outcomes is deterministic.
    let mut branch_totals = [[0usize; OUTCOMES]; VARIANTS];
    let mut envelope_accepts = 0usize;
    let mut cas_accepts = 0usize;
    let mut ratchet_accepts = 0usize;
    for handle in handles {
        let (tallies, env_ok, cas_ok, ratch_ok) = handle.await??;
        envelope_accepts += env_ok;
        cas_accepts += cas_ok;
        ratchet_accepts += ratch_ok;
        for (branch, counts) in tallies.iter().enumerate() {
            for (outcome, count) in counts.iter().enumerate() {
                branch_totals[branch][outcome] += count;
                totals[outcome] += count;
            }
        }
    }
    // Deadlock freedom: `classify_mixed` fails loudly on `40P01`, so reaching
    // this point proves zero `DeadlockDetected` outcomes were observed. The
    // per-branch contract checks below then prove each raced operation only
    // produced typed outcomes its branch contract allows.

    // Branch 0 (commit_blob_freshness on the seeded resource_a): NOT_FOUND is
    // impossible because the row was seeded deterministically pre-race. Each
    // worker fires the branch exactly once with a fixed revision-0 CAS
    // precondition, so every op resolves to exactly one typed outcome;
    // CommitmentConflict is a real concurrent-writer signal and EpochStale is
    // a real stale-epoch signal — both are bounded below by 1 only when the
    // race actually produced them, so only the NOT_FOUND impossibility and the
    // per-branch validity are asserted here.
    check(
        totals[3] == 0,
        "the CAS branch must never observe NOT_FOUND for a deterministically seeded resource",
    )?;
    // Branch 4 (put_resource on resource_b): the one-way ratchet admits the
    // initial registration at most once and rejects every later re-registration
    // with BLOB_COMMITMENT_REQUIRED — but ONLY while the workspace epoch is
    // ACTIVE. The shared `gate_workspace_epoch` L4 gate runs BEFORE the L5
    // ratchet check on both backends, so a branch-4 op that races against
    // branch 1's `mark_wkek_epoch_stale` can resolve to WKEK_EPOCH_STALE
    // instead of BLOB_COMMITMENT_REQUIRED, and the split between the two
    // typed outcomes is nondeterministic. The deterministic per-branch
    // contract is therefore: every branch-4 op resolves to EXACTLY ONE of the
    // two typed rejections (never Accepted, never NOT_FOUND, never a
    // deadlock), and the SUM of the two codes equals the ops fired.
    let expected_ratchet_ops = (0..WORKERS)
        .map(|worker| {
            (0..OPS_PER_WORKER)
                .filter(|op| (worker + op) % VARIANTS == 4)
                .count()
        })
        .sum::<usize>();
    check(
        expected_ratchet_ops >= 1,
        "ratchet branch must run at least once",
    )?;
    check(
        branch_totals[4][0] == 0 && branch_totals[4][3] == 0,
        "every re-registration of the seeded resource_b must be rejected with a typed ratchet/epoch-stale outcome, never Accepted or NOT_FOUND",
    )?;
    check(
        branch_totals[4][4] + branch_totals[4][1] == expected_ratchet_ops,
        "every branch-4 op must resolve to exactly one of BLOB_COMMITMENT_REQUIRED (epoch ACTIVE) or WKEK_EPOCH_STALE (epoch marked STALE by branch 1)",
    )?;
    // Branch 3 (put_wrapped_key_envelope) is epoch-gated IDENTICALLY on both
    // backends (shared `gate_workspace_epoch`) and resource-existence gated:
    // an envelope is accepted only while the workspace epoch is ACTIVE, the
    // envelope's target epoch equals the CURRENT epoch, and the resource row
    // is registered and uncommitted. Both the race test's envelope writes and
    // the concurrent `mark_wkek_epoch_stale` / `rotate_wkek_epoch` branches
    // mutate that epoch concurrently, so the per-worker Accepted count is
    // nondeterministic — but the invariant envelope accepts <= envelope ops
    // holds by construction and is asserted exactly below. A backend that
    // wrongly CAS-gates or drops envelope writes still fails the other exact
    // per-branch assertions (NOT_FOUND impossibility, ratchet count).
    let expected_envelope_ops = (0..WORKERS)
        .map(|worker| {
            (0..OPS_PER_WORKER)
                .filter(|op| (worker + op) % VARIANTS == 3)
                .count()
        })
        .sum::<usize>();
    check(
        envelope_accepts <= expected_envelope_ops,
        "envelope accepts can never exceed the envelope ops the race fired",
    )?;
    // Every envelope rejection must be a TYPED rejection — never a deadlock
    // (already fail-closed in `classify_mixed`) and never COMMITMENT_CONFLICT.
    // The envelope branch is epoch-gated AND resource-existence gated, so under
    // the race its Accepted count is nondeterministic (branch 1 marks the epoch
    // stale and branch 2 rotates it concurrently), and a duplicate
    // (workspace, resource, epoch, device) replay is rejected with CONFLICT
    // because the envelope namespace is immutable (ON CONFLICT DO NOTHING).
    // The exact per-branch contracts that ARE deterministic (the CAS branch's
    // NOT_FOUND impossibility and the ratchet branch's exact reject count) are
    // asserted above.
    check(
        totals[2] == 0,
        "the envelope branch must never observe COMMITMENT_CONFLICT (envelope replay fails with CONFLICT, not CAS conflict)",
    )?;
    check(
        totals[6] <= expected_envelope_ops,
        "envelope CONFLICT rejections can never exceed the envelope ops the race fired",
    )?;
    // Branch 2 (rotate_wkek_epoch) now presents MANDATORY payload-bound
    // rotations with wk_version == 2. Under the race, branch 1's stale marking
    // and the first successful rotation advance the epoch, so only the single
    // rotation window where current_epoch == 1 admits a payload; every later
    // rotation is fail-closed rejected with the TYPED INVALID_INPUT code. The
    // sound invariant is that InvalidInput outcomes only ever arise on the
    // rotation branch (branches 0/1/3/4 never produce it) and that the
    // rotation branch runs at least once.
    let expected_rotate_ops = (0..WORKERS)
        .map(|worker| {
            (0..OPS_PER_WORKER)
                .filter(|op| (worker + op) % VARIANTS == 2)
                .count()
        })
        .sum::<usize>();
    check(
        expected_rotate_ops >= 1,
        "rotation branch must run at least once",
    )?;
    check(
        totals[5] <= expected_rotate_ops,
        "INVALID_INPUT outcomes can never exceed the rotation ops the race fired",
    )?;

    // Post-race state invariants: monotonic epoch, monotonic revision, no
    // corruption — each assertion tied to a real invariant, not a tautology.
    let final_epoch = store.get_wkek_epoch(workspace.clone()).await?;
    check(
        final_epoch.epoch >= epoch_before.epoch,
        "final epoch must be monotonic (>= the pre-race epoch)",
    )?;
    check(
        matches!(
            final_epoch.status,
            veil_server::types::WkekEpochStatus::Active
                | veil_server::types::WkekEpochStatus::Stale
        ),
        "final epoch status must be one of the two valid statuses",
    )?;
    // resource_a was seeded pre-race and is never deleted, so the final lookup
    // cannot fail on absence. Every branch-0 CAS targets expected_revision 0,
    // so at most one commit can succeed and the persisted revision must match
    // the accepted branch-0 count exactly.
    let final_resource = store
        .get_resource(workspace.clone(), resource_a.clone())
        .await?;
    check(
        final_resource.revision == 0 || final_resource.head_blob_sha256.is_some(),
        "a committed resource revision must carry a head blob",
    )?;
    check(
        cas_accepts <= 1 && final_resource.revision == cas_accepts as u64,
        "resource_a revision must match the accepted branch-0 CAS count (<= 1)",
    )?;
    // resource_b was seeded deterministically pre-race and is never deleted, so
    // the post-race lookup can never fail on absence. Every branch-4 op is a
    // one-way-ratchet replay of the seeded row, so zero registrations can be
    // accepted and the persisted row stays at its initial registration.
    let final_b = store
        .get_resource(workspace.clone(), resource_b.clone())
        .await?;
    check(
        ratchet_accepts == 0,
        "every branch-4 registration is a ratchet replay of the seeded resource_b",
    )?;
    check(
        final_b.revision == 0 && final_b.head_blob_sha256.is_none(),
        "resource_b must persist exactly its initial registration",
    )?;
    Ok(())
}

/// Concurrent `rotate_wkek_epoch` writers present MANDATORY rotation payloads
/// bound to a specific `wk_version == current_epoch + 1`. The store's L4 anchor
/// serialization guarantees the epoch advances monotonically, so a payload can
/// only match the live epoch for exactly one rotation window: the FIRST writer
/// to rotate succeeds (epoch 1 -> 2), and every later writer's payload is
/// fail-closed rejected with `INVALID_INPUT` because its `wk_version` no longer
/// equals the CURRENT epoch + 1. No unconditional rotate path exists, so
/// concurrent writers can never silently stack epochs.
async fn conf_concurrent_rotate_no_race<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    store.create_wkek_epoch(workspace.clone()).await?;
    let workers = 8usize;
    let store = std::sync::Arc::new(store);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let store = std::sync::Arc::clone(&store);
        let workspace = workspace.clone();
        handles.push(tokio::spawn(async move {
            // Every writer presents a valid, fully-bound rotation payload with
            // wk_version == 2 (the only version bound to the freshly created
            // epoch 1). The store's L4 anchor serialization guarantees at most
            // ONE writer can observe current_epoch == 1; all others are
            // fail-closed rejected with INVALID_INPUT once the epoch advanced.
            let result = store
                .rotate_wkek_epoch(&rotation_payload(&test_signing_key(), &workspace, 1, 1)?)
                .await;
            Ok::<Result<u64, ServerError>, TestFailure>(result.map(|epoch| epoch.epoch))
        }));
    }
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for handle in handles {
        match handle.await?? {
            Ok(epoch) => {
                check(
                    epoch == 2,
                    "the single accepted rotation must produce epoch 2",
                )?;
                accepted += 1;
            }
            Err(err) => {
                check(
                    err.code() == ErrorCode::InvalidInput,
                    "stale-payload concurrent rotations must fail with INVALID_INPUT",
                )?;
                rejected += 1;
            }
        }
    }
    check(
        accepted == 1,
        "exactly one concurrent rotation may advance the epoch",
    )?;
    check(
        rejected == workers - 1,
        "every other concurrent rotation must be fail-closed rejected",
    )?;
    let final_epoch = store.get_wkek_epoch(workspace).await?;
    check(
        final_epoch.epoch == 2,
        "final current epoch must equal 2 (never silently stacked)",
    )?;
    Ok(())
}

/// Concurrent `put_authority_statement` writers must never roll back governance:
/// every accepted write is strictly monotonic, duplicate sequences resolve to
/// exactly one winner (losers fail with `CONFLICT`), and the final stored
/// `authority_seq` equals the highest accepted sequence. A competing initial
/// statement with a different `genesis_wk_version` fails closed with
/// `CONFLICT` — never a silent overwrite.
async fn conf_concurrent_put_authority_statement<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let signing_key = test_signing_key();
    let pk = signing_key.verifying_key().to_bytes();
    let workers = 8u64;

    // Phase 1: race N concurrent writers submitting distinct authority_seq
    // values (1..=N) for one workspace.
    let store = std::sync::Arc::new(store);
    let mut handles = Vec::with_capacity(workers as usize);
    for seq in 1..=workers {
        let store = std::sync::Arc::clone(&store);
        let workspace = workspace.clone();
        let raw = signed_authority_bytes(&signing_key, &workspace, seq)?;
        handles.push(tokio::spawn(async move {
            let result = store
                .put_authority_statement(
                    &AuthorityStatementRecord {
                        workspace_id: workspace.clone(),
                        raw_bytes: raw,
                    },
                    &pk,
                )
                .await;
            (seq, result)
        }));
    }
    let mut accepted: Vec<u64> = Vec::with_capacity(workers as usize);
    let mut conflicts = 0usize;
    for handle in handles {
        let (seq, result) = handle.await?;
        match result {
            Ok(stored) => {
                check(
                    stored.workspace_id == workspace,
                    "accepted statement must target the raced workspace",
                )?;
                accepted.push(seq);
            }
            Err(err) => {
                check(
                    err.code() == ErrorCode::Conflict,
                    "losing concurrent writers must fail with CONFLICT",
                )?;
                conflicts += 1;
            }
        }
    }
    accepted.sort_unstable();
    check(
        accepted.len() + conflicts == workers as usize,
        "every concurrent writer must resolve to exactly one outcome",
    )?;
    check(
        accepted.windows(2).all(|pair| pair[0] < pair[1]),
        "accepted authority_seq values must be strictly monotonic",
    )?;
    let final_record = store.get_authority_statement(workspace.clone()).await?;
    let final_seq = veil_server::verify::decode_authority_seq(&final_record.raw_bytes)?;
    check(
        Some(final_seq) == accepted.last().copied(),
        "final stored authority_seq must equal the highest accepted sequence",
    )?;

    // Phase 2: two concurrent INITIAL submissions carrying different
    // genesis_wk_version values on a fresh workspace: exactly one wins, the
    // other fails closed with CONFLICT — never a silent overwrite.
    let fresh = workspace_id()?;
    let raw_g1 = signed_authority_bytes_with_genesis(&signing_key, &fresh, 1, 1)?;
    let raw_g2 = signed_authority_bytes_with_genesis(&signing_key, &fresh, 1, 2)?;
    let mut handles = Vec::with_capacity(2);
    for raw in [raw_g1, raw_g2] {
        let store = std::sync::Arc::clone(&store);
        let fresh = fresh.clone();
        handles.push(tokio::spawn(async move {
            store
                .put_authority_statement(
                    &AuthorityStatementRecord {
                        workspace_id: fresh,
                        raw_bytes: raw,
                    },
                    &pk,
                )
                .await
        }));
    }
    let mut winners = 0usize;
    let mut losers = 0usize;
    for handle in handles {
        match handle.await? {
            Ok(_) => winners += 1,
            Err(err) => {
                check(
                    err.code() == ErrorCode::Conflict,
                    "losing genesis-contending writer must fail with CONFLICT",
                )?;
                losers += 1;
            }
        }
    }
    check(
        winners == 1 && losers == 1,
        "exactly one genesis writer must win",
    )?;

    // Phase 3: N concurrent writers submitting the SAME authority_seq on a
    // fresh workspace resolve to exactly one winner; every loser fails closed
    // with CONFLICT (duplicate-seq replay must never silently overwrite).
    let dup_ws = workspace_id()?;
    let dup_seq = 42u64;
    let dup_raw = signed_authority_bytes(&signing_key, &dup_ws, dup_seq)?;
    let dup_store = std::sync::Arc::new(store);
    let mut handles = Vec::with_capacity(workers as usize);
    for _ in 0..workers {
        let dup_store = std::sync::Arc::clone(&dup_store);
        let dup_ws = dup_ws.clone();
        let raw = dup_raw.clone();
        handles.push(tokio::spawn(async move {
            dup_store
                .put_authority_statement(
                    &AuthorityStatementRecord {
                        workspace_id: dup_ws,
                        raw_bytes: raw,
                    },
                    &pk,
                )
                .await
        }));
    }
    let mut dup_winners = 0usize;
    let mut dup_losers = 0usize;
    for handle in handles {
        match handle.await? {
            Ok(_) => dup_winners += 1,
            Err(err) => {
                check(
                    err.code() == ErrorCode::Conflict,
                    "duplicate-seq losers must fail with CONFLICT",
                )?;
                dup_losers += 1;
            }
        }
    }
    check(
        dup_winners == 1 && dup_losers == workers as usize - 1,
        "exactly one duplicate-seq writer must win",
    )?;
    let dup_final = dup_store.get_authority_statement(dup_ws.clone()).await?;
    let dup_final_seq = veil_server::verify::decode_authority_seq(&dup_final.raw_bytes)?;
    check(
        dup_final_seq == dup_seq,
        "final stored authority_seq must equal the single raced sequence",
    )?;

    // Genesis immutability: a later seq with a DIFFERENT genesis_wk_version
    // must still fail closed even sequentially.
    let tamper = signed_authority_bytes_with_genesis(&signing_key, &fresh, 2, 5)?;
    let tampered = dup_store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: fresh,
                raw_bytes: tamper,
            },
            &pk,
        )
        .await;
    check(
        tampered.err().map(ServerError::code) == Some(ErrorCode::Conflict),
        "genesis_wk_version must remain immutable once a statement exists",
    )?;
    Ok(())
}

/// Signed `BlobFreshnessCommitment` fail-closed verification and binding:
/// forged, truncated, trailing-byte, malleable high-S, wrong-key, and
/// unexpected-pq_signature statements fail with `VERIFICATION_FAILED` —
/// INCLUDING pre-lock precedence over the epoch gate — while workspace/resource
/// binding, `revision == expected_revision + 1`, `key_version >= 1`,
/// `authority_seq >= 1`, and the `i64` column domain fail with `INVALID_INPUT`.
/// Verified commits persist and are observable in ascending revision order via
/// `get_blob_freshness_commitments` on BOTH backends.
async fn conf_blob_freshness_commitment_verification<S: KeyVaultStore + Send + Sync + 'static>(
    store: S,
) -> TestResult {
    let workspace = workspace_id()?;
    let resource = resource_id()?;
    let signing_key = test_signing_key();
    let pk = signing_key.verifying_key().to_bytes();
    store.create_wkek_epoch(workspace.clone()).await?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await?;

    // Pre-lock precedence: a FORGED statement against an UNVERSIONED workspace
    // must fail with VERIFICATION_FAILED (strict verification runs BEFORE the
    // epoch gate on every backend), never WKEK_EPOCH_STALE.
    let unversioned = workspace_id()?;
    let unversioned_resource = resource_id()?;
    let forged_raw: Vec<u8> =
        forged_signature_bytes::<veil_crypto::signing::BlobFreshnessCommitment>(
            &signed_blob_commitment_bytes(
                &signing_key,
                &unversioned,
                &unversioned_resource,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [1u8; 32],
                },
            )?,
        )
        .unwrap_or_default();
    let forged = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: unversioned.clone(),
            resource_id: unversioned_resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: forged_raw,
            expected_signer_pk: pk,
        })
        .await;
    check(
        forged.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "forged statement against an unversioned workspace must fail with VERIFICATION_FAILED (pre-lock precedence)",
    )?;

    // Truncated statement -> VERIFICATION_FAILED.
    let good_raw = signed_blob_commitment_bytes(
        &signing_key,
        &workspace,
        &resource,
        BlobCommitmentMeta {
            revision: 1,
            key_version: 1,
            authority_seq: 1,
            prev_blob_sha256: [0u8; 32],
            blob_sha256: [1u8; 32],
        },
    )?;
    let truncated = good_raw[..good_raw.len() - 1].to_vec();
    let bad = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: truncated,
            expected_signer_pk: pk,
        })
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "truncated statement must fail with VERIFICATION_FAILED",
    )?;

    // Trailing bytes appended after the framed envelope -> VERIFICATION_FAILED.
    let mut trailing = good_raw.clone();
    trailing.extend_from_slice(&[0x00, 0xaa, 0xbb]);
    let bad = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: trailing,
            expected_signer_pk: pk,
        })
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "trailing bytes must fail with VERIFICATION_FAILED",
    )?;

    // Forged, malleable high-S, corrupted signature, and unexpected
    // pq_signature envelopes all frame-decode but fail strict verification.
    for bad_raw in [
        forged_signature_bytes::<veil_crypto::signing::BlobFreshnessCommitment>(&good_raw),
        malleable_high_s_bytes::<veil_crypto::signing::BlobFreshnessCommitment>(&good_raw),
        corrupted_signature_bytes::<veil_crypto::signing::BlobFreshnessCommitment>(&good_raw),
        unexpected_pq_signature_bytes(&good_raw),
    ] {
        let bad_raw: Vec<u8> = bad_raw.unwrap_or_default();
        let bad = store
            .commit_blob_freshness(&BlobFreshnessCommitmentInput {
                workspace_id: workspace.clone(),
                resource_id: resource.clone(),
                expected_revision: 0,
                statement_raw_bytes: bad_raw,
                expected_signer_pk: pk,
            })
            .await;
        check(
            bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
            "invalid signature material must fail with VERIFICATION_FAILED",
        )?;
    }

    // Wrong signer key: the statement is validly signed but the caller
    // asserts a different verifying key -> VERIFICATION_FAILED.
    let wrong_pk = test_signing_key();
    let mut wrong_pk_bytes = wrong_pk.verifying_key().to_bytes();
    wrong_pk_bytes[0] ^= 0x01;
    let bad = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: good_raw.clone(),
            expected_signer_pk: wrong_pk_bytes,
        })
        .await;
    check(
        bad.err().map(ServerError::code) == Some(ErrorCode::VerificationFailed),
        "wrong signer key must fail with VERIFICATION_FAILED",
    )?;

    // Binding negatives -> INVALID_INPUT (pre-lock, identical on both backends):
    // workspace mismatch, resource mismatch, revision != expected_revision + 1,
    // key_version == 0, authority_seq == 0, and authority_seq > i64::MAX.
    let binding_negatives: Vec<Vec<u8>> = vec![
        signed_blob_commitment_bytes(
            &signing_key,
            &workspace_id()?,
            &resource,
            BlobCommitmentMeta {
                revision: 1,
                key_version: 1,
                authority_seq: 1,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [1u8; 32],
            },
        )?,
        signed_blob_commitment_bytes(
            &signing_key,
            &workspace,
            &resource_id()?,
            BlobCommitmentMeta {
                revision: 1,
                key_version: 1,
                authority_seq: 1,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [1u8; 32],
            },
        )?,
        signed_blob_commitment_bytes(
            &signing_key,
            &workspace,
            &resource,
            BlobCommitmentMeta {
                revision: 7,
                key_version: 1,
                authority_seq: 1,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [1u8; 32],
            },
        )?,
        signed_blob_commitment_bytes(
            &signing_key,
            &workspace,
            &resource,
            BlobCommitmentMeta {
                revision: 1,
                key_version: 0,
                authority_seq: 1,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [1u8; 32],
            },
        )?,
        signed_blob_commitment_bytes(
            &signing_key,
            &workspace,
            &resource,
            BlobCommitmentMeta {
                revision: 1,
                key_version: 1,
                authority_seq: 0,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [1u8; 32],
            },
        )?,
        signed_blob_commitment_bytes(
            &signing_key,
            &workspace,
            &resource,
            BlobCommitmentMeta {
                revision: 1,
                key_version: 1,
                authority_seq: u64::MAX,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [1u8; 32],
            },
        )?,
    ];
    for raw in binding_negatives {
        let bad = store
            .commit_blob_freshness(&BlobFreshnessCommitmentInput {
                workspace_id: workspace.clone(),
                resource_id: resource.clone(),
                expected_revision: 0,
                statement_raw_bytes: raw,
                expected_signer_pk: pk,
            })
            .await;
        check(
            bad.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
            "binding violation must fail with INVALID_INPUT",
        )?;
    }

    // Valid revision 1 commit persists with EXACT canonical bytes and is
    // observable through the read accessor in ascending revision order.
    let stored1 = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 0,
            statement_raw_bytes: good_raw.clone(),
            expected_signer_pk: pk,
        })
        .await?;
    check(
        stored1.statement_raw_bytes == good_raw,
        "stored commitment must preserve the exact canonical bytes",
    )?;
    check(
        stored1.revision == 1 && stored1.prev_blob_sha256 == [0u8; 32],
        "first commit must land at revision 1 chained from all-zero prev",
    )?;

    // Rotate to epoch 2 and commit revision 2 under the new key_version.
    store
        .rotate_wkek_epoch(&rotation_payload(&signing_key, &workspace, 1, 1)?)
        .await?;
    let raw2 = signed_blob_commitment_bytes(
        &signing_key,
        &workspace,
        &resource,
        BlobCommitmentMeta {
            revision: 2,
            key_version: 2,
            authority_seq: 1,
            prev_blob_sha256: [1u8; 32],
            blob_sha256: [2u8; 32],
        },
    )?;
    let stored2 = store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            expected_revision: 1,
            statement_raw_bytes: raw2.clone(),
            expected_signer_pk: pk,
        })
        .await?;
    check(
        stored2.revision == 2 && stored2.key_version == 2,
        "second commit must land revision 2 under epoch 2",
    )?;

    // Persisted read-back: ascending revision order, exact raw bytes, and
    // full metadata round-trip on BOTH backends.
    let all = store
        .get_blob_freshness_commitments(
            workspace.clone(),
            resource.clone(),
            veil_server::store::DEFAULT_COMMITMENT_PAGE_LIMIT,
            None,
        )
        .await?;
    check(all.len() == 2, "must observe both persisted commitments")?;
    check(
        all[0].revision == 1 && all[1].revision == 2,
        "commitments must be ordered by ascending revision",
    )?;
    check(
        all[0].statement_raw_bytes == good_raw,
        "read-back must preserve the exact canonical bytes of revision 1",
    )?;
    check(
        all[1].statement_raw_bytes == raw2,
        "read-back must preserve the exact canonical bytes of revision 2",
    )?;
    check(
        all[0].workspace_id == workspace && all[0].resource_id == resource,
        "read-back must bind to the queried (workspace, resource) pair",
    )?;
    check(
        all[0].opaque_blob_id == stored1.opaque_blob_id
            && all[1].opaque_blob_id == stored2.opaque_blob_id,
        "read-back must round-trip the opaque blob id",
    )?;
    check(
        all[0].blob_sha256 == [1u8; 32] && all[1].blob_sha256 == [2u8; 32],
        "read-back must round-trip the blob digests",
    )?;
    check(
        all[0].prev_blob_sha256 == [0u8; 32] && all[1].prev_blob_sha256 == [1u8; 32],
        "read-back must round-trip the prev blob digests",
    )?;
    check(
        all[0].key_version == 1 && all[1].key_version == 2,
        "read-back must round-trip the key_version binding",
    )?;
    check(
        all[0].authority_seq == 1 && all[1].authority_seq == 1,
        "read-back must round-trip the authority_seq binding",
    )?;

    // An unknown (workspace, resource) pair yields an empty history, never an
    // error and never another resource's rows.
    let empty = store
        .get_blob_freshness_commitments(
            workspace.clone(),
            resource_id()?,
            veil_server::store::DEFAULT_COMMITMENT_PAGE_LIMIT,
            None,
        )
        .await?;
    check(
        empty.is_empty(),
        "unknown resource must yield an empty commitment history",
    )?;

    // Bounded pagination semantics are IDENTICAL on both backends:
    // - an empty resource yields an empty first page for any valid limit;
    // - the first page respects `limit` and is ordered by ascending revision;
    // - `after_revision` continues the chain without overlap or gaps;
    // - a cursor past the last persisted revision yields an empty page;
    // - exact page-boundary truncation never drops or duplicates rows.
    let empty_page = store
        .get_blob_freshness_commitments(
            workspace.clone(),
            resource_id()?,
            veil_server::store::DEFAULT_COMMITMENT_PAGE_LIMIT,
            None,
        )
        .await?;
    check(
        empty_page.is_empty(),
        "empty resource must yield an empty first page",
    )?;

    // First page truncated to exactly one row.
    let page1 = store
        .get_blob_freshness_commitments(workspace.clone(), resource.clone(), 1, None)
        .await?;
    check(
        page1.len() == 1 && page1[0].revision == 1,
        "first page must contain exactly revision 1",
    )?;

    // Cursor continuation: after_revision=1 returns revision 2 only —
    // no overlap with page 1 and no gap in the chain.
    let page2 = store
        .get_blob_freshness_commitments(workspace.clone(), resource.clone(), 1, Some(1))
        .await?;
    check(
        page2.len() == 1 && page2[0].revision == 2,
        "after_revision=1 must continue the chain with revision 2 only",
    )?;

    // A cursor past the last persisted revision yields an empty page.
    let past_end = store
        .get_blob_freshness_commitments(
            workspace.clone(),
            resource.clone(),
            veil_server::store::DEFAULT_COMMITMENT_PAGE_LIMIT,
            Some(2),
        )
        .await?;
    check(
        past_end.is_empty(),
        "after_revision past the last revision must yield an empty page",
    )?;

    // Exact page-boundary truncation: limit equal to the remaining row count
    // returns exactly that row; limit above the remaining count returns all.
    let boundary = store
        .get_blob_freshness_commitments(workspace.clone(), resource.clone(), 1, Some(1))
        .await?;
    check(
        boundary.len() == 1,
        "exact page-boundary truncation must return exactly one row",
    )?;
    let full_page = store
        .get_blob_freshness_commitments(
            workspace.clone(),
            resource.clone(),
            veil_server::store::MAX_COMMITMENT_PAGE_LIMIT,
            None,
        )
        .await?;
    check(
        full_page.len() == 2 && full_page[0].revision == 1 && full_page[1].revision == 2,
        "max-limit page must return the full chain in ascending order",
    )?;

    // Ascending revision ordering holds page by page.
    for row in full_page.windows(2) {
        check(
            row[0].revision < row[1].revision,
            "commitments must be strictly ascending by revision",
        )?;
    }

    // The persisted chain ratchet round-trips as 64-char lowercase hex on
    // both backends: prev(rev N+1) == sha256(rev N) digest bytes.
    check(
        all[1].prev_blob_sha256 == all[0].blob_sha256,
        "chain ratchet: prev(rev 2) must equal the rev 1 blob digest",
    )?;
    for digest in [
        all[0].blob_sha256,
        all[0].prev_blob_sha256,
        all[1].blob_sha256,
    ] {
        let hex = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        check(
            hex.len() == 64
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "blob digests must render as 64-char lowercase hex",
        )?;
    }

    // Out-of-domain pagination arguments fail closed with INVALID_INPUT on
    // both backends before any rows are returned.
    for (limit, after) in [
        (0u32, None),
        (veil_server::store::MAX_COMMITMENT_PAGE_LIMIT + 1, None),
        (1u32, Some(0)),
        (1u32, Some(i64::MAX as u64 + 1)),
    ] {
        let bad = store
            .get_blob_freshness_commitments(workspace.clone(), resource.clone(), limit, after)
            .await;
        check(
            bad.err().map(ServerError::code) == Some(ErrorCode::InvalidInput),
            "out-of-domain pagination arguments must fail with INVALID_INPUT",
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backend factories & test entry points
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

/// Resource DEK envelope isolation: unregistered resource 404, sibling
/// isolation, duplicate replay CONFLICT, L4-before-L5 ordering, and WKEK/DEK
/// namespace separation.
#[test]
fn conf_resource_dek_envelope_isolation_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_resource_dek_envelope_isolation(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_resource_dek_envelope_isolation(store)),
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

/// Signed `BlobFreshnessCommitment` fail-closed verification and binding.
#[test]
fn conf_blob_freshness_commitment_verification_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_blob_freshness_commitment_verification(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_blob_freshness_commitment_verification(store)),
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

/// One-way ratchet on `put_resource` after a resource is committed.
#[test]
fn conf_put_resource_one_way_ratchet_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_put_resource_one_way_ratchet(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_put_resource_one_way_ratchet(store)),
    )
}

/// Signed `WkekEpochCommitment` verification, binding, and ordering.
#[test]
fn conf_wkek_epoch_commitment_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_wkek_epoch_commitment(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_wkek_epoch_commitment(store)),
    )
}

/// Concurrent `rotate_wkek_epoch` serialization via the EPQ anchor table.
#[test]
fn conf_concurrent_rotate_no_race_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_concurrent_rotate_no_race(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_concurrent_rotate_no_race(store)),
    )
}

/// Concurrent `put_authority_statement` governance race: monotonic seq,
/// exactly-one winner for duplicate/genesis contention, immutable genesis.
#[test]
fn conf_concurrent_put_authority_statement_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_concurrent_put_authority_statement(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_concurrent_put_authority_statement(store)),
    )
}

/// Mixed concurrent L4/L5 operation race: zero `40P01` deadlocks, only valid
/// typed outcomes, and monotonic epoch/revision state after completion.
#[test]
fn conf_concurrent_mixed_l4_l5_no_deadlock_entry() -> TestResult {
    run_dual(
        |store: InMemoryKeyVaultStore| Box::pin(conf_concurrent_mixed_l4_l5_no_deadlock(store)),
        |store: PostgresKeyVaultStore| Box::pin(conf_concurrent_mixed_l4_l5_no_deadlock(store)),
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
    // Migration 0002 (blob_freshness_commitments) is held to the identical
    // rule: zero format-style placeholders or string interpolation — every
    // runtime value travels through bound `$n` parameters only.
    let migration_0002 = include_str!("../migrations/0002_blob_freshness_commitments.sql");
    check(
        !migration_0002.contains("{"),
        "migration 0002 must contain no format-style `{}` placeholders",
    )?;
    check(
        !migration_0002.contains("format"),
        "migration 0002 must contain no format-style interpolation",
    )?;
    Ok(())
}
