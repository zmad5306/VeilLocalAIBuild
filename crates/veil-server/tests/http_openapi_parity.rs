#![forbid(unsafe_code)]

//! Issue #48 — KeyVaultStore Axum routes & OpenAPI parity tests.
//!
//! Enforces 100% bidirectional `(method, path)` parity between the live Axum
//! router route table (`veil_server::http::mounted_routes()`), the live router
//! returned by `veil_server::http::build_router()`, and
//! `docs/openapi/veil-server-v1.json`, and exercises the mounted HTTP surface
//! against the InMemory backend (always) and the PostgreSQL backend (when
//! `DATABASE_URL` is set) through the IDENTICAL generic test bodies — zero
//! `#[ignore]` carve-outs.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use ed25519_dalek::SigningKey;
use serde_json::Value;
use tower::ServiceExt;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::blob_stream::OpaqueBlobName;
use veil_crypto::kem_wrap::{unwrap_key, wrap_key, HybridRecipientKeypair, UnwrapPolicy};
use veil_crypto::signing::{
    CanonicalStatement, DeviceRecord, DeviceRosterStatement, DeviceStatus, SignedStatement,
    WkekEpochCommitment, WorkspaceAuthorityStatement, WorkspaceMember, WorkspaceRole,
};
use veil_server::error::{ErrorCode, ServerError};
use veil_server::http::{build_router, mounted_routes, AppState, DynKeyVaultStore, MAX_BODY_BYTES};
use veil_server::store::DynIdentityStore;
use veil_server::types::{
    AuthorityStatementRecord, BlobFreshnessCommitmentInput, OpaqueResource,
    WkekEpochCommitmentRecord, WkekEpochRotation, WrappedKeyEnvelope,
};
use veil_server::{
    in_memory_identity_session_pair, InMemoryDpopNonceStore, InMemoryIdentityStore,
    InMemoryKeyVaultStore, InMemoryTotpStore, PostgresIdentityStore, PostgresKeyVaultStore,
    ServerConfig,
};
use zeroize::Zeroizing;

const BEARER: &str = "test-bearer-token";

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

impl From<ServerError> for TestFailure {
    fn from(err: ServerError) -> Self {
        Self(format!("{err}"))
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
    Box::leak(format!("h{epoch:013x}-{n:04x}").into_boxed_str())
}

fn unique_workspace_id() -> TestResult<WorkspaceId> {
    WorkspaceId::new(&format!("ws-http-{}", unique_suffix()))
        .map_err(|_| fail("invalid generated workspace id"))
}

fn unique_resource_id() -> TestResult<ResourceId> {
    ResourceId::new(&format!("res-http-{}", unique_suffix()))
        .map_err(|_| fail("invalid generated resource id"))
}

/// Process-unique owner user id for the shared `authority_signer()` fixture so
/// parallel/repeated PostgreSQL runs never collide with other test crates'
/// `"alice"` root keys (TOFU immutability) or prior runs' rosters.
fn http_owner_user() -> &'static str {
    static OWNER: OnceLock<String> = OnceLock::new();
    OWNER.get_or_init(|| {
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default();
        format!("alice-http-{epoch:013x}-{}", std::process::id())
    })
}

fn authority_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x11u8; 32])
}

fn other_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x22u8; 32])
}

fn rotator_device_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x32u8; 32])
}

fn writer_device_signer() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

fn signer_pk() -> [u8; 32] {
    authority_signer().verifying_key().to_bytes()
}

fn rotator_dpk() -> [u8; 32] {
    rotator_device_signer().verifying_key().to_bytes()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn signed_authority_bytes_with(
    signer: &SigningKey,
    workspace: &str,
    seq: u64,
) -> TestResult<Vec<u8>> {
    let statement = WorkspaceAuthorityStatement {
        workspace_id: WorkspaceId::new(workspace).map_err(|_| fail("valid workspace id"))?,
        authority_seq: seq,
        genesis_wk_version: 1,
        members: vec![WorkspaceMember {
            user_id: UserId::new(http_owner_user()).map_err(|_| fail("valid user id"))?,
            role: WorkspaceRole::Owner,
        }],
    };
    SignedStatement::sign(signer, statement)
        .map_err(|_| fail("sign authority statement"))?
        .encode()
        .map_err(|_| fail("encode signed authority statement"))
}

fn signed_authority_bytes(workspace: &str, seq: u64) -> TestResult<Vec<u8>> {
    signed_authority_bytes_with(&authority_signer(), workspace, seq)
}

fn malleable_high_s_authority_bytes(workspace: &str, seq: u64) -> TestResult<Vec<u8>> {
    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xef,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let raw = signed_authority_bytes(workspace, seq)?;
    let mut signed: SignedStatement<WorkspaceAuthorityStatement> =
        SignedStatement::decode(&raw).map_err(|_| fail("decode signed authority statement"))?;
    let mut s_malleable = [0u8; 32];
    let mut carry = 0u16;
    for (i, out) in s_malleable.iter_mut().enumerate() {
        let sum =
            u16::from(signed.signature.ed25519_signature[32 + i]) + u16::from(ORDER_L[i]) + carry;
        *out = sum as u8;
        carry = sum >> 8;
    }
    check(carry == 0, "expected zero carry when adding group order L")?;
    signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
    let malleable = signed
        .encode()
        .map_err(|_| fail("re-encode malleable statement"))?;
    // Ensure wire framing still decodes cleanly so strict verification is what rejects it.
    let _: SignedStatement<WorkspaceAuthorityStatement> =
        SignedStatement::decode(&malleable).map_err(|_| fail("malleable framing decode"))?;
    Ok(malleable)
}

/// Build a mandatory, fully-bound [`WkekEpochRotation`] payload for a valid
/// rotation of `workspace` from `current_epoch` to `current_epoch + 1`: a
/// strict-Ed25519-signed `WkekEpochCommitment` whose decoded `wk_version`
/// equals `current_epoch + 1`, plus `device_count` unique-device WKEK(v+1)
/// wrapped key envelopes.
fn rotation_payload(
    workspace: &WorkspaceId,
    current_epoch: u64,
    device_count: usize,
) -> TestResult<WkekEpochRotation> {
    let next_epoch = current_epoch + 1;
    let commitment_raw_bytes = signed_wkek_commitment_bytes(workspace.as_str(), next_epoch)?;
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
        rotator_dpk(),
        envelopes,
    ))
}

fn rotate_json_body(commitment_bytes: &[u8], envelopes: &[(u64, [u8; 32], &[u8])]) -> String {
    let items: Vec<String> = envelopes
        .iter()
        .map(|(epoch, device_id, bytes)| {
            format!(
                r#"{{"epoch":{epoch},"device_id_hex":"{}","envelope_bytes_hex":"{}"}}"#,
                hex_encode(device_id),
                hex_encode(bytes),
            )
        })
        .collect();
    format!(
        r#"{{"commitment_hex":"{}","envelopes":[{}]}}"#,
        hex_encode(commitment_bytes),
        items.join(",")
    )
}

/// Build a `POST /v1/keys/rotate` request body. Unlike the recovery route
/// `POST /v1/workspaces/{id}/rotate-wkek` (workspace id in the path), this
/// route carries the workspace id INSIDE the `deny_unknown_fields` JSON body.
fn keys_rotate_json_body(
    workspace: &WorkspaceId,
    commitment_bytes: &[u8],
    envelopes: &[(u64, [u8; 32], &[u8])],
) -> String {
    let items: Vec<String> = envelopes
        .iter()
        .map(|(epoch, device_id, bytes)| {
            format!(
                r#"{{"epoch":{epoch},"device_id_hex":"{}","envelope_bytes_hex":"{}"}}"#,
                hex_encode(device_id),
                hex_encode(bytes),
            )
        })
        .collect();
    format!(
        r#"{{"workspace_id":"{}","commitment_hex":"{}","envelopes":[{}]}}"#,
        workspace.as_str(),
        hex_encode(commitment_bytes),
        items.join(",")
    )
}

fn signed_wkek_commitment_bytes_with(
    signer: &SigningKey,
    workspace: &str,
    wk_version: u64,
) -> TestResult<Vec<u8>> {
    let commitment = WkekEpochCommitment {
        workspace_id: WorkspaceId::new(workspace).map_err(|_| fail("valid workspace id"))?,
        wk_version,
        authority_seq: 1,
        wkek_key_commitment: [0x42u8; 32],
        recipient_devices_hash: [0x24u8; 32],
    };
    SignedStatement::sign(signer, commitment)
        .map_err(|_| fail("sign wkek commitment"))?
        .encode()
        .map_err(|_| fail("encode signed wkek commitment"))
}

fn signed_wkek_commitment_bytes(workspace: &str, wk_version: u64) -> TestResult<Vec<u8>> {
    signed_wkek_commitment_bytes_with(&rotator_device_signer(), workspace, wk_version)
}

/// Build the exact canonical signed [`veil_crypto::signing::BlobFreshnessCommitment`]
/// wire envelope the `/commitment` route now requires: every commitment field
/// (revision, prev/new blob sha, key_version, authority_seq, opaque blob id)
/// travels INSIDE the strictly-verified signed transcript, hex-encoded as
/// `statement_hex` in the request body.
/// Bound metadata for a signed [`veil_crypto::signing::BlobFreshnessCommitment`]
/// wire envelope: the statement's revision/key_version/authority_seq triple plus
/// the prev/new blob digests. Grouping these keeps the builder signature within
/// the workspace lint budget without weakening any check.
#[derive(Clone, Copy)]
struct BlobCommitmentMeta {
    revision: u64,
    key_version: u64,
    authority_seq: u64,
    prev_blob_sha256: [u8; 32],
    blob_sha256: [u8; 32],
}

/// Rebuild the encoded `WkekEpochCommitment` statement wire bytes with the
/// Ed25519 `S` scalar replaced by `S + L`, producing a *malleable* high-S
/// signature that still frame-decodes but must fail `verify_strict`.
fn malleable_high_s_wkek_commitment_bytes(workspace: &str, wk_version: u64) -> TestResult<Vec<u8>> {
    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xef,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let raw = signed_wkek_commitment_bytes(workspace, wk_version)?;
    let mut signed: SignedStatement<WkekEpochCommitment> =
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
        .map_err(|_| fail("encode malleable wkek commitment"))?;
    // Ensure wire framing still decodes cleanly so strict verification is what rejects it.
    let _: SignedStatement<WkekEpochCommitment> =
        SignedStatement::decode(&out).map_err(|_| fail("malleable framing decode"))?;
    Ok(out)
}

/// Build the exact canonical strictly-signed
/// [`veil_crypto::signing::BlobFreshnessCommitment`] wire bytes for `workspace`
/// / `resource` with the supplied bound metadata. These bytes are the raw
/// statement envelope: they travel hex-encoded as `statement_hex` in HTTP
/// request bodies and as `statement_raw_bytes` in
/// [`veil_server::types::BlobFreshnessCommitmentInput`].
fn signed_blob_commitment_bytes(
    signer: &SigningKey,
    workspace: &WorkspaceId,
    resource: &ResourceId,
    meta: BlobCommitmentMeta,
) -> TestResult<Vec<u8>> {
    let statement = veil_crypto::signing::BlobFreshnessCommitment {
        workspace_id: workspace.clone(),
        resource_id: resource.clone(),
        revision: meta.revision,
        key_version: meta.key_version,
        opaque_blob_id: OpaqueBlobName::random().map_err(|_| fail("opaque blob name"))?,
        blob_sha256: meta.blob_sha256,
        prev_blob_sha256: meta.prev_blob_sha256,
        authority_seq: meta.authority_seq,
        signer_user_id: UserId::new(http_owner_user()).map_err(|_| fail("valid user id"))?,
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: DeviceId::new("device-http-1").map_err(|_| fail("valid device id"))?,
    };
    SignedStatement::sign(signer, statement)
        .map_err(|_| fail("sign blob commitment"))?
        .encode()
        .map_err(|_| fail("encode signed blob commitment"))
}

/// Build the exact HTTP request body the `/commitment` route requires:
/// `{"expected_revision": <revision - 1>, "statement_hex": "<canonical wire bytes>"}`.
fn signed_blob_commitment_json(
    signer: &SigningKey,
    workspace: &WorkspaceId,
    resource: &ResourceId,
    meta: BlobCommitmentMeta,
) -> TestResult<String> {
    let raw = signed_blob_commitment_bytes(signer, workspace, resource, meta)?;
    Ok(format!(
        r#"{{"expected_revision":{},"statement_hex":"{}"}}"#,
        meta.revision - 1,
        hex_encode(&raw)
    ))
}

/// Corrupt one byte of the Ed25519 signature PAYLOAD in place (the final
/// signature byte, immediately before the trailing 1-byte `pq_flag`), leaving
/// the wire framing intact. Returns the mutated bytes; only strict Ed25519
/// verification can reject them.
fn corrupted_signature_bytes<T: CanonicalStatement>(raw: &[u8]) -> TestResult<Vec<u8>> {
    let signed: SignedStatement<T> =
        SignedStatement::decode(raw).map_err(|_| fail("decode before corruption"))?;
    check(
        signed.signature.ed25519_signature.len() == 64,
        "Ed25519 signature must be 64 bytes before corruption",
    )?;
    let original = signed.signature.ed25519_signature[63];
    // Flip the final byte deterministically: zero when nonzero, else one.
    let corrupted_byte = if original == 0 { 1u8 } else { 0u8 };
    let mut out = raw.to_vec();
    // The final signature byte sits immediately before the trailing pq_flag.
    let last_sig_index = out.len() - 2;
    out[last_sig_index] = corrupted_byte;
    let _: SignedStatement<T> = SignedStatement::decode(&out)
        .map_err(|_| fail("corrupted signature must still frame-decode"))?;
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

/// Rebuild the encoded `BlobFreshnessCommitment` statement wire bytes with the
/// Ed25519 `S` scalar replaced by `S + L`, producing a *malleable* high-S
/// signature that still frame-decodes but must fail `verify_strict`.
fn malleable_high_s_blob_commitment_bytes(raw: &[u8]) -> TestResult<Vec<u8>> {
    // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
    const ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xef,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut signed: SignedStatement<veil_crypto::signing::BlobFreshnessCommitment> =
        SignedStatement::decode(raw).map_err(|_| fail("decode before malleable"))?;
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
        .map_err(|_| fail("encode malleable blob commitment"))?;
    let _: SignedStatement<veil_crypto::signing::BlobFreshnessCommitment> =
        SignedStatement::decode(&out).map_err(|_| fail("malleable framing decode"))?;
    Ok(out)
}

/// Extract the `statement_hex` property from a `/commitment` request body.
fn statement_hex_of(payload: &str) -> TestResult<String> {
    let json: Value = serde_json::from_str(payload).map_err(|_| fail("parse payload json"))?;
    json["statement_hex"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| fail("payload missing statement_hex"))
}

/// Hex-decode the HTTP-returned `raw_bytes_hex` and strictly verify + decode
/// the signed `BlobFreshnessCommitment` transcript inside it.
fn decode_blob_commitment(
    raw_bytes_hex: &str,
) -> TestResult<veil_crypto::signing::BlobFreshnessCommitment> {
    let raw = hex_decode(raw_bytes_hex)?;
    SignedStatement::<veil_crypto::signing::BlobFreshnessCommitment>::decode(&raw)
        .map_err(|_| fail("decode signed blob commitment"))
        .map(|signed| signed.statement)
}

/// Assert every bound field of a decoded signed `BlobFreshnessCommitment`
/// round-trips exactly through the HTTP `raw_bytes_hex` surface.
fn check_round_trip_blob_commitment(
    statement: &veil_crypto::signing::BlobFreshnessCommitment,
    wid: &WorkspaceId,
    rid: &ResourceId,
    revision: u64,
    key_version: u64,
    authority_seq: u64,
) -> TestResult {
    check(statement.workspace_id == *wid, "round-trip workspace id")?;
    check(statement.resource_id == *rid, "round-trip resource id")?;
    check(statement.revision == revision, "round-trip revision")?;
    check(
        statement.key_version == key_version,
        "round-trip key_version",
    )?;
    check(
        statement.authority_seq == authority_seq,
        "round-trip authority_seq",
    )?;
    check(
        statement.blob_sha256 == [0x01u8; 32],
        "round-trip blob_sha256",
    )?;
    Ok(())
}

/// Build a `/commitment` request body whose `expected_revision` is supplied
/// independently of the signed statement's revision — used to probe attacker-
/// controlled CAS preconditions such as `expected_revision == u64::MAX`
/// (overflow-safety: the route must fail closed with a typed 4xx, never panic).
fn raw_expected_revision_json(expected_revision: u64, statement_hex: &str) -> String {
    format!(
        r#"{{"expected_revision":{},"statement_hex":"{}"}}"#,
        expected_revision, statement_hex
    )
}

/// Pin an identity root key TOFU-immutable over HTTP so strictly-signed
/// statements from that signer verify against the pinned root.
async fn pin_identity_root_http(
    router: Router,
    user_id: &str,
    root_generation: u64,
    root_pk: &[u8; 32],
) -> TestResult {
    let uri = "/v1/identity/root";
    let body = format!(
        r#"{{"user_id":"{user_id}","root_generation":{root_generation},"root_pk_hex":"{}"}}"#,
        hex_encode(root_pk)
    );
    let req = authed_req("POST", uri, Body::from(body))?;
    let (status, _body) = send(router, req).await?;
    check(
        status == StatusCode::OK || status == StatusCode::CREATED,
        format!("pin identity root for {user_id}, got {status}"),
    )
}

fn test_config() -> ServerConfig {
    ServerConfig {
        database_url: None,
        bearer_token: Zeroizing::new(BEARER.to_owned()),
        allow_in_memory: true,
        bind_addr: "127.0.0.1:0".to_owned(),
    }
}

/// Paired KeyVault and user-identity stores for one backend in the dual-backend
/// parity matrix. Derefs to `DynKeyVaultStore` so direct store assertions remain
/// ergonomic while `app(stores.clone())` wires both stores into `AppState`.
#[derive(Clone)]
struct Stores {
    kv: Arc<dyn DynKeyVaultStore>,
    id: Arc<dyn DynIdentityStore>,
}

impl std::ops::Deref for Stores {
    type Target = dyn DynKeyVaultStore;

    fn deref(&self) -> &Self::Target {
        &*self.kv
    }
}

fn app(stores: Stores) -> TestResult<Router> {
    let state = AppState::with_stores(
        Arc::clone(&stores.kv),
        Arc::clone(&stores.id),
        &test_config(),
    )?;
    Ok(build_router(state))
}

fn app_with_identity(
    store: Arc<dyn DynKeyVaultStore>,
    identity: Arc<dyn DynIdentityStore>,
) -> TestResult<Router> {
    let (account_identity_store, session_store) = in_memory_identity_session_pair();
    let totp_store = InMemoryTotpStore::new_with_state(Arc::clone(account_identity_store.state()));
    let state = AppState::with_auth_stores(
        store,
        identity,
        Arc::new(account_identity_store),
        Arc::new(session_store),
        Arc::new(totp_store),
        Arc::new(InMemoryDpopNonceStore::new()),
        &test_config(),
    )?;
    Ok(build_router(state))
}

/// Register a signed `DeviceRosterStatement` over HTTP for `(user, root_gen)`
/// with a single Active device, tolerating `409 CONFLICT` only when
/// `allow_existing` is true (shared `"alice"` fixture under parallel tests).
async fn register_roster_http(
    router: &Router,
    root_signer: &SigningKey,
    user: &str,
    root_generation: u64,
    roster_seq: u64,
    devices: Vec<DeviceRecord>,
    allow_existing: bool,
) -> TestResult {
    let statement = DeviceRosterStatement {
        user_id: UserId::new(user).map_err(|_| fail("valid user id"))?,
        root_generation,
        roster_seq,
        devices,
    };
    let raw = SignedStatement::sign(root_signer, statement)
        .map_err(|_| fail("sign device roster"))?
        .encode()
        .map_err(|_| fail("encode signed device roster"))?;
    let body = format!(
        r#"{{"user_id":"{user}","root_generation":{root_generation},"raw_bytes_hex":"{}"}}"#,
        hex_encode(&raw)
    );
    let req = authed_req("POST", "/v1/identity/roster", Body::from(body))?;
    let (status, resp_body) = send(router.clone(), req).await?;
    check(
        status == StatusCode::CREATED || (allow_existing && status == StatusCode::CONFLICT),
        format!(
            "register roster for {user}, got {status}: {}",
            String::from_utf8_lossy(&resp_body)
        ),
    )
}

fn active_device_record(
    device_id: &str,
    dpk: [u8; 32],
    status: DeviceStatus,
) -> TestResult<DeviceRecord> {
    Ok(DeviceRecord {
        device_id: DeviceId::new(device_id).map_err(|_| fail("valid device id"))?,
        x25519_pk: [0x11u8; 32],
        ml_kem_ek: [0x22u8; 1184],
        ed25519_dpk: dpk,
        status,
    })
}

/// Pin the shared `"alice"` Owner identity root and Active device roster over
/// HTTP so per-role verification accepts statements signed by
/// `authority_signer()`.
async fn bootstrap_owner_identity(router: &Router) -> TestResult {
    let owner = http_owner_user();
    let pk = signer_pk();
    pin_identity_root_http(router.clone(), owner, 1, &pk).await?;
    let dev = active_device_record("device-http-1", pk, DeviceStatus::Active)?;
    register_roster_http(router, &authority_signer(), owner, 1, 1, vec![dev], true).await
}

/// Bootstrap `"alice"`'s identity root + roster AND the workspace's initial
/// `WorkspaceAuthorityStatement` over HTTP.
async fn bootstrap_owner_and_authority(router: &Router, wid: &WorkspaceId) -> TestResult {
    bootstrap_owner_identity(router).await?;
    let valid = signed_authority_bytes(wid.as_str(), 1)?;
    let auth_uri = format!("/v1/workspaces/{}/authority", wid.as_str());
    let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&valid)))?;
    let (status, body) = send(router.clone(), req).await?;
    check(
        status == StatusCode::OK,
        format!(
            "bootstrap authority for {}, got {status}: {}",
            wid.as_str(),
            String::from_utf8_lossy(&body)
        ),
    )
}

fn req_builder(method: &str, uri: &str) -> axum::http::request::Builder {
    Request::builder().method(method).uri(uri)
}

fn authed_req(method: &str, uri: &str, body: Body) -> TestResult<Request<Body>> {
    req_builder(method, uri)
        .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
        .body(body)
        .map_err(|_| fail("build authed request"))
}

async fn send(router: Router, req: Request<Body>) -> TestResult<(StatusCode, Vec<u8>)> {
    let resp = router.oneshot(req).await.map_err(|_| fail("router call"))?;
    let status = resp.status();
    let body = to_bytes(resp.into_body(), MAX_BODY_BYTES + 1024)
        .await
        .map_err(|_| fail("read response body"))?;
    Ok((status, body.to_vec()))
}

fn assert_no_leakage(body: &[u8]) -> TestResult {
    let text = String::from_utf8_lossy(body);
    for forbidden in [
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "postgres://",
        "password",
        BEARER,
        "/etc",
        "secret-note",
    ] {
        check(
            !text.contains(forbidden),
            format!("response leaked {forbidden:?}: {text}"),
        )?;
    }
    Ok(())
}

fn assert_error_code(body: &[u8], expected: &str) -> TestResult {
    assert_no_leakage(body)?;
    let json: Value = serde_json::from_slice(body).map_err(|_| {
        fail(format!(
            "json error body: {:?}",
            String::from_utf8_lossy(body)
        ))
    })?;
    check(
        json["error"] == expected,
        format!("expected error {expected:?}, got body: {json}"),
    )
}

fn assert_status_and_error(
    status: StatusCode,
    body: &[u8],
    expected_status: StatusCode,
    expected_code: &str,
) -> TestResult {
    check(
        status == expected_status,
        format!(
            "expected status {expected_status}, got {status} with body {}",
            String::from_utf8_lossy(body)
        ),
    )?;
    assert_error_code(body, expected_code)
}

// ---------------------------------------------------------------------------
// OpenAPI bidirectional parity
// ---------------------------------------------------------------------------

fn openapi_document() -> TestResult<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/openapi/veil-server-v1.json"
    );
    let raw = std::fs::read_to_string(path).map_err(|e| fail(format!("read openapi: {e}")))?;
    serde_json::from_str(&raw).map_err(|e| fail(format!("parse openapi: {e}")))
}

/// Decode a lowercase-or-uppercase hex string into owned bytes, failing closed
/// on odd length or any non-hex character.
fn hex_decode(hex: &str) -> TestResult<Vec<u8>> {
    check(
        hex.len() % 2 == 0,
        format!("hex string length {} is odd", hex.len()),
    )?;
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).ok_or_else(|| {
            fail(format!(
                "non-hex character {:?} at offset {i}",
                bytes[i] as char
            ))
        })?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| fail(format!("non-hex character at offset {}", i + 1)))?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn documented_routes(doc: &Value) -> TestResult<Vec<(String, String)>> {
    let mut routes = Vec::new();
    let paths = doc["paths"]
        .as_object()
        .ok_or_else(|| fail("openapi paths object"))?;
    for (path, ops) in paths {
        let ops_obj = ops
            .as_object()
            .ok_or_else(|| fail("openapi path methods object"))?;
        for method in ops_obj.keys() {
            routes.push((method.to_uppercase(), path.clone()));
        }
    }
    routes.sort();
    Ok(routes)
}

#[test]
fn openapi_document_has_100_percent_bidirectional_route_parity() -> TestResult {
    let doc = openapi_document()?;
    let mut mounted: Vec<(String, String)> = mounted_routes()
        .into_iter()
        .map(|(m, p)| (m.to_owned(), p.to_owned()))
        .collect();
    mounted.sort();
    let documented = documented_routes(&doc)?;
    check(
        mounted == documented,
        format!("route mismatch: mounted={mounted:?} documented={documented:?}"),
    )
}

#[test]
fn openapi_document_declares_bearer_security_scheme_and_error_codes() -> TestResult {
    let doc = openapi_document()?;
    check(
        doc["components"]["securitySchemes"]["BearerAuth"]["scheme"] == "bearer"
            && doc["components"]["securitySchemes"]["BearerAuth"]["type"] == "http",
        "missing BearerAuth security scheme",
    )?;
    let codes = doc["components"]["schemas"]["ErrorBody"]["properties"]["error"]["enum"]
        .as_array()
        .ok_or_else(|| fail("missing ErrorBody error enum"))?;

    // Every ErrorCode enum entry (via its canonical `as_str()` wire code) must
    // be declared in the OpenAPI ErrorBody enum — exactly, in both directions.
    let all_codes = [
        ErrorCode::Conflict,
        ErrorCode::CommitmentConflict,
        ErrorCode::SerializationFailure,
        ErrorCode::DeadlockDetected,
        ErrorCode::ForeignKeyViolation,
        ErrorCode::Unavailable,
        ErrorCode::WkekEpochStale,
        ErrorCode::SignedAuthorityRequired,
        ErrorCode::NotFound,
        ErrorCode::BlobCommitmentRequired,
        ErrorCode::Unauthorized,
        ErrorCode::VerificationFailed,
        ErrorCode::InvalidInput,
        ErrorCode::TooManyRequests,
        ErrorCode::DpopDeviceMismatch,
        ErrorCode::Internal,
    ];
    check(
        all_codes.len() == 16,
        "expected exactly 16 ErrorCode enum entries",
    )?;
    for code in all_codes {
        let required = code.as_str();
        check(
            codes.iter().any(|v| v == required),
            format!("OpenAPI ErrorBody enum missing {required}"),
        )?;
    }
    check(
        codes.len() == all_codes.len(),
        format!(
            "OpenAPI ErrorBody enum has {} entries, expected exactly {}",
            codes.len(),
            all_codes.len()
        ),
    )?;

    // Issue #62: every signed-statement response schema must declare the exact
    // canonical wire bytes as a required string field, mirroring each other so
    // the OpenAPI document can never drift from `CommitmentResponse`,
    // `AuthorityStatementResponse`, and `WkekEpochCommitmentResponse` in
    // `veil_server::http`.
    for schema in [
        "CommitmentResponse",
        "AuthorityStatementResponse",
        "WkekEpochCommitmentResponse",
    ] {
        let required = doc["components"]["schemas"][schema]["required"]
            .as_array()
            .ok_or_else(|| fail(format!("{schema} missing required array")))?;
        check(
            required.iter().any(|v| v == "raw_bytes_hex"),
            format!("OpenAPI {schema} must require raw_bytes_hex"),
        )?;
        let prop = &doc["components"]["schemas"][schema]["properties"]["raw_bytes_hex"];
        check(
            prop["type"] == "string",
            format!("OpenAPI {schema}.raw_bytes_hex must be a string"),
        )?;
        check(
            prop["description"]
                == "Exact canonical signed-statement bytes that verified successfully.",
            format!("OpenAPI {schema}.raw_bytes_hex description must match siblings"),
        )?;
    }

    // Every operation declares 400/401/403 responses; every
    // conflict-capable mutation (authority, wkek-commitment, wkek-epoch,
    // rotate-wkek, keys/rotate, PUT roles, envelopes, commitment) additionally
    // declares 409.
    let paths = doc["paths"]
        .as_object()
        .ok_or_else(|| fail("openapi paths object"))?;
    for (path, ops) in paths {
        let ops_obj = ops
            .as_object()
            .ok_or_else(|| fail("openapi path methods object"))?;
        for (method, op) in ops_obj {
            let responses = op["responses"]
                .as_object()
                .ok_or_else(|| fail(format!("openapi responses for {method} {path}")))?;
            for status in ["400", "401", "403"] {
                check(
                    responses.contains_key(status),
                    format!("openapi {method} {path} missing {status} response"),
                )?;
            }
            // Exact per-(method, path) contract: the documented response set
            // must match `expected_response_statuses` in BOTH directions, so
            // the OpenAPI document can never drift from handler behaviour.
            let expected = expected_response_statuses(method, path);
            check(
                !expected.is_empty(),
                format!("undocumented route contract for {method} {path}"),
            )?;
            let documented_set: Vec<&str> = responses.keys().map(String::as_str).collect();
            for status in expected {
                check(
                    documented_set.contains(status),
                    format!("openapi {method} {path} missing {status} response"),
                )?;
            }
            check(
                documented_set.len() == expected.len(),
                format!(
                    "openapi {method} {path} declares {documented_set:?}, expected exactly {expected:?}"
                ),
            )?;
        }
    }
    // Every mounted route must have an exact contract in the table above.
    for (method, path) in mounted_routes() {
        check(
            !expected_response_statuses(method, path).is_empty(),
            format!("mounted route {method} {path} has no expected response contract"),
        )?;
    }
    Ok(())
}

/// Issue #90 — the OpenAPI document must document the expanded
/// `CommitmentResponse` schema (all 9 required fields with exact types) and
/// the `limit`/`after_revision` bounded-pagination query parameters on
/// GET /v1/workspaces/{id}/resources/{res}/commitment, matching the live
/// handler contract in `veil_server::http`.
#[test]
fn openapi_commitment_response_schema_and_pagination_parity() -> TestResult {
    let doc = openapi_document()?;
    let schema = &doc["components"]["schemas"]["CommitmentResponse"];
    let required = schema["required"]
        .as_array()
        .ok_or_else(|| fail("CommitmentResponse missing required array"))?;
    let expected_required = [
        "workspace_id",
        "resource_id",
        "revision",
        "raw_bytes_hex",
        "opaque_blob_id",
        "blob_sha256_hex",
        "prev_blob_sha256_hex",
        "key_version",
        "authority_seq",
    ];
    check(
        required.len() == expected_required.len(),
        format!("CommitmentResponse must require exactly {expected_required:?}, got {required:?}"),
    )?;
    for field in expected_required {
        check(
            required.iter().any(|v| v == field),
            format!("CommitmentResponse must require {field}"),
        )?;
    }
    // Exact types: string-typed hex/id fields vs integer-typed counters.
    for field in [
        "workspace_id",
        "resource_id",
        "raw_bytes_hex",
        "opaque_blob_id",
    ] {
        check(
            schema["properties"][field]["type"] == "string",
            format!("CommitmentResponse.{field} must be a string"),
        )?;
    }
    for field in ["blob_sha256_hex", "prev_blob_sha256_hex"] {
        let prop = &schema["properties"][field];
        check(
            prop["type"] == "string" && prop["pattern"] == "^[0-9a-f]{64}$",
            format!("CommitmentResponse.{field} must be 64-char lowercase hex"),
        )?;
    }
    for field in ["revision", "key_version", "authority_seq"] {
        check(
            schema["properties"][field]["type"] == "integer",
            format!("CommitmentResponse.{field} must be an integer"),
        )?;
    }

    // GET commitment documents `limit` and `after_revision` query parameters
    // with the exact documented bounds.
    let params = doc["paths"]["/v1/workspaces/{id}/resources/{res}/commitment"]["get"]
        ["parameters"]
        .as_array()
        .ok_or_else(|| fail("GET commitment missing parameters array"))?;
    let mut limit_param: Option<&Value> = None;
    let mut after_param: Option<&Value> = None;
    for param in params {
        match param["name"].as_str() {
            Some("limit") => {
                check(
                    limit_param.is_none(),
                    "duplicate limit query parameter documented",
                )?;
                limit_param = Some(param);
            }
            Some("after_revision") => {
                check(
                    after_param.is_none(),
                    "duplicate after_revision query parameter documented",
                )?;
                after_param = Some(param);
            }
            _ => {}
        }
    }
    let limit_param = limit_param.ok_or_else(|| fail("GET commitment missing limit parameter"))?;
    let after_param =
        after_param.ok_or_else(|| fail("GET commitment missing after_revision parameter"))?;
    for param in [limit_param, after_param] {
        check(
            param["in"] == "query",
            "pagination parameters must be query parameters",
        )?;
        check(
            param["required"] == false,
            "pagination parameters must be optional",
        )?;
        check(
            param["schema"]["type"] == "integer",
            "pagination parameters must be integers",
        )?;
    }
    check(
        limit_param["schema"]["minimum"] == 1
            && limit_param["schema"]["maximum"] == veil_server::store::MAX_COMMITMENT_PAGE_LIMIT
            && limit_param["schema"]["default"] == veil_server::store::DEFAULT_COMMITMENT_PAGE_LIMIT,
        "limit must document minimum 1, maximum MAX_COMMITMENT_PAGE_LIMIT, default DEFAULT_COMMITMENT_PAGE_LIMIT",
    )?;
    check(
        after_param["schema"]["minimum"] == 1,
        "after_revision must document minimum 1",
    )?;
    Ok(())
}

/// The EXACT documented HTTP response status set for every mounted
/// `(method, path)` route, derived from the handler contracts in
/// `veil_server::http` (not from substring heuristics). An empty slice means
/// the route is not pinned by the table — tests must fail closed on that.
/// Lookup is case-insensitive on the HTTP method because `mounted_routes()`
/// returns lowercase method names.
fn expected_response_statuses(method: &str, path: &str) -> &'static [&'static str] {
    match (method.to_ascii_uppercase().as_str(), path) {
        ("POST", "/v1/keys/rotate") => &["200", "400", "401", "403", "409"],
        ("POST", "/v1/workspaces/{id}/authority") => &["200", "400", "401", "403", "409"],
        ("POST", "/v1/workspaces/{id}/wkek-commitment") => &["200", "400", "401", "403", "409"],
        ("GET", "/v1/workspaces/{id}/wkek-commitment") => &["200", "400", "401", "403", "404"],
        ("POST", "/v1/workspaces/{id}/rotate-wkek") => &["200", "400", "401", "403", "404", "409"],
        ("POST", "/v1/workspaces/{id}/wkek-epoch") => &["201", "400", "401", "403", "409"],
        ("GET", "/v1/workspaces/{id}/wkek-epoch") => &["200", "400", "401", "403", "404"],
        // Idempotent recovery mutation: 404 when the workspace has no epoch,
        // 200 otherwise — never 409 (verified over HTTP by
        // `backend_matrix_http_keyvault_lifecycle_end_to_end` and
        // `backend_matrix_http_keys_rotate_staleness_enforcement`).
        ("POST", "/v1/workspaces/{id}/wkek-epoch/stale") => &["200", "400", "401", "403", "404"],
        ("GET", "/v1/workspaces/{id}/roles") => &["200", "400", "401", "403", "404"],
        ("PUT", "/v1/workspaces/{id}/roles") => &["400", "401", "403", "404", "409"],
        ("PUT", "/v1/workspaces/{id}/resources/{res}") => &["201", "400", "401", "403", "409"],
        ("GET", "/v1/workspaces/{id}/resources/{res}") => &["200", "400", "401", "403", "404"],
        ("POST", "/v1/workspaces/{id}/resources/{res}/envelopes") => {
            &["204", "400", "401", "403", "404", "409"]
        }
        ("GET", "/v1/workspaces/{id}/resources/{res}/envelopes/{epoch}/{device_id}") => {
            &["200", "400", "401", "403", "404"]
        }
        ("POST", "/v1/workspaces/{id}/resources/{res}/commitment") => {
            &["200", "400", "401", "403", "404", "409"]
        }
        ("GET", "/v1/workspaces/{id}/resources/{res}/commitment") => {
            &["200", "400", "401", "403", "404"]
        }
        // Issue #91 — identity routes documented in docs/openapi/veil-server-v1.json.
        // Issue #91 — identity root pinning: 201 on success, 400 for malformed
        // input, 409 when a conflicting root_pk is already pinned TOFU.
        ("POST", "/v1/identity/root") => &["201", "400", "401", "403", "409"],
        // Issue #91 — signed DeviceRosterStatement persistence: 404 when the
        // user root is unpinned, 403 on failed strict Ed25519 verification,
        // 409 on a non-monotonic roster_seq or root-generation mismatch.
        ("POST", "/v1/identity/roster") => &["201", "400", "401", "403", "404", "409"],
        // Issue #91 — latest verified roster read: 404 when unknown.
        ("GET", "/v1/identity/roster/{user}") => &["200", "400", "401", "403", "404"],
        // Issue #76 — Argon2id registration: 201 on success, 400 for malformed
        // input, 401/403 reserved by the global 400/401/403 rule, 409 on a
        // duplicate handle, 429 when the per-IP/per-handle failure budget is
        // exhausted.
        ("POST", "/v1/auth/register") => &["201", "400", "401", "403", "409", "429"],
        // Issue #76 — Argon2id login: 200 on success, 400 for malformed input,
        // 401 on a wrong password or unknown handle (no existence oracle),
        // 403 reserved by the global 400/401/403 rule, 429 when the failure
        // budget is exhausted.
        ("POST", "/v1/auth/login") => &["200", "400", "401", "403", "429"],
        // Issue #76 — session rotation: 200 on success, 400 for a malformed
        // body, 401 when the presented session token is missing/expired, 403
        // reserved by the global 400/401/403 rule.
        ("POST", "/v1/auth/refresh") => &["200", "400", "401", "403"],
        // Issue #76 — session revocation: 204 on success, 400 for a
        // malformed body, 401 when the session token is missing/expired, 403
        // reserved by the global 400/401/403 rule.
        ("POST", "/v1/auth/logout") => &["204", "400", "401", "403"],
        // Issue #76 — TOTP seed mint: 200 on success, 400 for a malformed
        // body, 401 when the session token is missing/expired, 403 reserved by
        // the global 400/401/403 rule.
        ("POST", "/v1/auth/totp/enroll") => &["200", "400", "401", "403"],
        // Issue #76 — TOTP enrollment confirmation: 200 on success, 400 for a
        // malformed body, 401 when the session token is missing/expired, 403
        // reserved by the global 400/401/403 rule.
        ("POST", "/v1/auth/totp/confirm") => &["200", "400", "401", "403"],
        // Issue #76 — step-up token mint: 200 on success, 400 for a malformed
        // body or out-of-bounds TTL, 401 when the session token is
        // missing/expired, 403 reserved by the global 400/401/403 rule.
        ("POST", "/v1/auth/totp/step-up") => &["200", "400", "401", "403"],
        _ => &[],
    }
}

#[tokio::test]
async fn live_router_mounts_every_route_in_mounted_routes() -> TestResult {
    let store = Arc::new(InMemoryKeyVaultStore::new()) as Arc<dyn DynKeyVaultStore>;
    let identity = Arc::new(InMemoryIdentityStore::new()) as Arc<dyn DynIdentityStore>;
    let router = app_with_identity(Arc::clone(&store), Arc::clone(&identity))?;
    for (method, template) in mounted_routes() {
        let uri = template
            .replace("{id}", "ws-probe")
            .replace("{res}", "res-probe")
            .replace("{epoch}", "1")
            .replace("{device_id}", &hex_encode(&[0x77u8; 32]));
        let req = req_builder(method, &uri)
            .body(Body::empty())
            .map_err(|_| fail("build probe request"))?;
        let (status, body) = send(router.clone(), req).await?;
        assert_status_and_error(status, &body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Client-side hybrid KEM unwrap checks (wrong recipient key & wrong AAD/HKDF)
// ---------------------------------------------------------------------------

#[test]
fn wrong_recipient_key_and_wrong_aad_fail_client_side_unwrap() -> TestResult {
    let recipient =
        HybridRecipientKeypair::generate().map_err(|_| fail("generate recipient keypair"))?;
    let wrong = HybridRecipientKeypair::generate().map_err(|_| fail("generate wrong keypair"))?;
    let recipient_pk = recipient
        .public_key()
        .map_err(|_| fail("derive recipient public key"))?;
    let plaintext = [0x5au8; 32];
    let aad = b"ws=ws1;epoch=1;device=dev1";
    let wrong_aad = b"ws=ws1;epoch=2;device=dev1";

    let envelope = wrap_key(&recipient_pk, &plaintext, aad).map_err(|_| fail("wrap key"))?;
    let unwrapped = unwrap_key(&recipient, &envelope, aad, UnwrapPolicy::HybridOnly)
        .map_err(|_| fail("unwrap with matching key and aad"))?;
    check(unwrapped.as_slice() == plaintext, "unwrapped key mismatch")?;

    check(
        unwrap_key(&wrong, &envelope, aad, UnwrapPolicy::HybridOnly).is_err(),
        "wrong recipient key must fail closed",
    )?;
    check(
        unwrap_key(&recipient, &envelope, wrong_aad, UnwrapPolicy::HybridOnly).is_err(),
        "wrong AAD/HKDF binding must fail closed",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Dual-backend matrix harness: InMemory (always) + PostgreSQL (when DATABASE_URL set)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Backend {
    InMemory,
    Postgres,
}

impl Backend {
    fn label(self) -> &'static str {
        match self {
            Backend::InMemory => "inmemory",
            Backend::Postgres => "postgres",
        }
    }
}

/// Read `DATABASE_URL` fail-closed: `VarError::NotUnicode` always fails;
/// `VarError::NotPresent` fails when `VEIL_REQUIRE_POSTGRES=1` or `CI=true`,
/// mirroring `tests/key_vault_conformance.rs::database_url()` so CI can never
/// silently skip PostgreSQL coverage.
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

async fn backend_stores() -> TestResult<Vec<(Backend, Stores)>> {
    let mut stores: Vec<(Backend, Stores)> = vec![(
        Backend::InMemory,
        Stores {
            kv: Arc::new(InMemoryKeyVaultStore::new()),
            id: Arc::new(InMemoryIdentityStore::new()),
        },
    )];
    if let Some(url) = database_url()? {
        let pg = PostgresKeyVaultStore::connect(&url).await?;
        let pg_id = PostgresIdentityStore::from_pool(pg.pool().clone());
        stores.push((
            Backend::Postgres,
            Stores {
                kv: Arc::new(pg),
                id: Arc::new(pg_id),
            },
        ));
    }
    Ok(stores)
}

async fn run_backend_matrix<F>(name: &str, body: F) -> TestResult
where
    F: Fn(
        Arc<dyn DynKeyVaultStore>,
        Arc<dyn DynIdentityStore>,
    ) -> Pin<Box<dyn Future<Output = TestResult> + Send>>,
{
    for (backend, store, identity) in backend_store_pairs().await? {
        body(store, identity)
            .await
            .map_err(|e| fail(format!("[{name} on {}] {e}", backend.label())))?;
    }
    Ok(())
}

type BackendStoreEntry = (
    Backend,
    Arc<dyn DynKeyVaultStore>,
    Arc<dyn DynIdentityStore>,
);

async fn backend_store_pairs() -> TestResult<Vec<BackendStoreEntry>> {
    let mut stores: Vec<BackendStoreEntry> = vec![(
        Backend::InMemory,
        Arc::new(InMemoryKeyVaultStore::new()),
        Arc::new(InMemoryIdentityStore::new()),
    )];
    if let Some(url) = database_url()? {
        let pg = PostgresKeyVaultStore::connect(&url).await?;
        let identity = PostgresIdentityStore::from_pool(pg.pool().clone());
        stores.push((Backend::Postgres, Arc::new(pg), Arc::new(identity)));
    }
    Ok(stores)
}

async fn run_backend_matrix_with_identity<F>(name: &str, body: F) -> TestResult
where
    F: Fn(
        Arc<dyn DynKeyVaultStore>,
        Arc<dyn DynIdentityStore>,
    ) -> Pin<Box<dyn Future<Output = TestResult> + Send>>,
{
    for (backend, store, identity) in backend_store_pairs().await? {
        body(store, identity)
            .await
            .map_err(|e| fail(format!("[{name} on {}] {e}", backend.label())))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP handler tests across InMemory and PostgreSQL
// ---------------------------------------------------------------------------

#[tokio::test]
async fn http_auth_headers_fail_closed_with_401_and_403() -> TestResult {
    run_backend_matrix("http_auth_headers", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let uri = format!("/v1/workspaces/{}/roles", wid.as_str());

            // Missing Authorization header -> 401 UNAUTHORIZED
            let req = req_builder("GET", &uri)
                .body(Body::empty())
                .map_err(|_| fail("build missing auth req"))?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;

            // Malformed Authorization header -> 401 UNAUTHORIZED
            let req = req_builder("GET", &uri)
                .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
                .body(Body::empty())
                .map_err(|_| fail("build malformed auth req"))?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;

            // Duplicate Authorization header -> 401 UNAUTHORIZED
            let req = req_builder("GET", &uri)
                .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
                .header(header::AUTHORIZATION, format!("Bearer {BEARER}"))
                .body(Body::empty())
                .map_err(|_| fail("build duplicate auth req"))?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;

            // Wrong bearer token -> 403 VERIFICATION_FAILED
            let req = req_builder("GET", &uri)
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .map_err(|_| fail("build wrong token req"))?;
            let (status, body) = send(app_with_identity(store, identity)?, req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_path_traversal_and_oversized_body_are_400() -> TestResult {
    run_backend_matrix("http_input_bounds", |store, identity| {
        Box::pin(async move {
            // Path traversal workspace ID -> 400 INVALID_INPUT
            let req = authed_req("GET", "/v1/workspaces/..%2F..%2Fetc/roles", Body::empty())?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Path traversal resource ID -> 400 INVALID_INPUT
            let wid = unique_workspace_id()?;
            let req = authed_req(
                "POST",
                &format!(
                    "/v1/workspaces/{}/resources/..%2Fsecret-note/envelopes",
                    wid.as_str()
                ),
                Body::from("{}"),
            )?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Oversized request body -> 400 INVALID_INPUT
            let oversized = vec![b'a'; MAX_BODY_BYTES + 1];
            let req = authed_req(
                "POST",
                &format!("/v1/workspaces/{}/authority", wid.as_str()),
                Body::from(oversized),
            )?;
            let (status, body) = send(app_with_identity(store, identity)?, req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_authority_statement_verification_and_monotonicity() -> TestResult {
    run_backend_matrix_with_identity("http_authority_statement", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_identity(&router).await?;
            let other_wid = unique_workspace_id()?;
            let auth_uri = format!("/v1/workspaces/{}/authority", wid.as_str());
            let roles_uri = format!("/v1/workspaces/{}/roles", wid.as_str());

            // Non-hex input -> 400 INVALID_INPUT
            let req = authed_req("POST", &auth_uri, Body::from("not-hex!"))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Forged bytes -> 403 VERIFICATION_FAILED
            let forged = hex_encode(&[0u8; 64]);
            let req = authed_req("POST", &auth_uri, Body::from(forged))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            let valid = signed_authority_bytes(wid.as_str(), 1)?;

            // Truncated -> 403 VERIFICATION_FAILED
            let req = authed_req(
                "POST",
                &auth_uri,
                Body::from(hex_encode(&valid[..valid.len() - 1])),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Trailing byte -> 403 VERIFICATION_FAILED
            let mut trailing = valid.clone();
            trailing.push(0x00);
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&trailing)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Wrong signer key -> 403 VERIFICATION_FAILED
            let wrong_key = signed_authority_bytes_with(&other_signer(), wid.as_str(), 1)?;
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&wrong_key)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Malleable high-S Ed25519 signature -> 403 VERIFICATION_FAILED
            let malleable = malleable_high_s_authority_bytes(wid.as_str(), 1)?;
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&malleable)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Wrong workspace binding -> 403 VERIFICATION_FAILED
            let wrong_ws = signed_authority_bytes(other_wid.as_str(), 1)?;
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&wrong_ws)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Pre-authority PUT /roles -> 404 NOT_FOUND (legacy unsigned
            // mutation surface unavailable before authority bootstrap).
            let req = authed_req("PUT", &roles_uri, Body::from("{}"))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;

            // Valid statement persists and round-trips through GET /roles
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&valid)))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["raw_bytes_hex"] == hex_encode(&valid),
                "post body mismatch",
            )?;

            let req = authed_req("GET", &roles_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["raw_bytes_hex"] == hex_encode(&valid),
                "roles body mismatch",
            )?;

            // Post-authority PUT /roles -> 409 SIGNED_AUTHORITY_REQUIRED
            // (legacy unsigned role mutations are permanently locked).
            let req = authed_req("PUT", &roles_uri, Body::from("{}"))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(
                status,
                &body,
                StatusCode::CONFLICT,
                "SIGNED_AUTHORITY_REQUIRED",
            )?;

            // Duplicate authority sequence -> 409 CONFLICT
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&valid)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "CONFLICT")?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_wkek_commitment_and_rotate_routes() -> TestResult {
    run_backend_matrix_with_identity("http_wkek_routes", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_and_authority(&router, &wid).await?;
            let rotate_uri = format!("/v1/workspaces/{}/rotate-wkek", wid.as_str());
            let commit_uri = format!("/v1/workspaces/{}/wkek-commitment", wid.as_str());

            // Empty rotation body -> 400 INVALID_INPUT (no unconditional rotate).
            let req = authed_req("POST", &rotate_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Unknown workspace with valid rotation payload -> 404 NOT_FOUND
            let raw2 = signed_wkek_commitment_bytes(wid.as_str(), 2)?;
            let dev1 = [0x11u8; 32];
            let valid_rotate_body =
                rotate_json_body(&raw2, &[(2, dev1, &[0xde, 0xad, 0xbe, 0xef])]);
            let req = authed_req("POST", &rotate_uri, Body::from(valid_rotate_body.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;

            // Seed epoch 1 (ACTIVE)
            store.create_wkek_epoch(wid.clone()).await?;

            // Empty envelopes list -> 400 INVALID_INPUT
            let empty_envs_body = rotate_json_body(&raw2, &[]);
            let req = authed_req("POST", &rotate_uri, Body::from(empty_envs_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Duplicate device_id -> 400 INVALID_INPUT
            let dup_dev_body = rotate_json_body(&raw2, &[(2, dev1, &[0x01]), (2, dev1, &[0x02])]);
            let req = authed_req("POST", &rotate_uri, Body::from(dup_dev_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Forged commitment in rotation -> 403 VERIFICATION_FAILED
            let forged_rotate_body = rotate_json_body(&[0xbb; 64], &[(2, dev1, &[0x01])]);
            let req = authed_req("POST", &rotate_uri, Body::from(forged_rotate_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Forged wkek-commitment -> 403 VERIFICATION_FAILED
            let req = authed_req("POST", &commit_uri, Body::from(hex_encode(&[0xaa; 64])))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Valid wkek-commitment -> 200
            let raw = signed_wkek_commitment_bytes(wid.as_str(), 1)?;
            let req = authed_req("POST", &commit_uri, Body::from(hex_encode(&raw)))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["raw_bytes_hex"] == hex_encode(&raw),
                "wkek commitment mismatch",
            )?;

            // Duplicate wkek-commitment -> 409 CONFLICT
            let req = authed_req("POST", &commit_uri, Body::from(hex_encode(&raw)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "CONFLICT")?;

            // Mark stale -> wkek-commitment fails with 409 WKEK_EPOCH_STALE
            store.mark_wkek_epoch_stale(wid.clone()).await?;
            let req = authed_req("POST", &commit_uri, Body::from(hex_encode(&raw2)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // Recovery rotation with wrong envelope epoch -> 400 INVALID_INPUT
            // and epoch remains STALE at 1.
            let wrong_epoch_env_body =
                rotate_json_body(&raw2, &[(1, dev1, &[0xde, 0xad, 0xbe, 0xef])]);
            let req = authed_req("POST", &rotate_uri, Body::from(wrong_epoch_env_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;
            let still_stale = store.get_wkek_epoch(wid.clone()).await?;
            check(
                still_stale.epoch == 1
                    && still_stale.status == veil_server::types::WkekEpochStatus::Stale,
                "rejected rotation must not advance epoch",
            )?;

            // Recovery rotation from STALE with valid commitment + envelope ->
            // 200 epoch 2 ACTIVE, atomically persists commitment and envelope.
            let req = authed_req("POST", &rotate_uri, Body::from(valid_rotate_body))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["epoch"] == 2, "expected epoch 2")?;
            check(json["status"] == "ACTIVE", "expected ACTIVE status")?;
            let persisted_env = store.get_wkek_envelope(wid.clone(), 2, &dev1).await?;
            check(
                persisted_env.envelope_bytes == vec![0xde, 0xad, 0xbe, 0xef],
                "rotation must atomically persist the WKEK(v+1) envelope",
            )?;
            let persisted_commitments = store.get_wkek_epoch_commitments(wid).await?;
            check(
                persisted_commitments.len() == 2 && persisted_commitments[1].raw_bytes == raw2,
                "rotation must atomically persist the signed WkekEpochCommitment",
            )?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_blob_commitment_cas_and_staleness() -> TestResult {
    run_backend_matrix_with_identity("http_blob_commitment", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_and_authority(&router, &wid).await?;
            let rid = unique_resource_id()?;
            let uri = format!(
                "/v1/workspaces/{}/resources/{}/commitment",
                wid.as_str(),
                rid.as_str()
            );
            let _zero_hex = hex_encode(&[0u8; 32]);
            let _sha1_hex = hex_encode(&[0x01u8; 32]);
            let _sha2_hex = hex_encode(&[0x02u8; 32]);
            // First commit: revision 1 chains from [0; 32].
            let payload1 = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0x01u8; 32],
                },
            )?;
            // Stale expected_revision probe (0 vs stored 1) -> 409 COMMITMENT_CONFLICT.
            let payload2 = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0x02u8; 32],
                },
            )?;
            // Valid chain continuation: revision 2 must chain from revision 1's
            // blob_sha256 (prev_blob_sha256 chaining enforcement).
            let payload3 = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 2,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0x01u8; 32],
                    blob_sha256: [0x02u8; 32],
                },
            )?;
            // NOTE: the broken-chain probe is built AFTER the first commit
            // succeeds so the resource head is non-[0; 32] and the hash-chaining
            // check (not the [0; 32] revision-1 rule) is what fails closed.

            // Seed epoch + initial resource row. The missing-resource probe must
            // use a statement bound to the MISSING resource id so the pre-lock
            // binding check passes and the store's NOT_FOUND lookup is what
            // fails closed.
            store.create_wkek_epoch(wid.clone()).await?;
            let missing_rid = unique_resource_id()?;
            let missing_payload = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &missing_rid,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0x01u8; 32],
                },
            )?;
            let req = authed_req(
                "POST",
                &format!(
                    "/v1/workspaces/{}/resources/{}/commitment",
                    wid.as_str(),
                    missing_rid.as_str()
                ),
                Body::from(missing_payload),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;

            store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await?;

            // First write wins: 0 -> 1
            let req = authed_req("POST", &uri, Body::from(payload1.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 1, "expected revision 1")?;
            // Issue #62: POST echoes the exact submitted signed wire bytes.
            let post1_hex = json["raw_bytes_hex"]
                .as_str()
                .ok_or_else(|| fail("missing raw_bytes_hex on POST rev 1"))?;
            check(
                post1_hex == hex_encode(&hex_decode(&statement_hex_of(&payload1)?)?),
                "POST rev 1 raw_bytes_hex must equal submitted signed bytes",
            )?;
            let post1_statement = decode_blob_commitment(post1_hex)?;
            check_round_trip_blob_commitment(&post1_statement, &wid, &rid, 1, 1, 1)?;

            // Second write with stale expected_revision -> 409 COMMITMENT_CONFLICT
            let req = authed_req("POST", &uri, Body::from(payload2.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "COMMITMENT_CONFLICT")?;

            // Revision 1 must chain from [0; 32]: a non-zero prev_blob_sha256_hex
            // on a fresh resource fails closed with 409 COMMITMENT_CONFLICT.
            let fresh_rid = unique_resource_id()?;
            store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: fresh_rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await?;
            let fresh_uri = format!(
                "/v1/workspaces/{}/resources/{}/commitment",
                wid.as_str(),
                fresh_rid.as_str()
            );
            let payload_nonzero_prev = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &fresh_rid,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0x01u8; 32],
                    blob_sha256: [0x02u8; 32],
                },
            )?;
            let req = authed_req("POST", &fresh_uri, Body::from(payload_nonzero_prev))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "COMMITMENT_CONFLICT")?;

            // Mismatched prev_blob_sha256 while the stored head is now
            // [0x01; 32]: the statement targets revision 2 with expected_revision
            // 1 (matching the stored revision) but carries a prev digest that
            // does NOT chain from the stored head, so the hash-chaining check is
            // what fails closed with 409 COMMITMENT_CONFLICT.
            let payload_broken_chain = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 2,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0x03u8; 32],
                    blob_sha256: [0x02u8; 32],
                },
            )?;
            let req = authed_req("POST", &uri, Body::from(payload_broken_chain.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "COMMITMENT_CONFLICT")?;

            // Valid chain: revision 1 -> 2 succeeds when revision 2 passes
            // revision 1's new_blob_sha256_hex as prev_blob_sha256_hex.
            let req = authed_req("POST", &uri, Body::from(payload3.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for valid chain rev 2, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 2, "expected revision 2")?;
            // Issue #62: POST rev 2 echoes the exact submitted signed bytes and
            // the decoded transcript round-trips every bound field.
            let post2_hex = json["raw_bytes_hex"]
                .as_str()
                .ok_or_else(|| fail("missing raw_bytes_hex on POST rev 2"))?;
            check(
                post2_hex == hex_encode(&hex_decode(&statement_hex_of(&payload3)?)?),
                "POST rev 2 raw_bytes_hex must equal submitted signed bytes",
            )?;
            let post2_statement = decode_blob_commitment(post2_hex)?;
            check(
                post2_statement.prev_blob_sha256 == [0x01u8; 32],
                "rev 2 chains from rev 1 digest",
            )?;
            check(post2_statement.blob_sha256 == [0x02u8; 32], "rev 2 digest")?;

            // One-way commitment ratchet: re-registering an already-committed
            // resource fails closed with 409 BLOB_COMMITMENT_REQUIRED.
            let ratchet = store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await;
            check(
                ratchet.err().map(ServerError::code) == Some(ErrorCode::BlobCommitmentRequired),
                "re-registering a committed resource must fail with BLOB_COMMITMENT_REQUIRED",
            )?;

            // Regression attempt: expected_revision below the current revision
            // fails closed with 409 COMMITMENT_CONFLICT (one-way ratchet).
            let req = authed_req("POST", &uri, Body::from(payload1.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "COMMITMENT_CONFLICT")?;
            let req = authed_req("POST", &uri, Body::from(payload3.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "COMMITMENT_CONFLICT")?;

            // Mark WKEK epoch stale -> 409 WKEK_EPOCH_STALE. The stale-epoch
            // probe must use a statement whose CAS preconditions still match
            // the stored resource head (expected_revision 2, prev [0x02; 32])
            // so the epoch gate is what fails closed, not the revision check.
            let stale_store = store.clone();
            stale_store.mark_wkek_epoch_stale(wid.clone()).await?;
            let payload_stale_epoch = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 3,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0x02u8; 32],
                    blob_sha256: [0x03u8; 32],
                },
            )?;
            let req = authed_req("POST", &uri, Body::from(payload_stale_epoch))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // Fail-closed key_version == current-epoch binding: after a
            // recovery rotation the current epoch is 2, so a strictly-signed
            // statement carrying key_version 1 (the retired epoch) must fail
            // with 409 WKEK_EPOCH_STALE, while key_version 2 succeeds. The
            // probes target the post-rev-2 head: expected_revision 2 with
            // prev_blob_sha256 [0x02; 32] (revision 1's blob_sha256).
            let rotate_body = rotate_json_body(
                &signed_wkek_commitment_bytes(wid.as_str(), 2)?,
                &[(2, [0x0au8; 32], &[1u8; 8])],
            );
            let req = authed_req(
                "POST",
                &format!("/v1/workspaces/{}/rotate-wkek", wid.as_str()),
                Body::from(rotate_body),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!(
                    "recovery rotation must return exact 200, got {status} with body {}",
                    String::from_utf8_lossy(&body)
                ),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["epoch"] == 2,
                "recovery rotation must advance to epoch 2",
            )?;
            // key_version 1 (retired epoch) vs current epoch 2 -> 409.
            let payload_retired_kv = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 3,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0x02u8; 32],
                    blob_sha256: [0x03u8; 32],
                },
            )?;
            let req = authed_req("POST", &uri, Body::from(payload_retired_kv))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // Valid post-rotation commit: revision 3 / key_version 2 (the
            // current epoch) chaining from revision 2's blob_sha256 succeeds
            // with 200 OK and the persisted revision echoed back.
            let payload_valid_kv2 = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 3,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x02u8; 32],
                    blob_sha256: [0x04u8; 32],
                },
            )?;
            let req = authed_req("POST", &uri, Body::from(payload_valid_kv2.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for valid rev 3 commit, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 3, "expected revision 3")?;
            // Issue #62: POST rev 3 echoes the exact submitted signed bytes.
            let post3_hex = json["raw_bytes_hex"]
                .as_str()
                .ok_or_else(|| fail("missing raw_bytes_hex on POST rev 3"))?;
            check(
                post3_hex == hex_encode(&hex_decode(&statement_hex_of(&payload_valid_kv2)?)?),
                "POST rev 3 raw_bytes_hex must equal submitted signed bytes",
            )?;

            // Issue #62: GET lists commitments ordered by ascending revision
            // with raw_bytes_hex identical to the POST responses.
            let req = authed_req("GET", &uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET commitments, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            let list = json
                .as_array()
                .ok_or_else(|| fail("commitment list array"))?;
            check(list.len() == 3, "commitment chain must hold 3 revisions")?;
            for (idx, expected_rev) in [1u64, 2, 3].into_iter().enumerate() {
                check(
                    list[idx]["revision"] == expected_rev,
                    format!("GET commitments must be ordered by ascending revision at index {idx}"),
                )?;
            }
            check(
                list[0]["raw_bytes_hex"] == post1_hex,
                "GET rev 1 raw_bytes_hex must match POST",
            )?;
            check(
                list[1]["raw_bytes_hex"] == post2_hex,
                "GET rev 2 raw_bytes_hex must match POST",
            )?;
            check(
                list[2]["raw_bytes_hex"] == post3_hex,
                "GET rev 3 raw_bytes_hex must match POST",
            )?;

            // Overflow-safety: expected_revision == u64::MAX must fail closed
            // with a typed 4xx (400/409), never panic or 500.
            let overflow_hex = hex_encode(&signed_blob_commitment_bytes(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 4,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x04u8; 32],
                    blob_sha256: [0x05u8; 32],
                },
            )?);
            let overflow_body = raw_expected_revision_json(u64::MAX, &overflow_hex);
            let req = authed_req("POST", &uri, Body::from(overflow_body))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::BAD_REQUEST || status == StatusCode::CONFLICT,
                format!("u64::MAX expected_revision must yield typed 400/409, got {status}"),
            )?;
            assert_no_leakage(&body)?;

            // -----------------------------------------------------------------
            // Negative-case matrix on POST /commitment: every attacker-controlled
            // body variant must fail closed with an EXACT typed error code.
            // -----------------------------------------------------------------
            let valid_raw = signed_blob_commitment_bytes(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 4,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x04u8; 32],
                    blob_sha256: [0x05u8; 32],
                },
            )?;

            // Legacy unsigned JSON body (pre-statement wire format) -> 400
            // INVALID_INPUT: CommitmentRequest is deny_unknown_fields, so the
            // legacy `prev_blob_sha256_hex`-style body is rejected at parse.
            let legacy_body = format!(
                r#"{{"expected_revision":3,"prev_blob_sha256_hex":"{}","blob_sha256_hex":"{}"}}"#,
                hex_encode(&[0x04u8; 32]),
                hex_encode(&[0x05u8; 32]),
            );
            let req = authed_req("POST", &uri, Body::from(legacy_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Extra unknown JSON property -> 400 INVALID_INPUT.
            let extra_field_body = format!(
                r#"{{"expected_revision":3,"statement_hex":"{}","unexpected_field":1}}"#,
                hex_encode(&valid_raw)
            );
            let req = authed_req("POST", &uri, Body::from(extra_field_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Non-hex statement_hex -> 400 INVALID_INPUT.
            let non_hex_body = r#"{"expected_revision":3,"statement_hex":"not-hex!"}"#.to_owned();
            let req = authed_req("POST", &uri, Body::from(non_hex_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Forged all-zero signature bytes -> 403 VERIFICATION_FAILED.
            let forged_hex = hex_encode(&[0u8; 64]);
            let forged_body =
                format!(r#"{{"expected_revision":3,"statement_hex":"{forged_hex}"}}"#);
            let req = authed_req("POST", &uri, Body::from(forged_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Corrupted (flipped) Ed25519 signature byte -> 403 VERIFICATION_FAILED.
            let corrupted = corrupted_signature_bytes::<
                veil_crypto::signing::BlobFreshnessCommitment,
            >(&valid_raw)?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&corrupted)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Truncated wire bytes -> 403 VERIFICATION_FAILED.
            let truncated = &valid_raw[..valid_raw.len() - 1];
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(truncated)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Trailing extra byte -> 403 VERIFICATION_FAILED.
            let mut trailing = valid_raw.clone();
            trailing.push(0x00);
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&trailing)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Unexpected pq_signature payload under Ed25519 -> 403
            // VERIFICATION_FAILED (strict decoder/verifier rejects it).
            let with_pq = unexpected_pq_signature_bytes(&valid_raw)?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&with_pq)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Malleable high-S (S + L) signature -> 403 VERIFICATION_FAILED
            // (verify_strict rejects S >= L).
            let malleable = malleable_high_s_blob_commitment_bytes(&valid_raw)?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&malleable)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Wrong signer key -> 403 VERIFICATION_FAILED.
            let wrong_key_raw = signed_blob_commitment_bytes(
                &other_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 4,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x04u8; 32],
                    blob_sha256: [0x05u8; 32],
                },
            )?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&wrong_key_raw)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Binding mismatch: statement bound to a DIFFERENT workspace -> 403
            // VERIFICATION_FAILED (pre-lock resolver fails closed).
            let other_wid = unique_workspace_id()?;
            let wrong_ws_raw = signed_blob_commitment_bytes(
                &writer_device_signer(),
                &other_wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 4,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x04u8; 32],
                    blob_sha256: [0x05u8; 32],
                },
            )?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&wrong_ws_raw)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Binding mismatch: statement bound to a DIFFERENT resource -> 403
            // VERIFICATION_FAILED (pre-lock resolver fails closed).
            let other_rid = unique_resource_id()?;
            let wrong_res_raw = signed_blob_commitment_bytes(
                &writer_device_signer(),
                &wid,
                &other_rid,
                BlobCommitmentMeta {
                    revision: 4,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x04u8; 32],
                    blob_sha256: [0x05u8; 32],
                },
            )?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&wrong_res_raw)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Binding mismatch: statement revision != expected_revision + 1
            // (statement carries revision 5 while expected_revision is 3) -> 400
            // INVALID_INPUT.
            let wrong_rev_raw = signed_blob_commitment_bytes(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 5,
                    key_version: 2,
                    authority_seq: 1,
                    prev_blob_sha256: [0x04u8; 32],
                    blob_sha256: [0x05u8; 32],
                },
            )?;
            let req = authed_req(
                "POST",
                &uri,
                Body::from(format!(
                    r#"{{"expected_revision":3,"statement_hex":"{}"}}"#,
                    hex_encode(&wrong_rev_raw)
                )),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // -----------------------------------------------------------------
            // Issue #90 — GET /commitment bounded pagination and the expanded
            // CommitmentResponse schema.
            // -----------------------------------------------------------------
            // Default page: all 3 revisions, ascending, with the full 9-field
            // schema and 64-char lowercase hex chain ratchet.
            let req = authed_req("GET", &uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for default commitment page, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            let list = json
                .as_array()
                .ok_or_else(|| fail("commitment list array"))?;
            check(list.len() == 3, "default page must return the full chain")?;
            for (idx, expected_rev) in [1u64, 2, 3].into_iter().enumerate() {
                let item = &list[idx];
                check(
                    item["revision"] == expected_rev,
                    format!("GET page must be ascending by revision at index {idx}"),
                )?;
                for field in [
                    "workspace_id",
                    "resource_id",
                    "revision",
                    "raw_bytes_hex",
                    "opaque_blob_id",
                    "blob_sha256_hex",
                    "prev_blob_sha256_hex",
                    "key_version",
                    "authority_seq",
                ] {
                    check(
                        item[field].is_string() || item[field].is_u64(),
                        format!("CommitmentResponse item must carry {field}"),
                    )?;
                }
                for field in ["blob_sha256_hex", "prev_blob_sha256_hex"] {
                    let hex = item[field]
                        .as_str()
                        .ok_or_else(|| fail(format!("missing {field}")))?;
                    check(
                        hex.len() == 64
                            && hex
                                .bytes()
                                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                        format!("{field} must be 64-char lowercase hex"),
                    )?;
                }
            }
            // Chain ratchet: rev N+1 prev == rev N blob digest.
            check(
                list[1]["prev_blob_sha256_hex"] == list[0]["blob_sha256_hex"],
                "rev 2 prev digest must equal rev 1 blob digest",
            )?;
            check(
                list[2]["prev_blob_sha256_hex"] == list[1]["blob_sha256_hex"],
                "rev 3 prev digest must equal rev 2 blob digest",
            )?;

            // First page truncated to exactly one row.
            let req = authed_req("GET", &format!("{uri}?limit=1"), Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for limit=1 page, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            let page = json.as_array().ok_or_else(|| fail("page array"))?;
            check(
                page.len() == 1 && page[0]["revision"] == 1,
                "limit=1 must return revision 1 only",
            )?;

            // Cursor continuation: after_revision=1 returns revisions 2 and 3.
            let req = authed_req("GET", &format!("{uri}?after_revision=1"), Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for after_revision=1 page, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            let page = json.as_array().ok_or_else(|| fail("page array"))?;
            check(
                page.len() == 2,
                "after_revision=1 must return revisions 2 and 3",
            )?;
            check(
                page[0]["revision"] == 2 && page[1]["revision"] == 3,
                "cursor continuation ordering",
            )?;

            // Cursor past the last revision -> empty page.
            let req = authed_req("GET", &format!("{uri}?after_revision=3"), Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for past-the-end page, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json.as_array().is_some_and(|arr| arr.is_empty()),
                "cursor past the end must be empty",
            )?;

            // Negative-case matrix: every malformed pagination query fails closed
            // with 400 INVALID_INPUT BEFORE any store call.
            for query in [
                "limit=0",
                "limit=-1",
                "limit=501",
                "limit=abc",
                "limit=",
                "limit=+1",
                "limit=1&limit=2",
                "after_revision=0",
                "after_revision=-1",
                "after_revision=abc",
                "after_revision=",
                "after_revision=9223372036854775808",
                "after_revision=1&after_revision=2",
                "unexpected=1",
                "limit=1&unexpected=1",
                "limit",
            ] {
                let req = authed_req("GET", &format!("{uri}?{query}"), Body::empty())?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;
            }
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_concurrent_commitment_cas_contention_single_winner() -> TestResult {
    run_backend_matrix_with_identity("http_concurrent_cas", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_and_authority(&router, &wid).await?;
            let rid = unique_resource_id()?;
            let uri = format!(
                "/v1/workspaces/{}/resources/{}/commitment",
                wid.as_str(),
                rid.as_str()
            );
            store.create_wkek_epoch(wid.clone()).await?;
            store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await?;

            // 8 concurrent CAS writers all targeting expected_revision: 0.
            const WRITERS: usize = 8;
            let mut set = tokio::task::JoinSet::new();
            for i in 0..WRITERS {
                let router = router.clone();
                let uri = uri.clone();
                let candidate_sha = [u8::try_from(i + 1).unwrap_or(1); 32];
                let body = signed_blob_commitment_json(
                    &writer_device_signer(),
                    &wid,
                    &rid,
                    BlobCommitmentMeta {
                        revision: 1,
                        key_version: 1,
                        authority_seq: 1,
                        prev_blob_sha256: [0u8; 32],
                        blob_sha256: candidate_sha,
                    },
                )?;
                set.spawn(async move {
                    let req = authed_req("POST", &uri, Body::from(body))?;
                    let (status, body) = send(router, req).await?;
                    Ok::<_, TestFailure>((candidate_sha, status, body))
                });
            }

            let mut winners = 0usize;
            let mut winning_sha: Option<[u8; 32]> = None;
            while let Some(joined) = set.join_next().await {
                let (candidate_sha, status, body) =
                    joined.map_err(|_| fail("concurrent CAS task panicked"))??;
                assert_no_leakage(&body)?;
                if status == StatusCode::OK {
                    winners += 1;
                    winning_sha = Some(candidate_sha);
                    let json: Value =
                        serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
                    check(
                        json["revision"] == 1,
                        format!("winner must observe revision 1, got {json}"),
                    )?;
                } else {
                    assert_status_and_error(
                        status,
                        &body,
                        StatusCode::CONFLICT,
                        "COMMITMENT_CONFLICT",
                    )?;
                }
            }
            check(
                winners == 1,
                format!("expected exactly 1 CAS winner, got {winners}"),
            )?;
            let persisted = store.get_resource(wid, rid).await?;
            check(
                persisted.revision == 1 && persisted.head_blob_sha256 == winning_sha,
                "read-back after CAS contention must match the single winner's revision and hash",
            )?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_envelope_routes_enforce_epoch_and_validation() -> TestResult {
    run_backend_matrix("http_envelopes", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let rid = unique_resource_id()?;
            let uri = format!(
                "/v1/workspaces/{}/resources/{}/envelopes",
                wid.as_str(),
                rid.as_str()
            );

            // Malformed JSON -> 400 INVALID_INPUT
            let req = authed_req("POST", &uri, Body::from("not-json"))?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            store.create_wkek_epoch(wid.clone()).await?;
            store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await?;
            let device_hex = hex_encode(&[0x77u8; 32]);
            let epoch1_body = format!(
                r#"{{"epoch":1,"device_id_hex":"{device_hex}","envelope_bytes_hex":"aabb"}}"#
            );

            // Current epoch -> 204 NO_CONTENT
            let req = authed_req("POST", &uri, Body::from(epoch1_body.clone()))?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            check(
                status == StatusCode::NO_CONTENT && body.is_empty(),
                format!("expected empty 204, got {status}"),
            )?;

            // Rotate to epoch 2 -> epoch 1 envelope is superseded (409 WKEK_EPOCH_STALE)
            store
                .rotate_wkek_epoch(&rotation_payload(&wid, 1, 1)?)
                .await?;
            let req = authed_req("POST", &uri, Body::from(epoch1_body))?;
            let (status, body) = send(app_with_identity(store, identity)?, req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;
            Ok(())
        })
    })
    .await
}

/// Cross-resource DEK envelope isolation and ratchet integrity, strictly over
/// HTTP: an envelope for an unregistered resource fails closed with
/// `404 NOT_FOUND` WITHOUT mutating the committed sibling resource or the
/// workspace WKEK rotation envelope; a sibling resource write never mutates the
/// committed resource; and a duplicate `(workspace, resource, epoch, device)`
/// replay fails closed with `409 CONFLICT`.
#[tokio::test]
async fn http_envelope_resource_isolation_and_duplicate_replay() -> TestResult {
    run_backend_matrix_with_identity("http_envelope_resource_isolation", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_and_authority(&router, &wid).await?;
            let rid_a = unique_resource_id()?;
            let rid_b = unique_resource_id()?;
            let rid_ghost = unique_resource_id()?;
            let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
            let res_a_uri = format!(
                "/v1/workspaces/{}/resources/{}",
                wid.as_str(),
                rid_a.as_str()
            );
            let res_b_uri = format!(
                "/v1/workspaces/{}/resources/{}",
                wid.as_str(),
                rid_b.as_str()
            );
            let ghost_uri = format!(
                "/v1/workspaces/{}/resources/{}",
                wid.as_str(),
                rid_ghost.as_str()
            );

            // Bootstrap the workspace epoch purely over HTTP.
            let req = authed_req("POST", &epoch_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for epoch bootstrap, got {status}"),
            )?;

            // Register sibling `res-A` and commit it (revision 0 -> 1) so the
            // resource-scoped DEK envelope ratchet is one-way locked.
            let req = authed_req("PUT", &res_a_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for res-A registration, got {status}"),
            )?;
            let payload1 = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid_a,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0x01u8; 32],
                },
            )?;
            let req = authed_req(
                "POST",
                &format!("{res_a_uri}/commitment"),
                Body::from(payload1),
            )?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for res-A commitment, got {status}"),
            )?;

            // A WKEK rotation envelope lands in the workspace-scoped namespace
            // via the dedicated recovery rotation route.
            let raw2 = signed_wkek_commitment_bytes(wid.as_str(), 2)?;
            let wkek_device = [0x11u8; 32];
            let rotate_body = rotate_json_body(&raw2, &[(2, wkek_device, &[0xde, 0xad])]);
            let req = authed_req(
                "POST",
                &format!("/v1/workspaces/{}/rotate-wkek", wid.as_str()),
                Body::from(rotate_body),
            )?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for rotate-wkek, got {status}"),
            )?;
            let wkek_before = store
                .get_wkek_envelope(wid.clone(), 2, &wkek_device)
                .await?;
            check(
                wkek_before.envelope_bytes == vec![0xde, 0xad],
                "workspace WKEK rotation envelope must be persisted",
            )?;

            // (1) Unregistered resource -> 404 NOT_FOUND, and NEITHER `res-A`
            // nor the workspace WKEK envelope is mutated.
            let ghost_body = format!(
                r#"{{"epoch":2,"device_id_hex":"{}","envelope_bytes_hex":"00112233"}}"#,
                hex_encode(&[0x77u8; 32])
            );
            let req = authed_req(
                "POST",
                &format!("{ghost_uri}/envelopes"),
                Body::from(ghost_body),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;
            assert_no_leakage(&body)?;
            let ghost_get = format!("{}/envelopes/2/{}", ghost_uri, hex_encode(&[0x77u8; 32]));
            let req = authed_req("GET", &ghost_get, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;
            let res_a_after = store.get_resource(wid.clone(), rid_a.clone()).await?;
            check(
                res_a_after.revision == 1 && res_a_after.head_blob_sha256 == Some([0x01u8; 32]),
                "unregistered-resource write must never mutate res-A",
            )?;
            let wkek_after = store
                .get_wkek_envelope(wid.clone(), 2, &wkek_device)
                .await?;
            check(
                wkek_after.envelope_bytes == vec![0xde, 0xad],
                "unregistered-resource write must never mutate WKEK envelopes",
            )?;

            // (2) Sibling `res-B` write succeeds in its OWN namespace and never
            // mutates the committed `res-A` row.
            let req = authed_req("PUT", &res_b_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for res-B registration, got {status}"),
            )?;
            let res_b_device = [0x88u8; 32];
            let res_b_body = format!(
                r#"{{"epoch":2,"device_id_hex":"{}","envelope_bytes_hex":"beef01"}}"#,
                hex_encode(&res_b_device)
            );
            let req = authed_req(
                "POST",
                &format!("{res_b_uri}/envelopes"),
                Body::from(res_b_body.clone()),
            )?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::NO_CONTENT,
                format!("expected 204 for res-B envelope, got {status}"),
            )?;
            let res_a_after = store.get_resource(wid.clone(), rid_a.clone()).await?;
            check(
                res_a_after.revision == 1 && res_a_after.head_blob_sha256 == Some([0x01u8; 32]),
                "sibling res-B envelope write must never mutate res-A",
            )?;
            let wkek_after = store
                .get_wkek_envelope(wid.clone(), 2, &wkek_device)
                .await?;
            check(
                wkek_after.envelope_bytes == vec![0xde, 0xad],
                "sibling res-B envelope write must never mutate WKEK envelopes",
            )?;

            // (3) Duplicate (workspace, resource, epoch, device) replay ->
            // 409 CONFLICT (immutable insert, never DO UPDATE).
            let req = authed_req(
                "POST",
                &format!("{res_b_uri}/envelopes"),
                Body::from(res_b_body),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "CONFLICT")?;
            assert_no_leakage(&body)?;
            let res_b_get = format!("{}/envelopes/2/{}", res_b_uri, hex_encode(&res_b_device));
            let req = authed_req("GET", &res_b_get, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for res-B envelope read-back, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["envelope_bytes_hex"] == "beef01",
                "rejected replay must leave the original envelope byte-identical",
            )?;
            Ok(())
        })
    })
    .await
}

/// The resource-scoped envelope GET route never discloses the workspace-scoped
/// WKEK rotation envelope namespace: a WKEK rotation envelope written for
/// `(workspace, epoch, device)` is unreachable through
/// `GET /v1/workspaces/{id}/resources/{res}/envelopes/{epoch}/{device_id}`
/// (404 NOT_FOUND for an unregistered resource, and 404 for a registered
/// resource whose tuple was never written).
#[tokio::test]
async fn http_envelope_route_never_discloses_wkek_rotation_envelope() -> TestResult {
    run_backend_matrix_with_identity("http_envelope_wkek_non_disclosure", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_and_authority(&router, &wid).await?;
            let rid = unique_resource_id()?;
            let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
            let res_uri = format!("/v1/workspaces/{}/resources/{}", wid.as_str(), rid.as_str());

            let req = authed_req("POST", &epoch_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for epoch bootstrap, got {status}"),
            )?;

            // Rotate to epoch 2 so a workspace-scoped WKEK(v2) envelope exists.
            let raw2 = signed_wkek_commitment_bytes(wid.as_str(), 2)?;
            let wkek_device = [0x11u8; 32];
            let rotate_body = rotate_json_body(&raw2, &[(2, wkek_device, &[0xde, 0xad])]);
            let req = authed_req(
                "POST",
                &format!("/v1/workspaces/{}/rotate-wkek", wid.as_str()),
                Body::from(rotate_body),
            )?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for rotate-wkek, got {status}"),
            )?;
            let persisted_wkek = store
                .get_wkek_envelope(wid.clone(), 2, &wkek_device)
                .await?;
            check(
                persisted_wkek.envelope_bytes == vec![0xde, 0xad],
                "workspace WKEK rotation envelope must be persisted",
            )?;

            // Unregistered resource: the WKEK envelope is NOT disclosed.
            let wkek_get = format!("{}/envelopes/2/{}", res_uri, hex_encode(&wkek_device));
            let req = authed_req("GET", &wkek_get, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;
            assert_no_leakage(&body)?;

            // Registered resource with no envelope for that tuple: still 404.
            let req = authed_req("PUT", &res_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for resource registration, got {status}"),
            )?;
            let req = authed_req("GET", &wkek_get, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;
            assert_no_leakage(&body)?;

            // A resource-scoped DEK envelope for the SAME epoch/device tuple is
            // returned in its own namespace and never aliases the WKEK bytes.
            let dek_device = [0x77u8; 32];
            let dek_body = format!(
                r#"{{"epoch":2,"device_id_hex":"{}","envelope_bytes_hex":"c0ffee"}}"#,
                hex_encode(&dek_device)
            );
            let req = authed_req(
                "POST",
                &format!("{}/envelopes", res_uri),
                Body::from(dek_body),
            )?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::NO_CONTENT,
                format!("expected 204 for DEK envelope, got {status}"),
            )?;
            let dek_get = format!("{}/envelopes/2/{}", res_uri, hex_encode(&dek_device));
            let req = authed_req("GET", &dek_get, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for DEK envelope read-back, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["envelope_bytes_hex"] == "c0ffee",
                "resource-scoped envelope must be returned verbatim",
            )?;
            // The workspace WKEK envelope is untouched by the resource write.
            let wkek_after = store.get_wkek_envelope(wid, 2, &wkek_device).await?;
            check(
                wkek_after.envelope_bytes == vec![0xde, 0xad],
                "resource-scoped write must never mutate the WKEK envelope",
            )?;
            Ok(())
        })
    })
    .await
}

/// L4-before-L5 ordering over HTTP: an absent or superseded WKEK epoch fails
/// closed with `409 WKEK_EPOCH_STALE` even for an unregistered resource — the
/// epoch gate is evaluated before the resource existence lookup, so a
/// non-existent resource never leaks a `404` for an unbootstrapped workspace.
#[tokio::test]
async fn http_envelope_epoch_gate_precedes_resource_lookup() -> TestResult {
    run_backend_matrix("http_envelope_epoch_gate_order", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let rid = unique_resource_id()?;
            // `wid_ws` already yields the full envelopes collection URI.
            let ghost_uri = wid_ws(&wid, &rid);

            // (a) Absent epoch -> 409 WKEK_EPOCH_STALE (never 404).
            let body = format!(
                r#"{{"epoch":1,"device_id_hex":"{}","envelope_bytes_hex":"aabb"}}"#,
                hex_encode(&[0x77u8; 32])
            );
            let (status, resp) = {
                let req = authed_req("POST", &ghost_uri, Body::from(body.clone()))?;
                send(
                    app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                    req,
                )
                .await?
            };
            assert_status_and_error(status, &resp, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;
            assert_no_leakage(&resp)?;

            // Bootstrap epoch 1: the unregistered lookup now surfaces as
            // 404 NOT_FOUND (L4 gate passes, L5 existence lookup fails closed).
            let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
            let (status, _body) = {
                let req = authed_req("POST", &epoch_uri, Body::empty())?;
                send(
                    app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                    req,
                )
                .await?
            };
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for epoch bootstrap, got {status}"),
            )?;
            let (status, resp) = {
                let req = authed_req("POST", &ghost_uri, Body::from(body.clone()))?;
                send(
                    app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                    req,
                )
                .await?
            };
            assert_status_and_error(status, &resp, StatusCode::NOT_FOUND, "NOT_FOUND")?;
            assert_no_leakage(&resp)?;
            // (b) Superseded epoch (rotate to 2, then replay epoch 1) ->
            // 409 WKEK_EPOCH_STALE even though the resource is registered.
            let rid_a = unique_resource_id()?;
            let res_uri = format!(
                "/v1/workspaces/{}/resources/{}",
                wid.as_str(),
                rid_a.as_str()
            );
            let (status, _body) = {
                let req = authed_req("PUT", &res_uri, Body::empty())?;
                send(
                    app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                    req,
                )
                .await?
            };
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for resource registration, got {status}"),
            )?;
            let (status, _body) = {
                let req = authed_req(
                    "POST",
                    &format!("{}/envelopes", res_uri),
                    Body::from(body.clone()),
                )?;
                send(
                    app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                    req,
                )
                .await?
            };
            check(
                status == StatusCode::NO_CONTENT,
                format!("expected 204 for epoch-1 envelope, got {status}"),
            )?;
            store
                .rotate_wkek_epoch(&rotation_payload(&wid, 1, 1)?)
                .await?;
            let (status, resp) = {
                let req = authed_req("POST", &format!("{}/envelopes", res_uri), Body::from(body))?;
                send(
                    app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                    req,
                )
                .await?
            };
            assert_status_and_error(status, &resp, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;
            assert_no_leakage(&resp)?;
            Ok(())
        })
    })
    .await
}

fn wid_ws(wid: &WorkspaceId, rid: &ResourceId) -> String {
    format!(
        "/v1/workspaces/{}/resources/{}/envelopes",
        wid.as_str(),
        rid.as_str()
    )
}

#[tokio::test]
async fn http_invalid_utf8_path_segment_fails_closed_json() -> TestResult {
    run_backend_matrix("http_invalid_utf8_path", |store, identity| {
        Box::pin(async move {
            let uri = "/v1/workspaces/%FF/roles";

            // Unauthenticated -> 401 UNAUTHORIZED JSON (auth middleware runs
            // before path extraction; never Axum's plaintext rejection).
            let req = req_builder("GET", uri)
                .body(Body::empty())
                .map_err(|_| fail("build unauth %FF req"))?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;

            // Authenticated -> fail-closed JSON 400 INVALID_INPUT. The handler
            // takes `Result<Path<..>, PathRejection>` so Axum's rejection is
            // mapped through `From<PathRejection> for ServerError` — the body
            // is always the JSON `{ "error": "INVALID_INPUT" }`, never Axum's
            // plaintext rejection.
            let req = authed_req("GET", uri, Body::empty())?;
            let (status, body) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Invalid-UTF-8 path on the two-parameter route fails closed too.
            let uri2 = "/v1/workspaces/%FF/resources/%FE/commitment";
            let req = authed_req("POST", uri2, Body::from("{}"))?;
            let (status, body) = send(app_with_identity(store, identity)?, req).await?;
            assert_status_and_error(status, &body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn http_envelope_rejects_zero_epoch_and_empty_envelope_bytes() -> TestResult {
    run_backend_matrix("http_envelope_input_bounds", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let rid = unique_resource_id()?;
            let uri = format!(
                "/v1/workspaces/{}/resources/{}/envelopes",
                wid.as_str(),
                rid.as_str()
            );
            store.create_wkek_epoch(wid.clone()).await?;
            let device_hex = hex_encode(&[0x77u8; 32]);

            // epoch == 0 -> 400 INVALID_INPUT
            let body = format!(
                r#"{{"epoch":0,"device_id_hex":"{device_hex}","envelope_bytes_hex":"aabb"}}"#
            );
            let req = authed_req("POST", &uri, Body::from(body))?;
            let (status, resp) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &resp, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

            // Empty envelope_bytes_hex -> 400 INVALID_INPUT
            let body =
                format!(r#"{{"epoch":1,"device_id_hex":"{device_hex}","envelope_bytes_hex":""}}"#);
            let req = authed_req("POST", &uri, Body::from(body))?;
            let (status, resp) = send(
                app_with_identity(Arc::clone(&store), Arc::clone(&identity))?,
                req,
            )
            .await?;
            assert_status_and_error(status, &resp, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;
            Ok(())
        })
    })
    .await
}

// ---------------------------------------------------------------------------
// Direct DynKeyVaultStore dual-backend parity matrix
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backend_matrix_authority_statement_flow() -> TestResult {
    run_backend_matrix("authority_statement_flow", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let bytes = signed_authority_bytes(wid.as_str(), 1)?;
            let record = store
                .put_authority_statement(
                    &AuthorityStatementRecord {
                        workspace_id: wid.clone(),
                        raw_bytes: bytes.clone(),
                    },
                    &signer_pk(),
                )
                .await?;
            check(record.raw_bytes == bytes, "stored authority bytes mismatch")?;
            let fetched = store.get_authority_statement(wid.clone()).await?;
            check(
                fetched.raw_bytes == bytes,
                "fetched authority bytes mismatch",
            )?;
            check(
                store.has_verified_authority(wid).await?,
                "expected has_verified_authority == true",
            )?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn backend_matrix_blob_commitment_cas_chain() -> TestResult {
    run_backend_matrix("blob_commitment_cas_chain", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let rid = unique_resource_id()?;
            store.create_wkek_epoch(wid.clone()).await?;
            let stored = store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await?;
            check(stored.revision == 0, "expected initial revision 0")?;

            let committed = store
                .commit_blob_freshness(&BlobFreshnessCommitmentInput {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    expected_revision: 0,
                    statement_raw_bytes: signed_blob_commitment_bytes(
                        &authority_signer(),
                        &wid,
                        &rid,
                        BlobCommitmentMeta {
                            revision: 1,
                            key_version: 1,
                            authority_seq: 1,
                            prev_blob_sha256: [0u8; 32],
                            blob_sha256: [0x01u8; 32],
                        },
                    )?,
                    expected_signer_pk: signer_pk(),
                })
                .await?;
            check(committed.revision == 1, "expected committed revision 1")?;

            let stale = store
                .commit_blob_freshness(&BlobFreshnessCommitmentInput {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    expected_revision: 0,
                    statement_raw_bytes: signed_blob_commitment_bytes(
                        &authority_signer(),
                        &wid,
                        &rid,
                        BlobCommitmentMeta {
                            revision: 1,
                            key_version: 1,
                            authority_seq: 1,
                            prev_blob_sha256: [0u8; 32],
                            blob_sha256: [0x02u8; 32],
                        },
                    )?,
                    expected_signer_pk: signer_pk(),
                })
                .await;
            check(stale.is_err(), "stale CAS must fail closed")?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn backend_matrix_wkek_epoch_rotation() -> TestResult {
    run_backend_matrix("wkek_epoch_rotation", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            let epoch = store.create_wkek_epoch(wid.clone()).await?;
            check(epoch.epoch == 1, "expected initial epoch 1")?;
            let rotated = store
                .rotate_wkek_epoch(&rotation_payload(&wid, 1, 1)?)
                .await?;
            check(rotated.epoch == 2, "expected rotated epoch 2")?;
            let current = store.get_wkek_epoch(wid).await?;
            check(current.epoch == 2, "expected current epoch 2")?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn backend_matrix_wrapped_key_envelope_round_trip() -> TestResult {
    run_backend_matrix("wrapped_key_envelope_round_trip", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            store.create_wkek_epoch(wid.clone()).await?;
            let device = [0x99u8; 32];
            let rid = unique_resource_id()?;
            store
                .put_resource(&OpaqueResource {
                    workspace_id: wid.clone(),
                    resource_id: rid.clone(),
                    head_blob_sha256: None,
                    revision: 0,
                })
                .await?;
            store
                .put_wrapped_key_envelope(
                    &WrappedKeyEnvelope {
                        workspace_id: wid.clone(),
                        epoch: 1,
                        device_id: device,
                        envelope_bytes: vec![0xaa, 0xbb],
                    },
                    &rid,
                )
                .await?;
            let fetched = store.get_wrapped_key_envelope(wid, rid, 1, &device).await?;
            check(
                fetched.envelope_bytes == vec![0xaa, 0xbb],
                "envelope bytes mismatch",
            )?;
            Ok(())
        })
    })
    .await
}

#[tokio::test]
async fn backend_matrix_wkek_epoch_commitment_flow() -> TestResult {
    run_backend_matrix("wkek_epoch_commitment_flow", |store, identity| {
        Box::pin(async move {
            let wid = unique_workspace_id()?;
            store.create_wkek_epoch(wid.clone()).await?;
            let bytes = signed_wkek_commitment_bytes(wid.as_str(), 1)?;
            let record = WkekEpochCommitmentRecord {
                workspace_id: wid.clone(),
                raw_bytes: bytes.clone(),
            };
            store
                .put_wkek_epoch_commitment(&record, &rotator_dpk())
                .await?;
            let commitments = store.get_wkek_epoch_commitments(wid).await?;
            check(commitments.len() == 1, "expected 1 wkek commitment")?;
            check(
                commitments[0].raw_bytes == bytes,
                "wkek commitment bytes mismatch",
            )?;
            Ok(())
        })
    })
    .await
}

// ---------------------------------------------------------------------------
// HTTP-only KeyVault lifecycle coverage (zero direct store calls in the
// request flows below: every state transition travels through a mounted route,
// so path binding, the L4 staleness gate, and the L5 commitment ratchet are
// exercised exactly as an external client would see them, on BOTH the
// InMemory and PostgreSQL backends via `run_backend_matrix`).
// ---------------------------------------------------------------------------

/// Complete KeyVault lifecycle over HTTP only:
/// `POST /wkek-epoch` -> `POST /authority` -> `POST /wkek-commitment` ->
/// `PUT /resources/{res}` -> `POST /envelopes` -> `POST /commitment` ->
/// GET read-backs -> `POST /wkek-epoch/stale` -> `POST /rotate-wkek`.
#[tokio::test]
async fn backend_matrix_http_keyvault_lifecycle_end_to_end() -> TestResult {
    run_backend_matrix_with_identity("http_keyvault_lifecycle", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_identity(&router).await?;
            let rid = unique_resource_id()?;
            let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
            let authority_uri = format!("/v1/workspaces/{}/authority", wid.as_str());
            let wkek_commit_uri = format!("/v1/workspaces/{}/wkek-commitment", wid.as_str());
            let resource_uri =
                format!("/v1/workspaces/{}/resources/{}", wid.as_str(), rid.as_str());
            let envelope_uri = format!("{resource_uri}/envelopes");
            let commitment_uri = format!("{resource_uri}/commitment");

            // Absent epoch on PUT /resources/{res}: fail closed with the typed
            // 409 WKEK_EPOCH_STALE (never a 404) — the store's atomic L4 gate
            // rejects unbootstrapped workspaces identically to STALE epochs.
            let req = authed_req("PUT", &resource_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // Absent epoch on POST /envelopes: same fail-closed 409 contract.
            let envelope_body = format!(
                r#"{{"epoch":1,"device_id_hex":"{}","envelope_bytes_hex":"deadbeef"}}"#,
                hex_encode(&[0x11u8; 32])
            );
            let req = authed_req("POST", &envelope_uri, Body::from(envelope_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // Epoch reads fail closed with 404 before bootstrap.
            let req = authed_req("GET", &epoch_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::NOT_FOUND, "NOT_FOUND")?;

            // Bootstrap epoch 1 (ACTIVE) over HTTP.
            let req = authed_req("POST", &epoch_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for wkek-epoch bootstrap, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["epoch"] == 1, "expected epoch 1")?;
            check(json["status"] == "ACTIVE", "expected ACTIVE status")?;

            // GET reads the bootstrapped epoch back.
            let req = authed_req("GET", &epoch_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET wkek-epoch, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["epoch"] == 1 && json["status"] == "ACTIVE",
                "epoch read-back",
            )?;

            // Authority statement + WKEK epoch commitment land over HTTP.
            let authority_bytes = signed_authority_bytes(wid.as_str(), 1)?;
            let req = authed_req(
                "POST",
                &authority_uri,
                Body::from(hex_encode(&authority_bytes)),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for authority, got {status}"),
            )?;
            assert_no_leakage(&body)?;

            let wkek_commitment = signed_wkek_commitment_bytes(wid.as_str(), 1)?;
            let req = authed_req(
                "POST",
                &wkek_commit_uri,
                Body::from(hex_encode(&wkek_commitment)),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for wkek-commitment, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json["raw_bytes_hex"] == hex_encode(&wkek_commitment),
                "wkek commitment read-back mismatch",
            )?;
            let req = authed_req("GET", &wkek_commit_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET wkek-commitment, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json.is_array() && json.as_array().is_some_and(|a| a.len() == 1),
                "1 commitment",
            )?;
            check(
                json[0]["raw_bytes_hex"] == hex_encode(&wkek_commitment),
                "GET wkek-commitment list mismatch",
            )?;

            // Resource registration: first PUT -> 201, idempotent re-PUT of an
            // already-registered resource -> 409 BLOB_COMMITMENT_REQUIRED (the
            // store's one-way ratchet admits each opaque resource row exactly
            // once), GET reads it back.
            let req = authed_req("PUT", &resource_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for first resource registration, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 0, "initial revision 0")?;
            check(
                json["head_blob_sha256_hex"] == "",
                "no head blob before first commitment",
            )?;
            let req = authed_req("PUT", &resource_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(
                status,
                &body,
                StatusCode::CONFLICT,
                "BLOB_COMMITMENT_REQUIRED",
            )?;
            let req = authed_req("GET", &resource_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET resource, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 0, "resource read-back revision 0")?;

            // Envelope commit over HTTP, then read back through the new GET
            // envelope route (epoch 1, 32-byte hex device id).
            let device = [0x77u8; 32];
            let envelope_body = format!(
                r#"{{"epoch":1,"device_id_hex":"{}","envelope_bytes_hex":"deadbeef"}}"#,
                hex_encode(&device)
            );
            let req = authed_req("POST", &envelope_uri, Body::from(envelope_body))?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::NO_CONTENT,
                format!("expected 204 for envelope commit, got {status}"),
            )?;
            let envelope_get_uri = format!("{}/envelopes/1/{}", resource_uri, hex_encode(&device));
            let req = authed_req("GET", &envelope_get_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET envelope, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["epoch"] == 1, "envelope read-back epoch")?;
            check(
                json["device_id_hex"] == hex_encode(&device),
                "envelope read-back device id",
            )?;
            check(
                json["envelope_bytes_hex"] == "deadbeef",
                "envelope read-back bytes",
            )?;

            // Blob freshness commitment CAS over HTTP: revision 0 -> 1.
            let payload1 = signed_blob_commitment_json(
                &writer_device_signer(),
                &wid,
                &rid,
                BlobCommitmentMeta {
                    revision: 1,
                    key_version: 1,
                    authority_seq: 1,
                    prev_blob_sha256: [0u8; 32],
                    blob_sha256: [0x01u8; 32],
                },
            )?;
            let req = authed_req("POST", &commitment_uri, Body::from(payload1))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for first commitment, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 1, "commitment advanced to revision 1")?;

            // The resource now carries a head blob over HTTP.
            let req = authed_req("GET", &resource_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET committed resource, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["revision"] == 1, "committed revision 1")?;
            check(
                json["head_blob_sha256_hex"] == hex_encode(&[0x01u8; 32]),
                "committed head blob digest",
            )?;

            // The commitment chain lists exactly one entry over HTTP.
            let req = authed_req("GET", &commitment_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for GET commitments, got {status}"),
            )?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(
                json.is_array() && json.as_array().is_some_and(|a| a.len() == 1),
                "1 blob freshness commitment",
            )?;
            check(json[0]["revision"] == 1, "commitment chain revision")?;

            // Mark stale over HTTP (idempotent: a second call also returns 200).
            let stale_uri = format!("{epoch_uri}/stale");
            let req = authed_req("POST", &stale_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for mark-stale, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["status"] == "STALE", "epoch flipped to STALE")?;
            let req = authed_req("POST", &stale_uri, Body::empty())?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for idempotent mark-stale, got {status}"),
            )?;
            assert_no_leakage(&body)?;

            // Recovery rotation over the dedicated route succeeds even with a
            // STALE epoch and advances to epoch 2 (ACTIVE).
            let rotate_uri = format!("/v1/workspaces/{}/rotate-wkek", wid.as_str());
            let raw2 = signed_wkek_commitment_bytes(wid.as_str(), 2)?;
            let rotate_body = rotate_json_body(&raw2, &[(2, [0x11u8; 32], &[0xde, 0xad])]);
            let req = authed_req("POST", &rotate_uri, Body::from(rotate_body))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for rotate-wkek recovery, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["epoch"] == 2, "rotation advanced to epoch 2")?;
            check(json["status"] == "ACTIVE", "rotation restored ACTIVE")?;
            Ok(())
        })
    })
    .await
}

/// The one-way commitment ratchet is reachable and enforced strictly over HTTP:
/// once a resource carries a committed revision, BOTH `PUT /resources/{res}`
/// and `POST /resources/{res}/envelopes` fail closed with
/// `409 BLOB_COMMITMENT_REQUIRED`. No direct store seeding is used.
#[tokio::test]
async fn backend_matrix_http_blob_commitment_required_ratchet() -> TestResult {
    run_backend_matrix_with_identity(
        "http_blob_commitment_required_ratchet",
        |store, identity| {
            Box::pin(async move {
                let router = app_with_identity(Arc::clone(&store), identity)?;
                let wid = unique_workspace_id()?;
                bootstrap_owner_and_authority(&router, &wid).await?;
                let rid = unique_resource_id()?;
                let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
                let resource_uri =
                    format!("/v1/workspaces/{}/resources/{}", wid.as_str(), rid.as_str());
                let envelope_uri = format!("{resource_uri}/envelopes");
                let commitment_uri = format!("{resource_uri}/commitment");

                // Bootstrap epoch and register the resource purely over HTTP.
                let req = authed_req("POST", &epoch_uri, Body::empty())?;
                let (status, _body) = send(router.clone(), req).await?;
                check(
                    status == StatusCode::CREATED,
                    format!("expected 201 for epoch bootstrap, got {status}"),
                )?;
                let req = authed_req("PUT", &resource_uri, Body::empty())?;
                let (status, _body) = send(router.clone(), req).await?;
                check(
                    status == StatusCode::CREATED,
                    format!("expected 201 for resource registration, got {status}"),
                )?;

                // Commit revision 1 over HTTP so the resource is one-way locked.
                let payload1 = signed_blob_commitment_json(
                    &authority_signer(),
                    &wid,
                    &rid,
                    BlobCommitmentMeta {
                        revision: 1,
                        key_version: 1,
                        authority_seq: 1,
                        prev_blob_sha256: [0u8; 32],
                        blob_sha256: [0x01u8; 32],
                    },
                )?;
                let req = authed_req("POST", &commitment_uri, Body::from(payload1))?;
                let (status, body) = send(router.clone(), req).await?;
                check(
                    status == StatusCode::OK,
                    format!("expected 200 for first commitment, got {status}"),
                )?;
                assert_no_leakage(&body)?;

                // Ratchet via PUT /resources/{res}: 409 BLOB_COMMITMENT_REQUIRED.
                let req = authed_req("PUT", &resource_uri, Body::empty())?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(
                    status,
                    &body,
                    StatusCode::CONFLICT,
                    "BLOB_COMMITMENT_REQUIRED",
                )?;

                // Ratchet via POST /envelopes: 409 BLOB_COMMITMENT_REQUIRED.
                let envelope_body = format!(
                    r#"{{"epoch":1,"device_id_hex":"{}","envelope_bytes_hex":"deadbeef"}}"#,
                    hex_encode(&[0x55u8; 32])
                );
                let req = authed_req("POST", &envelope_uri, Body::from(envelope_body))?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(
                    status,
                    &body,
                    StatusCode::CONFLICT,
                    "BLOB_COMMITMENT_REQUIRED",
                )?;

                // The ratchet persists: reads still work, and a second PUT stays
                // locked with the same typed code.
                let req = authed_req("GET", &resource_uri, Body::empty())?;
                let (status, _body) = send(router.clone(), req).await?;
                check(
                    status == StatusCode::OK,
                    format!("expected 200 for GET committed resource, got {status}"),
                )?;
                let req = authed_req("PUT", &resource_uri, Body::empty())?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(
                    status,
                    &body,
                    StatusCode::CONFLICT,
                    "BLOB_COMMITMENT_REQUIRED",
                )?;
                Ok(())
            })
        },
    )
    .await
}

/// `POST /v1/keys/rotate` staleness enforcement, strictly over HTTP: absent and
/// STALE workspaces fail closed with `409 WKEK_EPOCH_STALE` (never a 404),
/// while a live epoch rotates successfully; a malleable high-S Ed25519
/// commitment is rejected with `403 VERIFICATION_FAILED`.
#[tokio::test]
async fn backend_matrix_http_keys_rotate_staleness_enforcement() -> TestResult {
    run_backend_matrix_with_identity("http_keys_rotate_staleness", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let wid = unique_workspace_id()?;
            bootstrap_owner_and_authority(&router, &wid).await?;
            let keys_rotate_uri = "/v1/keys/rotate";

            // Absent epoch: fail closed with 409 WKEK_EPOCH_STALE (never 404).
            let raw2 = signed_wkek_commitment_bytes(wid.as_str(), 2)?;
            let rotate_body =
                keys_rotate_json_body(&wid, &raw2, &[(2, [0x11u8; 32], &[0xde, 0xad])]);
            let req = authed_req("POST", keys_rotate_uri, Body::from(rotate_body.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // Bootstrap epoch 1 over HTTP, then a VALID rotation succeeds.
            let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
            let req = authed_req("POST", &epoch_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::CREATED,
                format!("expected 201 for epoch bootstrap, got {status}"),
            )?;
            let req = authed_req("POST", keys_rotate_uri, Body::from(rotate_body.clone()))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for keys/rotate on live epoch, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["epoch"] == 2, "keys/rotate advanced to epoch 2")?;
            check(json["status"] == "ACTIVE", "keys/rotate restored ACTIVE")?;

            // Mark the epoch stale over HTTP: keys/rotate fails closed again
            // with the SAME typed 409 WKEK_EPOCH_STALE (unlike the recovery
            // route POST /rotate-wkek, which accepts STALE epochs).
            let stale_uri = format!("{epoch_uri}/stale");
            let req = authed_req("POST", &stale_uri, Body::empty())?;
            let (status, _body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for mark-stale, got {status}"),
            )?;
            let raw3 = signed_wkek_commitment_bytes(wid.as_str(), 3)?;
            let stale_rotate_body =
                keys_rotate_json_body(&wid, &raw3, &[(3, [0x22u8; 32], &[0xbe, 0xef])]);
            let req = authed_req(
                "POST",
                keys_rotate_uri,
                Body::from(stale_rotate_body.clone()),
            )?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::CONFLICT, "WKEK_EPOCH_STALE")?;

            // The recovery route still accepts the STALE epoch (documented
            // behavioural asymmetry between the two rotation entry points).
            let rotate_uri = format!("/v1/workspaces/{}/rotate-wkek", wid.as_str());
            let recovery_body = rotate_json_body(&raw3, &[(3, [0x22u8; 32], &[0xbe, 0xef])]);
            let req = authed_req("POST", &rotate_uri, Body::from(recovery_body))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!("expected 200 for rotate-wkek recovery, got {status}"),
            )?;
            assert_no_leakage(&body)?;
            let json: Value = serde_json::from_slice(&body).map_err(|_| fail("json body"))?;
            check(json["epoch"] == 3, "recovery rotation advanced to epoch 3")?;

            // Malleable high-S Ed25519 commitment on a live epoch ->
            // 403 VERIFICATION_FAILED (strict Ed25519 verification).
            let malleable = malleable_high_s_wkek_commitment_bytes(wid.as_str(), 4)?;
            let malleable_body =
                keys_rotate_json_body(&wid, &malleable, &[(4, [0x33u8; 32], &[0x01])]);
            let req = authed_req("POST", keys_rotate_uri, Body::from(malleable_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            // Corrupted-signature commitment on a live epoch ->
            // 403 VERIFICATION_FAILED as well.
            let valid_raw = signed_wkek_commitment_bytes(wid.as_str(), 4)?;
            let corrupted = corrupted_signature_bytes::<WkekEpochCommitment>(&valid_raw)?;
            let corrupted_body =
                keys_rotate_json_body(&wid, &corrupted, &[(4, [0x44u8; 32], &[0x02])]);
            let req = authed_req("POST", keys_rotate_uri, Body::from(corrupted_body))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            Ok(())
        })
    })
    .await
}

// ---------------------------------------------------------------------------
// Issue #91 — HTTP-level integration tests for the identity routes:
// POST /v1/identity/root, POST /v1/identity/roster,
// GET /v1/identity/roster/{user}.
// ---------------------------------------------------------------------------

/// Deterministic Ed25519 signer derived from a seed byte (used to sign
/// `DeviceRosterStatement` transcripts in the identity route tests).
fn identity_signer(seed: u8) -> TestResult<SigningKey> {
    let mut seed_bytes = [0u8; 32];
    seed_bytes[0] = seed;
    Ok(SigningKey::from_bytes(&seed_bytes))
}

/// Build the canonical signed `DeviceRosterStatement` wire bytes for the given
/// signer / user / generation / roster sequence.
fn signed_roster_bytes(
    signer: &SigningKey,
    user: &str,
    root_generation: u64,
    roster_seq: u64,
) -> TestResult<Vec<u8>> {
    let device = DeviceRecord {
        device_id: DeviceId::new("device-http-1").map_err(|_| fail("valid device id"))?,
        x25519_pk: [0x11u8; 32],
        ml_kem_ek: [0x22u8; 1184],
        ed25519_dpk: [0x33u8; 32],
        status: DeviceStatus::Active,
    };
    let statement = DeviceRosterStatement {
        user_id: UserId::new(user).map_err(|_| fail("valid user id"))?,
        root_generation,
        roster_seq,
        devices: vec![device],
    };
    SignedStatement::sign(signer, statement)
        .map_err(|_| fail("sign device roster"))?
        .encode()
        .map_err(|_| fail("encode signed device roster"))
}

/// Router wired with a fresh [`InMemoryIdentityStore`] for the identity route
/// tests.
fn identity_app() -> TestResult<Router> {
    app(Stores {
        kv: Arc::new(InMemoryKeyVaultStore::new()),
        id: Arc::new(InMemoryIdentityStore::new()),
    })
}

/// POST /v1/identity/root happy path + input validation matrix.
#[tokio::test]
async fn http_identity_root_pin_matrix() -> TestResult {
    let app = identity_app()?;
    let signer = identity_signer(0x42)?;
    let pk_hex = hex_encode(&signer.verifying_key().to_bytes());
    let body =
        format!(r#"{{"user_id":"user-http-1","root_generation":1,"root_pk_hex":"{pk_hex}"}}"#);

    // 201 on the first pin.
    let req = authed_req("POST", "/v1/identity/root", Body::from(body.clone()))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    check(
        status == StatusCode::CREATED,
        format!("expected 201 for first root pin, got {status}"),
    )?;
    assert_no_leakage(&resp_body)?;

    // 409 on a conflicting re-pin with a DIFFERENT key for the same
    // (user, root_generation).
    let other = identity_signer(0x43)?;
    let other_pk = hex_encode(&other.verifying_key().to_bytes());
    let conflicting =
        format!(r#"{{"user_id":"user-http-1","root_generation":1,"root_pk_hex":"{other_pk}"}}"#);
    let req = authed_req("POST", "/v1/identity/root", Body::from(conflicting))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::CONFLICT, "CONFLICT")?;

    // 400 malformed hex.
    let bad_hex = r#"{"user_id":"user-http-1","root_generation":1,"root_pk_hex":"zz"}"#;
    let req = authed_req("POST", "/v1/identity/root", Body::from(bad_hex))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // 400 short pk (not 32 bytes).
    let short_pk = r#"{"user_id":"user-http-1","root_generation":1,"root_pk_hex":"aabb"}"#;
    let req = authed_req("POST", "/v1/identity/root", Body::from(short_pk))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // 400 root_generation = 0 (below the >= 1 floor).
    let zero_gen =
        format!(r#"{{"user_id":"user-http-2","root_generation":0,"root_pk_hex":"{pk_hex}"}}"#);
    let req = authed_req("POST", "/v1/identity/root", Body::from(zero_gen))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // 400 i64-overflowing root_generation.
    let overflow_gen = format!(
        r#"{{"user_id":"user-http-2","root_generation":99999999999999999999999,"root_pk_hex":"{pk_hex}"}}"#
    );
    let req = authed_req("POST", "/v1/identity/root", Body::from(overflow_gen))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // 400 deny_unknown_fields: extra fields fail closed.
    let extra_field = format!(
        r#"{{"user_id":"user-http-3","root_generation":1,"root_pk_hex":"{pk_hex}","extra":true}}"#
    );
    let req = authed_req("POST", "/v1/identity/root", Body::from(extra_field))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // 401 missing bearer token.
    let req = Request::builder()
        .method("POST")
        .uri("/v1/identity/root")
        .header("content-type", "application/json")
        .body(Body::from(body.clone()))
        .map_err(|_| fail("build unauthed root request"))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;

    Ok(())
}

/// POST /v1/identity/roster + GET /v1/identity/roster/{user} behavior matrix.
#[tokio::test]
async fn http_identity_roster_matrix() -> TestResult {
    let app = identity_app()?;
    let signer = identity_signer(0x42)?;
    let pk_hex = hex_encode(&signer.verifying_key().to_bytes());

    // 404 for an unpinned user before any root pin exists.
    let raw = signed_roster_bytes(&signer, "user-http-4", 1, 1)?;
    let roster_body = format!(
        r#"{{"user_id":"user-http-4","root_generation":1,"raw_bytes_hex":"{}"}}"#,
        hex_encode(&raw)
    );
    let req = authed_req(
        "POST",
        "/v1/identity/roster",
        Body::from(roster_body.clone()),
    )?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::NOT_FOUND, "NOT_FOUND")?;

    // 400 request.root_generation = 0 rejected upfront.
    let zero_gen_body = format!(
        r#"{{"user_id":"user-http-4","root_generation":0,"raw_bytes_hex":"{}"}}"#,
        hex_encode(&raw)
    );
    let req = authed_req("POST", "/v1/identity/roster", Body::from(zero_gen_body))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // Pin the root, then persist the roster: 201.
    let pin_body =
        format!(r#"{{"user_id":"user-http-4","root_generation":1,"root_pk_hex":"{pk_hex}"}}"#);
    let req = authed_req("POST", "/v1/identity/root", Body::from(pin_body))?;
    let (status, _) = send(app.clone(), req).await?;
    check(
        status == StatusCode::CREATED,
        format!("expected 201 for root pin, got {status}"),
    )?;

    let req = authed_req(
        "POST",
        "/v1/identity/roster",
        Body::from(roster_body.clone()),
    )?;
    let (status, resp_body) = send(app.clone(), req).await?;
    check(
        status == StatusCode::CREATED,
        format!("expected 201 for first roster, got {status}"),
    )?;
    assert_no_leakage(&resp_body)?;

    // 409 on a non-monotonic roster_seq (duplicate seq 1).
    let req = authed_req("POST", "/v1/identity/roster", Body::from(roster_body))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::CONFLICT, "CONFLICT")?;

    // 403 forged statement signed by a DIFFERENT key against the pinned
    // root (strict Ed25519 verification against expected_root_pk).
    let forged = signed_roster_bytes(&identity_signer(0x99)?, "user-http-4", 1, 2)?;
    let forged_body = format!(
        r#"{{"user_id":"user-http-4","root_generation":1,"raw_bytes_hex":"{}"}}"#,
        hex_encode(&forged)
    );
    let req = authed_req("POST", "/v1/identity/roster", Body::from(forged_body))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(
        status,
        &resp_body,
        StatusCode::FORBIDDEN,
        "VERIFICATION_FAILED",
    )?;

    // 400 malformed hex in raw_bytes_hex.
    let bad_hex_body = r#"{"user_id":"user-http-4","root_generation":1,"raw_bytes_hex":"zz"}"#;
    let req = authed_req("POST", "/v1/identity/roster", Body::from(bad_hex_body))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::BAD_REQUEST, "INVALID_INPUT")?;

    // GET /v1/identity/roster/{user} -> 200 with the persisted bytes.
    let req = authed_req("GET", "/v1/identity/roster/user-http-4", Body::empty())?;
    let (status, resp_body) = send(app.clone(), req).await?;
    check(
        status == StatusCode::OK,
        format!("expected 200 for roster fetch, got {status}"),
    )?;
    assert_no_leakage(&resp_body)?;
    let json: Value = serde_json::from_slice(&resp_body).map_err(|_| fail("json body"))?;
    let raw_hex = json["raw_bytes_hex"]
        .as_str()
        .ok_or_else(|| fail("raw_bytes_hex string"))?;
    check(
        raw_hex == hex_encode(&raw),
        "GET roster must return the persisted statement bytes",
    )?;

    // GET unknown user -> 404.
    let req = authed_req(
        "GET",
        "/v1/identity/roster/user-http-unknown",
        Body::empty(),
    )?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::NOT_FOUND, "NOT_FOUND")?;

    // GET without a bearer token -> 401.
    let req = Request::builder()
        .method("GET")
        .uri("/v1/identity/roster/user-http-4")
        .body(Body::empty())
        .map_err(|_| fail("build unauthed roster request"))?;
    let (status, resp_body) = send(app.clone(), req).await?;
    assert_status_and_error(status, &resp_body, StatusCode::UNAUTHORIZED, "UNAUTHORIZED")?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Issue #92 — Per-role multi-key verification & adversarial authorization
// ---------------------------------------------------------------------------

fn sign_authority_with_members(
    signer: &SigningKey,
    workspace: &WorkspaceId,
    seq: u64,
    members: Vec<WorkspaceMember>,
) -> TestResult<Vec<u8>> {
    let statement = WorkspaceAuthorityStatement {
        workspace_id: workspace.clone(),
        authority_seq: seq,
        genesis_wk_version: 1,
        members,
    };
    SignedStatement::sign(signer, statement)
        .map_err(|_| fail("sign multi-role authority statement"))?
        .encode()
        .map_err(|_| fail("encode multi-role authority statement"))
}

fn sign_wkek_with_key(
    signer: &SigningKey,
    workspace: &WorkspaceId,
    wk_version: u64,
) -> TestResult<Vec<u8>> {
    let commitment = WkekEpochCommitment {
        workspace_id: workspace.clone(),
        wk_version,
        authority_seq: 1,
        wkek_key_commitment: [0x51u8; 32],
        recipient_devices_hash: [0x62u8; 32],
    };
    SignedStatement::sign(signer, commitment)
        .map_err(|_| fail("sign wkek commitment with role key"))?
        .encode()
        .map_err(|_| fail("encode wkek commitment with role key"))
}

fn sign_blob_with_coords(
    signer: &SigningKey,
    workspace: &WorkspaceId,
    resource: &ResourceId,
    signer_user: &str,
    signer_device: &str,
    meta: BlobCommitmentMeta,
) -> TestResult<String> {
    let statement = veil_crypto::signing::BlobFreshnessCommitment {
        workspace_id: workspace.clone(),
        resource_id: resource.clone(),
        revision: meta.revision,
        key_version: meta.key_version,
        opaque_blob_id: OpaqueBlobName::random().map_err(|_| fail("opaque blob name"))?,
        blob_sha256: meta.blob_sha256,
        prev_blob_sha256: meta.prev_blob_sha256,
        authority_seq: meta.authority_seq,
        signer_user_id: UserId::new(signer_user).map_err(|_| fail("valid signer user id"))?,
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: DeviceId::new(signer_device).map_err(|_| fail("valid signer device"))?,
    };
    let raw = SignedStatement::sign(signer, statement)
        .map_err(|_| fail("sign blob commitment with role key"))?
        .encode()
        .map_err(|_| fail("encode blob commitment with role key"))?;
    Ok(format!(
        r#"{{"expected_revision":{},"statement_hex":"{}"}}"#,
        meta.revision - 1,
        hex_encode(&raw)
    ))
}

/// Exercise all five signed-statement endpoints with distinct per-role keys
/// (Owner `RSK_u`, Admin rotator `DPK_d`, Editor writer `DPK_d`, Viewer `DPK_d`,
/// revoked device `DPK_d`, unrostered user `DPK_d`) across InMemory and
/// PostgreSQL. Every rejected request must return 403 `VERIFICATION_FAILED`
/// and leave persisted state completely untouched.
#[tokio::test]
async fn http_per_role_multi_key_adversarial_matrix() -> TestResult {
    run_backend_matrix_with_identity("http_per_role_adversarial", |store, identity| {
        Box::pin(async move {
            let router = app_with_identity(Arc::clone(&store), identity)?;
            let sfx = unique_suffix();
            let wid = unique_workspace_id()?;
            let other_wid = unique_workspace_id()?;
            let rid = unique_resource_id()?;

            let owner_user = format!("owner-{sfx}");
            let admin_user = format!("admin-{sfx}");
            let editor_user = format!("editor-{sfx}");
            let viewer_user = format!("viewer-{sfx}");
            let unrostered_user = format!("outsider-{sfx}");

            // Distinct cryptographic keys for every role/device.
            let owner_rsk = SigningKey::from_bytes(&[0x31u8; 32]);
            let owner_dpk = SigningKey::from_bytes(&[0x32u8; 32]);
            let admin_rsk = SigningKey::from_bytes(&[0x41u8; 32]);
            let rotator_dpk = SigningKey::from_bytes(&[0x42u8; 32]);
            let revoked_dpk = SigningKey::from_bytes(&[0x43u8; 32]);
            let editor_rsk = SigningKey::from_bytes(&[0x51u8; 32]);
            let writer_dpk = SigningKey::from_bytes(&[0x52u8; 32]);
            let viewer_rsk = SigningKey::from_bytes(&[0x61u8; 32]);
            let viewer_dpk = SigningKey::from_bytes(&[0x62u8; 32]);
            let outsider_rsk = SigningKey::from_bytes(&[0x71u8; 32]);
            let outsider_dpk = SigningKey::from_bytes(&[0x72u8; 32]);

            // Pin roots + register rosters over HTTP.
            for (user, rsk) in [
                (&owner_user, &owner_rsk),
                (&admin_user, &admin_rsk),
                (&editor_user, &editor_rsk),
                (&viewer_user, &viewer_rsk),
                (&unrostered_user, &outsider_rsk),
            ] {
                pin_identity_root_http(router.clone(), user, 1, &rsk.verifying_key().to_bytes())
                    .await?;
            }
            register_roster_http(
                &router,
                &owner_rsk,
                &owner_user,
                1,
                1,
                vec![active_device_record(
                    "dev-owner",
                    owner_dpk.verifying_key().to_bytes(),
                    DeviceStatus::Active,
                )?],
                false,
            )
            .await?;
            register_roster_http(
                &router,
                &admin_rsk,
                &admin_user,
                1,
                1,
                vec![
                    active_device_record(
                        "dev-rotator",
                        rotator_dpk.verifying_key().to_bytes(),
                        DeviceStatus::Active,
                    )?,
                    active_device_record(
                        "dev-revoked",
                        revoked_dpk.verifying_key().to_bytes(),
                        DeviceStatus::Revoked,
                    )?,
                ],
                false,
            )
            .await?;
            register_roster_http(
                &router,
                &editor_rsk,
                &editor_user,
                1,
                1,
                vec![active_device_record(
                    "dev-writer",
                    writer_dpk.verifying_key().to_bytes(),
                    DeviceStatus::Active,
                )?],
                false,
            )
            .await?;
            register_roster_http(
                &router,
                &viewer_rsk,
                &viewer_user,
                1,
                1,
                vec![active_device_record(
                    "dev-viewer",
                    viewer_dpk.verifying_key().to_bytes(),
                    DeviceStatus::Active,
                )?],
                false,
            )
            .await?;
            register_roster_http(
                &router,
                &outsider_rsk,
                &unrostered_user,
                1,
                1,
                vec![active_device_record(
                    "dev-outsider",
                    outsider_dpk.verifying_key().to_bytes(),
                    DeviceStatus::Active,
                )?],
                false,
            )
            .await?;

            let members = vec![
                WorkspaceMember {
                    user_id: UserId::new(&owner_user).map_err(|_| fail("owner id"))?,
                    role: WorkspaceRole::Owner,
                },
                WorkspaceMember {
                    user_id: UserId::new(&admin_user).map_err(|_| fail("admin id"))?,
                    role: WorkspaceRole::Admin,
                },
                WorkspaceMember {
                    user_id: UserId::new(&editor_user).map_err(|_| fail("editor id"))?,
                    role: WorkspaceRole::Editor,
                },
                WorkspaceMember {
                    user_id: UserId::new(&viewer_user).map_err(|_| fail("viewer id"))?,
                    role: WorkspaceRole::Viewer,
                },
            ];

            let auth_uri = format!("/v1/workspaces/{}/authority", wid.as_str());
            let wkek_uri = format!("/v1/workspaces/{}/wkek-commitment", wid.as_str());
            let rotate_uri = format!("/v1/workspaces/{}/rotate-wkek", wid.as_str());
            let epoch_uri = format!("/v1/workspaces/{}/wkek-epoch", wid.as_str());
            let res_uri = format!("/v1/workspaces/{}/resources/{}", wid.as_str(), rid.as_str());
            let commit_uri = format!("{res_uri}/commitment");

            // Writer DPK_d submitting WorkspaceAuthorityStatement -> 403, no mutation.
            let writer_auth = sign_authority_with_members(&writer_dpk, &wid, 1, members.clone())?;
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&writer_auth)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            check(
                !store.has_verified_authority(wid.clone()).await?,
                "rejected authority must not persist",
            )?;

            // Mismatched workspace_id on WorkspaceAuthorityStatement -> 403, no mutation.
            let wrong_ws_auth =
                sign_authority_with_members(&owner_rsk, &other_wid, 1, members.clone())?;
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&wrong_ws_auth)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            check(
                !store.has_verified_authority(wid.clone()).await?,
                "mismatched-workspace authority must not persist",
            )?;

            // Owner RSK_u submitting valid WorkspaceAuthorityStatement -> 200.
            let valid_auth = sign_authority_with_members(&owner_rsk, &wid, 1, members.clone())?;
            let req = authed_req("POST", &auth_uri, Body::from(hex_encode(&valid_auth)))?;
            let (status, body) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                format!(
                    "owner RSK_u authority expected 200, got {status}: {}",
                    String::from_utf8_lossy(&body)
                ),
            )?;

            // Bootstrap epoch 1 and register resource.
            let req = authed_req("POST", &epoch_uri, Body::empty())?;
            let (status, _) = send(router.clone(), req).await?;
            check(status == StatusCode::CREATED, "epoch bootstrap 201")?;
            let req = authed_req("PUT", &res_uri, Body::empty())?;
            let (status, _) = send(router.clone(), req).await?;
            check(status == StatusCode::CREATED, "resource registration 201")?;

            // Revoked device, Editor, Viewer, and mismatched-workspace submitting
            // WkekEpochCommitment / rotate-wkek / keys/rotate -> 403, state unchanged.
            for bad_signer in [&revoked_dpk, &writer_dpk, &viewer_dpk] {
                let bad_wkek = sign_wkek_with_key(bad_signer, &wid, 1)?;
                let req = authed_req("POST", &wkek_uri, Body::from(hex_encode(&bad_wkek)))?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(
                    status,
                    &body,
                    StatusCode::FORBIDDEN,
                    "VERIFICATION_FAILED",
                )?;

                let bad_wkek2 = sign_wkek_with_key(bad_signer, &wid, 2)?;
                let rot_body = rotate_json_body(&bad_wkek2, &[(2, [0x99u8; 32], &[0xaa])]);
                let req = authed_req("POST", &rotate_uri, Body::from(rot_body))?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(
                    status,
                    &body,
                    StatusCode::FORBIDDEN,
                    "VERIFICATION_FAILED",
                )?;

                let keys_body =
                    keys_rotate_json_body(&wid, &bad_wkek2, &[(2, [0x99u8; 32], &[0xaa])]);
                let req = authed_req("POST", "/v1/keys/rotate", Body::from(keys_body))?;
                let (status, body) = send(router.clone(), req).await?;
                assert_status_and_error(
                    status,
                    &body,
                    StatusCode::FORBIDDEN,
                    "VERIFICATION_FAILED",
                )?;
            }
            let wrong_ws_wkek = sign_wkek_with_key(&rotator_dpk, &other_wid, 1)?;
            let req = authed_req("POST", &wkek_uri, Body::from(hex_encode(&wrong_ws_wkek)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            check(
                store
                    .get_wkek_epoch_commitments(wid.clone())
                    .await?
                    .is_empty(),
                "rejected wkek commitments must not persist",
            )?;
            check(
                store.get_wkek_epoch(wid.clone()).await?.epoch == 1,
                "rejected rotations must not advance epoch",
            )?;

            // Valid rotator DPK_d -> wkek-commitment 200 and keys/rotate 200.
            let valid_wkek1 = sign_wkek_with_key(&rotator_dpk, &wid, 1)?;
            let req = authed_req("POST", &wkek_uri, Body::from(hex_encode(&valid_wkek1)))?;
            let (status, _) = send(router.clone(), req).await?;
            check(
                status == StatusCode::OK,
                "rotator DPK_d wkek-commitment 200",
            )?;

            let valid_wkek2 = sign_wkek_with_key(&rotator_dpk, &wid, 2)?;
            let keys_body =
                keys_rotate_json_body(&wid, &valid_wkek2, &[(2, [0x42u8; 32], &[0xbb])]);
            let req = authed_req("POST", "/v1/keys/rotate", Body::from(keys_body))?;
            let (status, _) = send(router.clone(), req).await?;
            check(status == StatusCode::OK, "rotator DPK_d keys/rotate 200")?;

            // Viewer, unrostered outsider, and mismatched workspace submitting
            // BlobFreshnessCommitment -> 403, resource revision remains 0.
            let meta_rev1 = BlobCommitmentMeta {
                revision: 1,
                key_version: 2,
                authority_seq: 1,
                prev_blob_sha256: [0u8; 32],
                blob_sha256: [0x12u8; 32],
            };
            let viewer_commit = sign_blob_with_coords(
                &viewer_dpk,
                &wid,
                &rid,
                &viewer_user,
                "dev-viewer",
                meta_rev1,
            )?;
            let req = authed_req("POST", &commit_uri, Body::from(viewer_commit))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            let outsider_commit = sign_blob_with_coords(
                &outsider_dpk,
                &wid,
                &rid,
                &unrostered_user,
                "dev-outsider",
                meta_rev1,
            )?;
            let req = authed_req("POST", &commit_uri, Body::from(outsider_commit))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;

            let wrong_ws_commit = sign_blob_with_coords(
                &writer_dpk,
                &other_wid,
                &rid,
                &editor_user,
                "dev-writer",
                meta_rev1,
            )?;
            let req = authed_req("POST", &commit_uri, Body::from(wrong_ws_commit))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            check(
                store.get_resource(wid.clone(), rid.clone()).await?.revision == 0,
                "rejected blob commitments must not advance revision",
            )?;

            // Valid Editor writer DPK_d -> 200, revision advances to 1.
            let valid_commit = sign_blob_with_coords(
                &writer_dpk,
                &wid,
                &rid,
                &editor_user,
                "dev-writer",
                meta_rev1,
            )?;
            let req = authed_req("POST", &commit_uri, Body::from(valid_commit))?;
            let (status, _) = send(router.clone(), req).await?;
            check(status == StatusCode::OK, "writer DPK_d commitment 200")?;
            check(
                store.get_resource(wid.clone(), rid.clone()).await?.revision == 1,
                "valid writer commitment advances revision to 1",
            )?;

            // Ambiguous Active Owner/Admin match on WkekEpochCommitment: register
            // the same rotator DPK_d as an Active device on the Owner roster as
            // well, so two Active Owner|Admin devices match -> 403.
            register_roster_http(
                &router,
                &owner_rsk,
                &owner_user,
                1,
                2,
                vec![
                    active_device_record(
                        "dev-owner",
                        owner_dpk.verifying_key().to_bytes(),
                        DeviceStatus::Active,
                    )?,
                    active_device_record(
                        "dev-owner-dup-rotator",
                        rotator_dpk.verifying_key().to_bytes(),
                        DeviceStatus::Active,
                    )?,
                ],
                false,
            )
            .await?;
            let ambig_wkek = sign_wkek_with_key(&rotator_dpk, &wid, 2)?;
            let req = authed_req("POST", &wkek_uri, Body::from(hex_encode(&ambig_wkek)))?;
            let (status, body) = send(router.clone(), req).await?;
            assert_status_and_error(status, &body, StatusCode::FORBIDDEN, "VERIFICATION_FAILED")?;
            check(
                store.get_wkek_epoch_commitments(wid).await?.len() == 2,
                "ambiguous rotator match must not persist commitment",
            )?;
            Ok(())
        })
    })
    .await
}
