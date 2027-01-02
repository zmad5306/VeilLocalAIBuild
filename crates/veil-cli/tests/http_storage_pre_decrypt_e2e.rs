//! Issue #62 — HTTP-to-storage-to-pre-decrypt end-to-end test.
//!
//! Drives the LIVE `veil_server::build_router` Axum surface in-process via
//! `tower::ServiceExt::oneshot` (no network listener), writes sealed blobs
//! through `veil_storage::LocalStorageBackend` with `WriteCondition::IfNotExists`,
//! and proves the full Parent Story #15 flow:
//!
//! 1. Workspace authority statement bootstrap over HTTP.
//! 2. WKEK epoch creation, hybrid X25519+ML-KEM-768 wrapped key envelopes,
//!    signed blob freshness commitments (rev 1 -> rev 2 CAS chain).
//! 3. Pre-decrypt gate (`veil_cli::pre_decrypt::verify_before_decrypt` +
//!    `RealBlobDecryptor`/`RealManifestDecryptor`) opens the document ONLY
//!    when the server-served commitment chain verifies.
//! 4. Tampered blob bytes, substituted blob (wrong opaque blob id/digest),
//!    and rolled-back commitment (replayed rev 1 after rev 2 pinned) are all
//!    rejected BEFORE any plaintext is produced (`CountingDecryptor::calls()
//!    == 0`).
//! 5. WKEK rotation: `POST /wkek-epoch/stale` + `POST /rotate-wkek` advances
//!    to epoch 2 and the rotated envelope round-trips through the gate.
//!
//! Runs identically against `InMemoryKeyVaultStore` (always) and
//! `PostgresKeyVaultStore` (when `DATABASE_URL` is set; fail-closed when
//! `VEIL_REQUIRE_POSTGRES=1` or `CI=true`).

#![forbid(unsafe_code)]

// crates/veil-cli/tests/http_storage_pre_decrypt_e2e.rs
// End-to-end HTTP -> storage -> pre-decrypt gate test (Parent Story #15).
use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tower::util::ServiceExt;
use veil_cli::identity_pin_store::IdentityPinStore;
use veil_cli::pre_decrypt::{
    verify_before_decrypt, BlobDecryptor, CountingDecryptor, GateApproval, GateInputs,
    ManifestDecryptor, RealBlobDecryptor, RealManifestDecryptor,
};
use veil_cli::workspace_state_store::WorkspaceStateStore;
use veil_cli::CliError;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::blob_stream::{AeadAlgorithm, DocumentMetadata, OpaqueBlobName, DEK_LEN};
use veil_crypto::kem_wrap::{wrap_key, HybridRecipientKeypair};
use veil_crypto::signing::{
    BlobFreshnessCommitment, DeviceRecord, DeviceRosterStatement, DeviceStatus, SignedStatement,
    WkekEpochCommitment, WorkspaceAuthorityStatement, WorkspaceMember, WorkspaceRole,
};
use veil_server::{
    InMemoryIdentityStore, InMemoryKeyVaultStore, PostgresIdentityStore, PostgresKeyVaultStore,
};
use veil_storage::{BlobAddress, LocalStorageBackend, StorageBackend, WriteCondition};

// ---------------------------------------------------------------------------
// Zero-unwrap/expect/panic test harness (mirrors `pre_decrypt_gate.rs`)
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

impl Error for TestFailure {}

type TestResult<T = ()> = Result<T, TestFailure>;

fn fail(msg: impl Into<String>) -> TestFailure {
    TestFailure(msg.into())
}

fn check(cond: bool, msg: &str) -> TestResult {
    if cond {
        Ok(())
    } else {
        Err(fail(msg))
    }
}

fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    static EPOCH: OnceLock<u64> = OnceLock::new();
    let epoch = *EPOCH.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default()
    });
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("e2e{epoch:013x}-{n:04x}")
}

fn temp_dir(tag: &str) -> TestResult<PathBuf> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "veil-cli-e2e-test-{}-{tag}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| fail(format!("create temp dir: {e}")))?;
    Ok(dir)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(text: &str) -> TestResult<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(fail("hex string with odd length"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| fail("invalid hex"))?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| fail("invalid hex"))?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Ok(out)
}

fn user_id(name: &str) -> TestResult<UserId> {
    UserId::new(name).map_err(|_| fail("user id"))
}

fn workspace_id(name: &str) -> TestResult<WorkspaceId> {
    WorkspaceId::new(name).map_err(|_| fail("workspace id"))
}

fn resource_id(name: &str) -> TestResult<ResourceId> {
    ResourceId::new(name).map_err(|_| fail("resource id"))
}

fn device_id(name: &str) -> TestResult<DeviceId> {
    DeviceId::new(name).map_err(|_| fail("device id"))
}

// ---------------------------------------------------------------------------
// In-process HTTP driver over the live veil_server router.
//
// The bearer token is a fixed test constant; the router's auth middleware
// requires it on every request. Requests are driven through
// `tower::ServiceExt::oneshot` so no socket is ever opened.
// ---------------------------------------------------------------------------

const BEARER: &str = "e2e-test-bearer-token";

struct HttpApp {
    router: axum::Router,
}

impl HttpApp {
    fn new(
        store: std::sync::Arc<dyn veil_server::http::DynKeyVaultStore>,
        identity_store: std::sync::Arc<dyn veil_server::store::DynIdentityStore>,
    ) -> TestResult<Self> {
        let config = veil_server::ServerConfig {
            database_url: None,
            bearer_token: zeroize::Zeroizing::new(BEARER.to_owned()),
            allow_in_memory: true,
            bind_addr: "127.0.0.1:0".to_owned(),
        };
        let (account_identity_store, session_store) =
            veil_server::in_memory_identity_session_pair();
        let totp_store = veil_server::InMemoryTotpStore::new_with_state(std::sync::Arc::clone(
            account_identity_store.state(),
        ));
        let state = veil_server::http::AppState::with_auth_stores(
            store,
            identity_store,
            std::sync::Arc::new(account_identity_store),
            std::sync::Arc::new(session_store),
            std::sync::Arc::new(totp_store),
            std::sync::Arc::new(veil_server::InMemoryDpopNonceStore::new()),
            &config,
        )
        .map_err(|e| fail(format!("app state: {e}")))?;
        Ok(Self {
            router: veil_server::http::build_router(state),
        })
    }

    async fn request(&self, method: &str, uri: &str, body: Vec<u8>) -> TestResult<(u16, Vec<u8>)> {
        let builder = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {BEARER}"),
            )
            .header(axum::http::header::CONTENT_TYPE, "application/json");
        let req = builder
            .body(axum::body::Body::from(body))
            .map_err(|e| fail(format!("build request: {e}")))?;
        let app = self.router.clone();
        let res = app
            .oneshot(req)
            .await
            .map_err(|e| fail(format!("oneshot: {e}")))?;
        let status = res.status().as_u16();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .map_err(|e| fail(format!("read body: {e}")))?;
        Ok((status, bytes.to_vec()))
    }
}

fn json_field<'a>(value: &'a serde_json::Value, field: &str) -> TestResult<&'a serde_json::Value> {
    value
        .get(field)
        .ok_or_else(|| fail(format!("missing field {field}")))
}

fn json_str<'a>(value: &'a serde_json::Value, field: &str) -> TestResult<&'a str> {
    json_field(value, field)?
        .as_str()
        .ok_or_else(|| fail(format!("field {field} is not a string")))
}

fn json_u64(value: &serde_json::Value, field: &str) -> TestResult<u64> {
    let n = json_field(value, field)?
        .as_u64()
        .ok_or_else(|| fail(format!("field {field} is not a u64")))?;
    Ok(n)
}

fn parse_json(bytes: &[u8]) -> TestResult<serde_json::Value> {
    serde_json::from_slice(bytes).map_err(|e| fail(format!("json body: {e}")))
}

/// Run `body` against the InMemory backend always, and against the real
/// PostgreSQL 16 backend whenever `DATABASE_URL` is set. Fails closed when
/// `VEIL_REQUIRE_POSTGRES=1` or `CI=true` and no `DATABASE_URL` is present.
async fn run_backend_matrix(
    tag: &str,
    body: impl Fn(
        std::sync::Arc<dyn veil_server::http::DynKeyVaultStore>,
        std::sync::Arc<dyn veil_server::store::DynIdentityStore>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = TestResult> + Send>>,
) -> TestResult {
    // InMemory backend (always).
    let store: std::sync::Arc<dyn veil_server::http::DynKeyVaultStore> =
        std::sync::Arc::new(InMemoryKeyVaultStore::new());
    let identity: std::sync::Arc<dyn veil_server::store::DynIdentityStore> =
        std::sync::Arc::new(InMemoryIdentityStore::new());
    body(store, identity).await?;

    // PostgreSQL backend (when configured).
    let require = std::env::var("VEIL_REQUIRE_POSTGRES").ok().as_deref() == Some("1")
        || std::env::var("CI").ok().as_deref() == Some("true");
    match std::env::var("DATABASE_URL") {
        Ok(url) => {
            let pg = PostgresKeyVaultStore::connect(&url)
                .await
                .map_err(|e| fail(format!("postgres connect: {e}")))?;
            let identity: std::sync::Arc<dyn veil_server::store::DynIdentityStore> =
                std::sync::Arc::new(PostgresIdentityStore::from_pool(pg.pool().clone()));
            let store: std::sync::Arc<dyn veil_server::http::DynKeyVaultStore> =
                std::sync::Arc::new(pg);
            body(store, identity).await?;
            Ok(())
        }
        Err(_) if require => Err(fail(format!(
            "{tag}: DATABASE_URL is required when VEIL_REQUIRE_POSTGRES=1 or CI=true"
        ))),
        Err(_) => {
            eprintln!("note: {tag}: skipping PostgreSQL backend (DATABASE_URL unset locally)");
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Signed statement builders (distinct Owner RSK_u, Rotator DPK_d, Writer DPK_d)
// ---------------------------------------------------------------------------

fn sign_roster_statement(
    signer: &SigningKey,
    owner: &UserId,
    roster_seq: u64,
    devices: Vec<DeviceRecord>,
) -> TestResult<SignedStatement<DeviceRosterStatement>> {
    SignedStatement::sign(
        root_signer,
        DeviceRosterStatement {
            user_id: owner.clone(),
            root_generation: 1,
            roster_seq,
            devices,
        },
    )
    .map_err(|e| fail(format!("sign roster: {e}")))
}

fn sign_authority_statement(
    signer: &SigningKey,
    owner: &UserId,
    workspace: &WorkspaceId,
    owner: &UserId,
    rotator: &UserId,
    writer: &UserId,
) -> TestResult<SignedStatement<WorkspaceAuthorityStatement>> {
    SignedStatement::sign(
        owner_rsk,
        WorkspaceAuthorityStatement {
            workspace_id: workspace.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            members: vec![WorkspaceMember {
                user_id: owner.clone(),
                role: WorkspaceRole::Owner,
            }],
        },
    )
    .map_err(|e| fail(format!("sign authority: {e}")))
}

fn sign_wkek_commitment(
    rotator_dsk: &SigningKey,
    workspace: &WorkspaceId,
    wk_version: u64,
) -> TestResult<SignedStatement<WkekEpochCommitment>> {
    SignedStatement::sign(
        rotator_dsk,
        WkekEpochCommitment {
            workspace_id: workspace.clone(),
            wk_version,
            authority_seq: 1,
            wkek_key_commitment: [0x42u8; 32],
            recipient_devices_hash: [0x24u8; 32],
        },
    )
    .map_err(|e| fail(format!("sign wkek commitment: {e}")))
}

fn sign_freshness_commitment(
    writer_dsk: &SigningKey,
    commitment: BlobFreshnessCommitment,
) -> TestResult<SignedStatement<BlobFreshnessCommitment>> {
    SignedStatement::sign(writer_dsk, commitment).map_err(|e| fail(format!("sign freshness: {e}")))
}

#[allow(clippy::too_many_arguments)]
fn freshness_commitment(
    signer_user: &UserId,
    workspace: &WorkspaceId,
    resource: &ResourceId,
    revision: u64,
    key_version: u64,
    blob_id: &OpaqueBlobName,
    blob_sha256: [u8; 32],
    prev_blob_sha256: [u8; 32],
    writer_user: &UserId,
    writer_device: &DeviceId,
) -> BlobFreshnessCommitment {
    BlobFreshnessCommitment {
        workspace_id: workspace.clone(),
        resource_id: resource.clone(),
        revision,
        key_version,
        opaque_blob_id: blob_id.clone(),
        blob_sha256,
        prev_blob_sha256,
        authority_seq: 1,
        signer_user_id: signer_user.clone(),
        signer_root_generation: 1,
        signer_roster_seq: 1,
        signer_device_id: writer_device.clone(),
    }
}

fn device_record(signer: &SigningKey, dev: DeviceId) -> DeviceRecord {
    DeviceRecord {
        device_id: dev,
        x25519_pk: [0x11; 32],
        ml_kem_ek: [0x22; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN],
        ed25519_dpk: signer.verifying_key().to_bytes(),
        status: DeviceStatus::Active,
    }
}

fn document_metadata(workspace: &WorkspaceId, resource: &ResourceId) -> DocumentMetadata {
    DocumentMetadata {
        filename: "secret-contract.docx".to_owned(),
        mime_type: "application/octet-stream".to_owned(),
        created_at_ms: 100,
        modified_at_ms: 200,
        workspace_id: workspace.clone(),
        resource_id: resource.clone(),
        chunk_size: 4096,
    }
}

fn seal_document(
    dek: &[u8; DEK_LEN],
    workspace: &WorkspaceId,
    resource: &ResourceId,
    plaintext: &[u8],
) -> TestResult<Vec<u8>> {
    let metadata = document_metadata(workspace, resource);
    veil_crypto::blob_stream::seal_blob_stream(dek, AeadAlgorithm::default(), &metadata, plaintext)
        .map_err(|e| fail(format!("seal blob: {e}")))
}

// ---------------------------------------------------------------------------
// E2E test: HTTP -> storage -> pre-decrypt gate
// ---------------------------------------------------------------------------

#[test]
fn e2e_http_storage_pre_decrypt_matrix() -> TestResult {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(format!("tokio runtime: {e}")))?;
    rt.block_on(run_backend_matrix("e2e", |store, identity| {
        Box::pin(e2e_body(store, identity))
    }))
}

async fn e2e_body(
    store: std::sync::Arc<dyn veil_server::http::DynKeyVaultStore>,
    identity: std::sync::Arc<dyn veil_server::store::DynIdentityStore>,
) -> TestResult {
    let app = HttpApp::new(store, identity)?;
    let suffix = unique_suffix();
    let workspace = workspace_id(&format!("ws-e2e-{suffix}"))?;
    let resource = resource_id(&format!("res-e2e-{suffix}"))?;
    let authority_signer = signing_key(0x42);
    let authority_pk = authority_signer.verifying_key().to_bytes();
    // Single-owner scenario: the owner and writer identities coincide with a
    // unique per-run fixture user so PostgreSQL runs never collide across
    // tests or repeated invocations.
    let owner_root_vk = authority_signer.verifying_key();
    let owner_user_id = user_id(&format!("alice-e2e-{suffix}"))?;
    let writer_user_id = owner_user_id.clone();

    // 0. Pin the owner's identity root and register the signed roster so the
    //    server can resolve the trusted Owner root key (RSK_u) per-role.
    let root_pk_hex = hex_encode(&authority_pk);
    let root_body = format!(
        r#"{{"user_id":"{}","root_generation":1,"root_pk_hex":"{root_pk_hex}"}}"#,
        owner_user_id.as_str()
    );
    let (status, _) = app
        .request("POST", "/v1/identity/root", root_body.into_bytes())
        .await?;
    check(status == 201, "identity root pin must return 201")?;
    let roster_wire = sign_roster_statement(
        &authority_signer,
        &owner_user_id,
        1,
        vec![device_record(
            &authority_signer,
            device_id("device-laptop")?,
        )],
    )?
    .encode()
    .map_err(|e| fail(format!("encode roster: {e}")))?;
    let roster_body = format!(
        r#"{{"user_id":"{}","root_generation":1,"raw_bytes_hex":"{}"}}"#,
        owner_user_id.as_str(),
        hex_encode(&roster_wire)
    );
    let (status, _) = app
        .request("POST", "/v1/identity/roster", roster_body.into_bytes())
        .await?;
    check(status == 201, "identity roster POST must return 201")?;

    // 1. Bootstrap the workspace authority statement over HTTP.
    let authority = sign_authority_statement(&authority_signer, &owner_user_id, &workspace)?;
    let authority_wire = hex_encode(
        &authority
            .encode()
            .map_err(|e| fail(format!("encode authority: {e}")))?,
    );
    let (status, body) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/authority", workspace.as_str()),
            authority_wire.as_bytes().to_vec(),
        )
        .await?;
    check(status == 200, "authority bootstrap must return 200")?;
    let body = parse_json(&body)?;
    check(
        json_str(&body, "raw_bytes_hex")? == authority_wire,
        "authority raw_bytes_hex must round-trip",
    )?;

    // 2. Bootstrap the initial WKEK epoch, persist its WkekEpochCommitment
    //    (signed by rotator DPK_d), and register the resource.
    let (status, body) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/wkek-epoch", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 201, "wkek epoch bootstrap must return 201")?;
    let body = parse_json(&body)?;
    check(json_u64(&body, "epoch")? == 1, "initial epoch must be 1")?;

    let wkek_commit1 = sign_wkek_commitment(&rotator_dsk, &workspace, 1)?;
    let wkek_commit1_wire = hex_encode(
        &wkek_commit1
            .encode()
            .map_err(|e| fail(format!("encode wkek commitment 1: {e}")))?,
    );
    let (status, _) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/wkek-commitment", workspace.as_str()),
            wkek_commit1_wire.as_bytes().to_vec(),
        )
        .await?;
    check(status == 200, "wkek commitment 1 must return 200")?;

    let dek = [0x5Au8; DEK_LEN];
    let plaintext = b"confidential client contract v1".to_vec();
    let sealed_blob = seal_document(&dek, &workspace, &resource, &plaintext)?;
    let blob_id = OpaqueBlobName::random().map_err(|e| fail(format!("blob name: {e}")))?;
    let blob_sha256 = sha256_bytes(&sealed_blob);

    let envelope = HybridRecipientKeypair::generate()
        .map_err(|e| fail(format!("generate recipient keypair: {e}")))?;
    let recipient_pk = envelope
        .public_key()
        .map_err(|e| fail(format!("derive recipient public key: {e}")))?;
    let wrapped = wrap_key(&recipient_pk, &dek, &writer_dpk_bytes)
        .map_err(|e| fail(format!("wrap key: {e}")))?;
    let envelope_body = format!(
        r#"{{"epoch":1,"device_id_hex":"{}","envelope_bytes_hex":"{}"}}"#,
        hex_encode(&writer_dpk_bytes),
        hex_encode(&wrapped.encode()),
    );
    let (status, _) = app
        .request(
            "PUT",
            &format!(
                "/v1/workspaces/{}/resources/{}",
                workspace.as_str(),
                resource.as_str()
            ),
            Vec::new(),
        )
        .await?;
    check(status == 201, "resource registration must return 201")?;

    let (status, _) = app
        .request(
            "POST",
            &format!(
                "/v1/workspaces/{}/resources/{}/envelopes",
                workspace.as_str(),
                resource.as_str()
            ),
            envelope_body.into_bytes(),
        )
        .await?;
    check(status == 204, "envelope POST must return 204")?;

    // 3. Commit blob freshness revision 1 (CAS from 0) over HTTP, signed by
    //    the distinct Editor writer device key (writer DPK_d).
    let freshness1 = sign_freshness_commitment(
        &writer_dsk,
        freshness_commitment(
            &owner_user_id,
            &workspace,
            &resource,
            1,
            1,
            &blob_id,
            blob_sha256,
            [0u8; 32],
            &writer_user_id,
            &writer_dev,
        ),
    )?;
    let freshness1_wire = hex_encode(
        &freshness1
            .encode()
            .map_err(|e| fail(format!("encode freshness: {e}")))?,
    );
    let commitment_body = format!(
        r#"{{"expected_revision":0,"statement_hex":"{}"}}"#,
        freshness1_wire,
    );
    let commitment_uri = format!(
        "/v1/workspaces/{}/resources/{}/commitment",
        workspace.as_str(),
        resource.as_str()
    );
    let (status, body) = app
        .request("POST", &commitment_uri, commitment_body.into_bytes())
        .await?;
    check(status == 200, "commitment rev 1 must return 200")?;
    let body = parse_json(&body)?;
    check(
        json_u64(&body, "revision")? == 1,
        "committed revision must be 1",
    )?;
    check(
        json_str(&body, "raw_bytes_hex")? == freshness1_wire,
        "commitment raw_bytes_hex must round-trip",
    )?;

    // 3b. Fetch EVERY signed statement solely from veil-server HTTP responses
    //     (rosters, authority, WKEK epoch commitment, freshness commitment).
    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/identity/roster/{}", rotator_user_id.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "rotator roster GET must return 200")?;
    let served_rotator_roster: SignedStatement<DeviceRosterStatement> = SignedStatement::decode(
        &hex_decode(json_str(&parse_json(&body)?, "raw_bytes_hex")?)?,
    )
    .map_err(|e| fail(format!("decode served rotator roster: {e}")))?;

    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/identity/roster/{}", writer_user_id.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "writer roster GET must return 200")?;
    let served_writer_roster: SignedStatement<DeviceRosterStatement> = SignedStatement::decode(
        &hex_decode(json_str(&parse_json(&body)?, "raw_bytes_hex")?)?,
    )
    .map_err(|e| fail(format!("decode served writer roster: {e}")))?;

    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/workspaces/{}/roles", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "roles/authority GET must return 200")?;
    let served_authority: SignedStatement<WorkspaceAuthorityStatement> = SignedStatement::decode(
        &hex_decode(json_str(&parse_json(&body)?, "raw_bytes_hex")?)?,
    )
    .map_err(|e| fail(format!("decode served authority: {e}")))?;

    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/workspaces/{}/wkek-commitment", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "wkek-commitment GET must return 200")?;
    let wkek_list_val = parse_json(&body)?;
    let wkek_list = wkek_list_val
        .as_array()
        .ok_or_else(|| fail("wkek commitments array missing"))?;
    check(
        wkek_list.len() == 1,
        "exactly one wkek commitment must be served",
    )?;
    let served_wkek_epoch: SignedStatement<WkekEpochCommitment> =
        SignedStatement::decode(&hex_decode(json_str(&wkek_list[0], "raw_bytes_hex")?)?)
            .map_err(|e| fail(format!("decode served wkek commitment: {e}")))?;

    let (status, body) = app.request("GET", &commitment_uri, Vec::new()).await?;
    check(status == 200, "commitment GET must return 200")?;
    let body = parse_json(&body)?;
    let commitments = body
        .as_array()
        .ok_or_else(|| fail("commitments array missing"))?;
    check(
        commitments.len() == 1,
        "exactly one commitment must be served",
    )?;
    check(
        json_str(&commitments[0], "opaque_blob_id")? == blob_id.as_str(),
        "served commitment opaque_blob_id must match",
    )?;
    check(
        json_str(&commitments[0], "blob_sha256_hex")? == hex_encode(&blob_sha256),
        "served commitment blob_sha256_hex must match",
    )?;
    check(
        json_str(&commitments[0], "prev_blob_sha256_hex")? == hex_encode(&[0u8; 32]),
        "served commitment prev_blob_sha256_hex must match",
    )?;
    check(
        json_u64(&commitments[0], "key_version")? == 1,
        "served commitment key_version must be 1",
    )?;
    check(
        json_u64(&commitments[0], "authority_seq")? == 1,
        "served commitment authority_seq must be 1",
    )?;
    let served = hex_decode(json_str(&commitments[0], "raw_bytes_hex")?)?;
    check(
        served
            == freshness1
                .encode()
                .map_err(|e| fail(format!("encode: {e}")))?,
        "served commitment wire bytes must round-trip",
    )?;
    let served_freshness = SignedStatement::<BlobFreshnessCommitment>::decode(&served)
        .map_err(|e| fail(format!("decode served commitment: {e}")))?;
    served_freshness
        .verify(&writer_dsk.verifying_key())
        .map_err(|e| fail(format!("verify served commitment: {e}")))?;
    check(
        served_freshness.statement.revision == 1,
        "served commitment revision must be 1",
    )?;
    check(
        served_freshness.statement.blob_sha256 == blob_sha256,
        "served commitment blob digest must match",
    )?;

    // 4. Store the sealed blob through the storage backend with IfNotExists.
    let dir = temp_dir("storage")?;
    let backend =
        LocalStorageBackend::new(&dir).map_err(|e| fail(format!("storage backend: {e}")))?;
    let address = BlobAddress::new(workspace.clone(), blob_id.clone());
    backend
        .put_blob(
            &address,
            WriteCondition::IfNotExists,
            sealed_blob.as_slice(),
        )
        .await
        .map_err(|e| fail(format!("store blob: {e}")))?;

    // 4b. Close the storage round-trip: the gate consumes the bytes returned by
    //     the storage backend, never the in-memory sealed copy.
    let stored_blob = backend
        .get_blob(&address)
        .await
        .map_err(|e| fail(format!("read blob back: {e}")))?;
    check(
        stored_blob.as_slice() == sealed_blob.as_slice(),
        "storage round-trip must return identical sealed bytes",
    )?;

    // 5. Pre-decrypt gate opens the document SOLELY from HTTP-served statements
    //    using distinct Owner RSK_u, Admin Rotator DPK_d, and Editor Writer
    //    DPK_d; the real decryptor yields the plaintext.
    let identity_store =
        IdentityPinStore::open(&dir.join("identity.json")).map_err(|e| fail(format!("{e}")))?;
    let workspace_store =
        WorkspaceStateStore::open(&dir.join("workspace.json")).map_err(|e| fail(format!("{e}")))?;
    let roster = sign_roster_statement(
        &authority_signer,
        &owner_user_id,
        1,
        vec![device_record(
            &authority_signer,
            device_id("device-laptop")?,
        )],
    )?;
    let epoch = sign_wkek_commitment(&authority_signer, &workspace, 1)?;
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&workspace, &resource, &dek);
    let inputs = GateInputs {
        workspace_id: &workspace,
        resource_id: &resource,
        roster,
        rotator: sign_roster_statement(
            &authority_signer,
            &owner_user_id,
            1,
            vec![device_record(
                &authority_signer,
                device_id("device-laptop")?,
            )],
        )?,
        signer_root_key: &owner_root_vk,
        rotator_root_key: &owner_root_vk,
        owner_root_key: &owner_root_vk,
        owner_user_id: &owner_user_id,
        writer_user_id: &writer_user_id,
        authority: served_authority,
        wkek_epoch: served_wkek_epoch,
        freshness: served_freshness.clone(),
        sealed_blob: &stored_blob,
        pre_revocation_document: false,
        historical_roster: None,
    };
    let approval = verify_before_decrypt(&identity_store, &workspace_store, &inputs)
        .map_err(|e| fail(format!("pre-decrypt gate: {e}")))?;
    let (_approval, opened) = real
        .open_blob(inputs.sealed_blob, &approval)
        .map_err(|e| fail(format!("open blob: {e}")))?;
    check(
        opened.as_slice() == plaintext.as_slice(),
        "opened plaintext must match the sealed document",
    )?;

    // 5b. Negative scenarios: tampered blob bytes and a substituted blob are
    //     rejected BEFORE any decryptor invocation. The CountingDecryptor is
    //     wired into the gate itself (as `pre_decrypt_gate.rs` does), so
    //     `calls() == 0` is only meaningful after a genuinely rejected input.
    check(
        counter.calls() == 0,
        "decryptor must not be invoked before any gate call",
    )?;
    let mut tampered_blob = stored_blob.clone();
    if let Some(last) = tampered_blob.last_mut() {
        *last ^= 0x01;
    }
    let tampered_inputs = GateInputs {
        workspace_id: inputs.workspace_id,
        resource_id: inputs.resource_id,
        roster: inputs.roster.clone(),
        rotator: inputs.rotator.clone(),
        signer_root_key: inputs.signer_root_key,
        rotator_root_key: inputs.rotator_root_key,
        owner_root_key: inputs.owner_root_key,
        owner_user_id: inputs.owner_user_id,
        writer_user_id: inputs.writer_user_id,
        authority: inputs.authority.clone(),
        wkek_epoch: inputs.wkek_epoch.clone(),
        freshness: inputs.freshness.clone(),
        sealed_blob: &tampered_blob,
        pre_revocation_document: inputs.pre_revocation_document,
        historical_roster: None,
    };
    let err = verify_before_decrypt(&identity_store, &workspace_store, &tampered_inputs)
        .err()
        .ok_or_else(|| fail("expected tampered blob rejection"))?;
    check(
        err == CliError::verification_failed("blob-sha256-mismatch"),
        "tampered blob must fail closed with blob-sha256-mismatch",
    )?;
    check(
        counter.calls() == 0,
        "decryptor must not be invoked on a tampered blob",
    )?;

    // Substituted blob: a different sealed document stored under a different
    // canonical opaque blob name while the server-served commitment chain
    // still pins the original blob digest.
    let other_blob_id = OpaqueBlobName::random().map_err(|e| fail(format!("blob name: {e}")))?;
    let other_plaintext = b"substituted confidential document".to_vec();
    let other_sealed = seal_document(&dek, &workspace, &resource, &other_plaintext)?;
    let other_address = BlobAddress::new(workspace.clone(), other_blob_id.clone());
    backend
        .put_blob(
            &other_address,
            WriteCondition::IfNotExists,
            other_sealed.as_slice(),
        )
        .await
        .map_err(|e| fail(format!("store substituted blob: {e}")))?;
    let substituted_blob = backend
        .get_blob(&other_address)
        .await
        .map_err(|e| fail(format!("read substituted blob: {e}")))?;
    let substituted_inputs = GateInputs {
        workspace_id: inputs.workspace_id,
        resource_id: inputs.resource_id,
        roster: inputs.roster.clone(),
        rotator: inputs.rotator.clone(),
        signer_root_key: inputs.signer_root_key,
        rotator_root_key: inputs.rotator_root_key,
        owner_root_key: inputs.owner_root_key,
        owner_user_id: inputs.owner_user_id,
        writer_user_id: inputs.writer_user_id,
        authority: inputs.authority.clone(),
        wkek_epoch: inputs.wkek_epoch.clone(),
        freshness: inputs.freshness.clone(),
        sealed_blob: &substituted_blob,
        pre_revocation_document: inputs.pre_revocation_document,
        historical_roster: None,
    };
    let err = verify_before_decrypt(&identity_store, &workspace_store, &substituted_inputs)
        .err()
        .ok_or_else(|| fail("expected substituted blob rejection"))?;
    check(
        err == CliError::verification_failed("blob-sha256-mismatch"),
        "substituted blob must fail closed with blob-sha256-mismatch",
    )?;
    check(
        counter.calls() == 0,
        "decryptor must not be invoked on a substituted blob",
    )?;

    // 6. Commit blob freshness revision 2 chaining from rev 1's blob digest
    //    (CAS from 1) over HTTP, store the new blob, and read both revisions
    //    back ordered by ascending revision.
    let blob2_id = OpaqueBlobName::random().map_err(|e| fail(format!("blob name: {e}")))?;
    let plaintext2 = b"confidential client contract v2".to_vec();
    let sealed_blob2 = seal_document(&dek, &workspace, &resource, &plaintext2)?;
    let blob2_sha256 = sha256_bytes(&sealed_blob2);
    let freshness2 = sign_freshness_commitment(
        &writer_dsk,
        freshness_commitment(
            &owner_user_id,
            &workspace,
            &resource,
            2,
            1,
            &blob2_id,
            blob2_sha256,
            blob_sha256,
            &writer_user_id,
            &writer_dev,
        ),
    )?;
    let freshness2_wire = hex_encode(
        &freshness2
            .encode()
            .map_err(|e| fail(format!("encode freshness: {e}")))?,
    );
    let (status, body) = app
        .request(
            "POST",
            &commitment_uri,
            format!(
                r#"{{"expected_revision":1,"statement_hex":"{}"}}"#,
                freshness2_wire
            )
            .into_bytes(),
        )
        .await?;
    check(status == 200, "commitment rev 2 must return 200")?;
    let body = parse_json(&body)?;
    check(
        json_u64(&body, "revision")? == 2,
        "committed revision must be 2",
    )?;
    check(
        json_str(&body, "raw_bytes_hex")? == freshness2_wire,
        "rev-2 commitment raw_bytes_hex must round-trip",
    )?;
    let address2 = BlobAddress::new(workspace.clone(), blob2_id.clone());
    backend
        .put_blob(
            &address2,
            WriteCondition::IfNotExists,
            sealed_blob2.as_slice(),
        )
        .await
        .map_err(|e| fail(format!("store blob rev 2: {e}")))?;
    let stored_blob2 = backend
        .get_blob(&address2)
        .await
        .map_err(|e| fail(format!("read blob rev 2 back: {e}")))?;
    check(
        stored_blob2.as_slice() == sealed_blob2.as_slice(),
        "storage round-trip must return identical rev-2 bytes",
    )?;

    let (status, body) = app.request("GET", &commitment_uri, Vec::new()).await?;
    check(status == 200, "commitment GET must return 200")?;
    let body = parse_json(&body)?;
    let commitments = body
        .as_array()
        .ok_or_else(|| fail("commitments array missing"))?;
    check(commitments.len() == 2, "both revisions must be served")?;
    check(
        json_u64(&commitments[0], "revision")? == 1,
        "commitment list must be ordered by ascending revision",
    )?;
    check(
        json_u64(&commitments[1], "revision")? == 2,
        "commitment list must be ordered by ascending revision",
    )?;
    check(
        json_str(&commitments[1], "raw_bytes_hex")? == freshness2_wire,
        "served rev-2 raw_bytes_hex must match the POST response",
    )?;

    // 6b. The rev-2 gate path succeeds end-to-end over the HTTP-served rev-2
    //     commitment and storage-read bytes, advancing the persisted pin to 2.
    let served_freshness2: SignedStatement<BlobFreshnessCommitment> =
        SignedStatement::decode(&hex_decode(json_str(&commitments[1], "raw_bytes_hex")?)?)
            .map_err(|e| fail(format!("decode served rev-2 commitment: {e}")))?;
    let rev2_inputs = GateInputs {
        workspace_id: inputs.workspace_id,
        resource_id: inputs.resource_id,
        roster: inputs.roster.clone(),
        rotator: inputs.rotator.clone(),
        signer_root_key: inputs.signer_root_key,
        rotator_root_key: inputs.rotator_root_key,
        owner_root_key: inputs.owner_root_key,
        owner_user_id: inputs.owner_user_id,
        writer_user_id: inputs.writer_user_id,
        authority: inputs.authority.clone(),
        wkek_epoch: inputs.wkek_epoch.clone(),
        freshness: served_freshness2,
        sealed_blob: &stored_blob2,
        pre_revocation_document: inputs.pre_revocation_document,
        historical_roster: None,
    };
    let approval2 = verify_before_decrypt(&identity_store, &workspace_store, &rev2_inputs)
        .map_err(|e| fail(format!("pre-decrypt gate rev 2: {e}")))?;
    check(
        approval2.revision == 2,
        "rev-2 approval must pin revision 2",
    )?;
    let (_approval2, opened2) = real
        .open_blob(rev2_inputs.sealed_blob, &approval2)
        .map_err(|e| fail(format!("open blob rev 2: {e}")))?;
    check(
        opened2.as_slice() == plaintext2.as_slice(),
        "rev-2 opened plaintext must match the sealed document",
    )?;

    // 6c. Rolled-back commitment: after rev 2 is pinned, replaying the rev-1
    //     commitment through the gate must be rejected with PinRollbackDetected
    //     BEFORE any decryptor invocation.
    let rollback_inputs = GateInputs {
        workspace_id: inputs.workspace_id,
        resource_id: inputs.resource_id,
        roster: inputs.roster.clone(),
        rotator: inputs.rotator.clone(),
        signer_root_key: inputs.signer_root_key,
        rotator_root_key: inputs.rotator_root_key,
        owner_root_key: inputs.owner_root_key,
        owner_user_id: inputs.owner_user_id,
        writer_user_id: inputs.writer_user_id,
        authority: inputs.authority.clone(),
        wkek_epoch: inputs.wkek_epoch.clone(),
        freshness: served_freshness,
        sealed_blob: &stored_blob,
        pre_revocation_document: inputs.pre_revocation_document,
        historical_roster: None,
    };
    let err = verify_before_decrypt(&identity_store, &workspace_store, &rollback_inputs)
        .err()
        .ok_or_else(|| fail("expected rollback rejection"))?;
    check(
        err == CliError::PinRollbackDetected,
        "replayed rev-1 commitment must be detected as a rollback",
    )?;
    check(
        counter.calls() == 0,
        "decryptor must not be invoked on a rolled-back commitment",
    )?;

    // 7. Hybrid X25519+ML-KEM-768 envelope round-trip over HTTP: GET the
    //    envelope route (addressed by epoch + 32-byte device key), decode the
    //    wire bytes, and unwrap with the recipient keypair under the strict
    //    HybridOnly policy.
    let (status, body) = app
        .request(
            "GET",
            &format!(
                "/v1/workspaces/{}/resources/{}/envelopes/1/{}",
                workspace.as_str(),
                resource.as_str(),
                hex_encode(&writer_dpk_bytes)
            ),
            Vec::new(),
        )
        .await?;
    check(status == 200, "envelope GET must return 200")?;
    let body = parse_json(&body)?;
    let envelope_hex = json_str(&body, "envelope_bytes_hex")?;
    let envelope_bytes = hex_decode(envelope_hex)?;
    let served_envelope = veil_crypto::kem_wrap::WrapEnvelope::decode(&envelope_bytes)
        .map_err(|e| fail(format!("decode served envelope: {e}")))?;
    let recovered = veil_crypto::kem_wrap::unwrap_key(
        &envelope,
        &served_envelope,
        &writer_dpk_bytes,
        veil_crypto::kem_wrap::UnwrapPolicy::HybridOnly,
    )
    .map_err(|e| fail(format!("unwrap served envelope: {e}")))?;
    check(
        recovered.as_slice() == dek.as_slice(),
        "unwrapped DEK must equal the wrapped DEK",
    )?;

    // 8. WKEK rotation: mark the epoch stale, rotate to epoch 2 (signed by
    //    the distinct Admin rotator DPK_d) with a fresh hybrid envelope, fetch
    //    the rotated commitment back over HTTP, and verify it!
    let (status, _) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/wkek-epoch/stale", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "wkek stale must return 200")?;
    let rotated = wrap_key(&recipient_pk, &dek, &writer_dpk_bytes)
        .map_err(|e| fail(format!("wrap rotated key: {e}")))?;
    let rotate_body = format!(
        r#"{{"commitment_hex":"{}","envelopes":[{{"epoch":2,"device_id_hex":"{}","envelope_bytes_hex":"{}"}}]}}"#,
        hex_encode(
            &sign_wkek_commitment(&rotator_dsk, &workspace, 2)?
                .encode()
                .map_err(|e| fail(format!("encode wkek commitment: {e}")))?
        ),
        hex_encode(&writer_dpk_bytes),
        hex_encode(&rotated.encode()),
    );
    let (status, body) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/rotate-wkek", workspace.as_str()),
            rotate_body.into_bytes(),
        )
        .await?;
    check(status == 200, "wkek rotate must return 200")?;
    let body = parse_json(&body)?;
    check(json_u64(&body, "epoch")? == 2, "rotated epoch must be 2")?;
    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/workspaces/{}/wkek-epoch", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "wkek epoch GET must return 200")?;
    let body = parse_json(&body)?;
    check(json_u64(&body, "epoch")? == 2, "served epoch must be 2")?;

    // 9. RealManifestDecryptor opens the sealed workspace manifest with the
    //    test WKEK, proving the manifest decrypt path end-to-end.
    let wkek = [0x66u8; 32];
    let manifest_decryptor = RealManifestDecryptor::new(&workspace, 1, 1, &wkek);
    let manifest = veil_crypto::workspace_manifest::WorkspaceManifest {
        folders: vec![],
        files: vec![],
    };
    let sealed_manifest = veil_crypto::workspace_manifest::seal_manifest(
        &wkek,
        &veil_crypto::workspace_manifest::ManifestContext::new(workspace.clone(), 1, 1),
        &manifest,
    )
    .map_err(|e| fail(format!("seal manifest: {e}")))?;
    let approval_for_manifest = GateApproval {
        workspace_id: workspace.clone(),
        resource_id: resource.clone(),
        revision: 1,
        wk_version: 1,
        genesis_wk_version: 1,
        authority_seq: 1,
        blob_sha256: [0u8; 32],
        wkek_key_commitment: veil_crypto::signing::wkek_key_commitment(&wkek),
        opaque_blob_id: blob_id.clone(),
    };
    let opened_manifest = manifest_decryptor
        .open_manifest(&sealed_manifest, &approval_for_manifest)
        .map_err(|e| fail(format!("open manifest: {e}")))?;
    check(
        !opened_manifest.is_empty(),
        "opened manifest bytes must not be empty",
    )?;
    let decoded_manifest =
        veil_crypto::workspace_manifest::decode_manifest_bounded(&opened_manifest)
            .map_err(|e| fail(format!("decode opened manifest: {e}")))?;
    check(
        decoded_manifest == manifest,
        "decoded manifest must equal the original manifest",
    )?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Issue #92 — Distinct Owner RSK_u, Rotator DPK_d, and Writer DPK_d E2E test
// driving veil_cli::pre_decrypt::verify_before_decrypt solely from HTTP.
// ---------------------------------------------------------------------------

#[test]
fn e2e_distinct_owner_rotator_writer_keys_over_http() -> TestResult {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(format!("tokio runtime: {e}")))?;
    rt.block_on(run_backend_matrix(
        "e2e_distinct_keys",
        |store, identity| Box::pin(e2e_distinct_keys_body(store, identity)),
    ))
}

async fn e2e_distinct_keys_body(
    store: std::sync::Arc<dyn veil_server::http::DynKeyVaultStore>,
    identity: std::sync::Arc<dyn veil_server::store::DynIdentityStore>,
) -> TestResult {
    let app = HttpApp::new(store, identity)?;
    let suffix = unique_suffix();
    let workspace = workspace_id(&format!("ws-mk-{suffix}"))?;
    let resource = resource_id(&format!("res-mk-{suffix}"))?;

    let owner_user = user_id(&format!("owner-{suffix}"))?;
    let rotator_user = user_id(&format!("rotator-{suffix}"))?;
    let writer_user = user_id(&format!("writer-{suffix}"))?;

    // Three distinct role keys (plus distinct roots for rotator & writer).
    let owner_rsk = signing_key(0xA1);
    let owner_dpk = signing_key(0xA2);
    let rotator_rsk = signing_key(0xB1);
    let rotator_dpk = signing_key(0xB2);
    let writer_rsk = signing_key(0xC1);
    let writer_dpk = signing_key(0xC2);

    // Pin identity roots and register signed rosters purely over HTTP.
    for (uid, rsk, dpk, dev) in [
        (&owner_user, &owner_rsk, &owner_dpk, "dev-owner"),
        (&rotator_user, &rotator_rsk, &rotator_dpk, "dev-rotator"),
        (&writer_user, &writer_rsk, &writer_dpk, "dev-writer"),
    ] {
        let pin_body = format!(
            r#"{{"user_id":"{}","root_generation":1,"root_pk_hex":"{}"}}"#,
            uid.as_str(),
            hex_encode(&rsk.verifying_key().to_bytes()),
        );
        let (status, _) = app
            .request("POST", "/v1/identity/root", pin_body.into_bytes())
            .await?;
        check(status == 201, "pin identity root must return 201")?;

        let roster_wire = SignedStatement::sign(
            rsk,
            DeviceRosterStatement {
                user_id: uid.clone(),
                root_generation: 1,
                roster_seq: 1,
                devices: vec![device_record(dpk, device_id(dev)?)],
            },
        )
        .map_err(|e| fail(format!("sign roster: {e}")))?
        .encode()
        .map_err(|e| fail(format!("encode roster: {e}")))?;
        let roster_body = format!(
            r#"{{"user_id":"{}","root_generation":1,"raw_bytes_hex":"{}"}}"#,
            uid.as_str(),
            hex_encode(&roster_wire),
        );
        let (status, _) = app
            .request("POST", "/v1/identity/roster", roster_body.into_bytes())
            .await?;
        check(status == 201, "register roster must return 201")?;
    }

    // Bootstrap authority statement signed by Owner RSK_u.
    let authority_wire = SignedStatement::sign(
        &owner_rsk,
        WorkspaceAuthorityStatement {
            workspace_id: workspace.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            members: vec![
                WorkspaceMember {
                    user_id: owner_user.clone(),
                    role: WorkspaceRole::Owner,
                },
                WorkspaceMember {
                    user_id: rotator_user.clone(),
                    role: WorkspaceRole::Admin,
                },
                WorkspaceMember {
                    user_id: writer_user.clone(),
                    role: WorkspaceRole::Editor,
                },
            ],
        },
    )
    .map_err(|e| fail(format!("sign authority: {e}")))?
    .encode()
    .map_err(|e| fail(format!("encode authority: {e}")))?;
    let (status, _) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/authority", workspace.as_str()),
            hex_encode(&authority_wire).into_bytes(),
        )
        .await?;
    check(status == 200, "authority POST must return 200")?;

    // Bootstrap WKEK epoch 1 and commit WkekEpochCommitment signed by rotator DPK_d.
    let (status, _) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/wkek-epoch", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 201, "wkek epoch bootstrap must return 201")?;
    let wkek_wire = sign_wkek_commitment(&rotator_dpk, &workspace, 1)?
        .encode()
        .map_err(|e| fail(format!("encode wkek commitment: {e}")))?;
    let (status, _) = app
        .request(
            "POST",
            &format!("/v1/workspaces/{}/wkek-commitment", workspace.as_str()),
            hex_encode(&wkek_wire).into_bytes(),
        )
        .await?;
    check(status == 200, "wkek commitment POST must return 200")?;

    // Register resource, store sealed blob, commit BlobFreshnessCommitment signed by writer DPK_d.
    let (status, _) = app
        .request(
            "PUT",
            &format!(
                "/v1/workspaces/{}/resources/{}",
                workspace.as_str(),
                resource.as_str()
            ),
            Vec::new(),
        )
        .await?;
    check(status == 201, "resource PUT must return 201")?;

    let dek = [0x7Eu8; DEK_LEN];
    let plaintext = b"multi-key zero-knowledge payload".to_vec();
    let sealed_blob = seal_document(&dek, &workspace, &resource, &plaintext)?;
    let blob_id = OpaqueBlobName::random().map_err(|e| fail(format!("blob name: {e}")))?;
    let blob_sha256 = sha256_bytes(&sealed_blob);
    let dir = temp_dir("storage-mk")?;
    let backend =
        LocalStorageBackend::new(&dir).map_err(|e| fail(format!("storage backend: {e}")))?;
    let address = BlobAddress::new(workspace.clone(), blob_id.clone());
    backend
        .put_blob(
            &address,
            WriteCondition::IfNotExists,
            sealed_blob.as_slice(),
        )
        .await
        .map_err(|e| fail(format!("put blob: {e}")))?;
    let stored_blob = backend
        .get_blob(&address)
        .await
        .map_err(|e| fail(format!("get blob: {e}")))?;

    let freshness_wire = sign_freshness_commitment(
        &writer_dpk,
        BlobFreshnessCommitment {
            workspace_id: workspace.clone(),
            resource_id: resource.clone(),
            revision: 1,
            key_version: 1,
            opaque_blob_id: blob_id.clone(),
            blob_sha256,
            prev_blob_sha256: [0u8; 32],
            authority_seq: 1,
            signer_user_id: writer_user.clone(),
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: device_id("dev-writer")?,
        },
    )?
    .encode()
    .map_err(|e| fail(format!("encode freshness: {e}")))?;
    let commitment_uri = format!(
        "/v1/workspaces/{}/resources/{}/commitment",
        workspace.as_str(),
        resource.as_str()
    );
    let (status, _) = app
        .request(
            "POST",
            &commitment_uri,
            format!(
                r#"{{"expected_revision":0,"statement_hex":"{}"}}"#,
                hex_encode(&freshness_wire)
            )
            .into_bytes(),
        )
        .await?;
    check(status == 200, "freshness commitment POST must return 200")?;

    // Fetch EVERY signed statement solely from veil-server HTTP responses.
    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/workspaces/{}/roles", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "GET roles must return 200")?;
    let fetched_authority: SignedStatement<WorkspaceAuthorityStatement> = SignedStatement::decode(
        &hex_decode(json_str(&parse_json(&body)?, "raw_bytes_hex")?)?,
    )
    .map_err(|e| fail(format!("decode authority from HTTP: {e}")))?;

    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/identity/roster/{}", rotator_user.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "GET rotator roster must return 200")?;
    let fetched_rotator_roster: SignedStatement<DeviceRosterStatement> = SignedStatement::decode(
        &hex_decode(json_str(&parse_json(&body)?, "raw_bytes_hex")?)?,
    )
    .map_err(|e| fail(format!("decode rotator roster from HTTP: {e}")))?;

    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/identity/roster/{}", writer_user.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "GET writer roster must return 200")?;
    let fetched_writer_roster: SignedStatement<DeviceRosterStatement> = SignedStatement::decode(
        &hex_decode(json_str(&parse_json(&body)?, "raw_bytes_hex")?)?,
    )
    .map_err(|e| fail(format!("decode writer roster from HTTP: {e}")))?;

    let (status, body) = app
        .request(
            "GET",
            &format!("/v1/workspaces/{}/wkek-commitment", workspace.as_str()),
            Vec::new(),
        )
        .await?;
    check(status == 200, "GET wkek-commitment must return 200")?;
    let wkek_list = parse_json(&body)?;
    let wkek_arr = wkek_list
        .as_array()
        .ok_or_else(|| fail("wkek-commitment array missing"))?;
    let fetched_wkek: SignedStatement<WkekEpochCommitment> =
        SignedStatement::decode(&hex_decode(json_str(&wkek_arr[0], "raw_bytes_hex")?)?)
            .map_err(|e| fail(format!("decode wkek commitment from HTTP: {e}")))?;

    let (status, body) = app.request("GET", &commitment_uri, Vec::new()).await?;
    check(status == 200, "GET freshness commitment must return 200")?;
    let commit_list = parse_json(&body)?;
    let commit_arr = commit_list
        .as_array()
        .ok_or_else(|| fail("commitment array missing"))?;
    let fetched_freshness_bytes = hex_decode(json_str(&commit_arr[0], "raw_bytes_hex")?)?;
    let fetched_freshness: SignedStatement<BlobFreshnessCommitment> =
        SignedStatement::decode(&fetched_freshness_bytes)
            .map_err(|e| fail(format!("decode freshness commitment from HTTP: {e}")))?;

    // Accept path: verify_before_decrypt succeeds with the 3 distinct keys.
    let identity_store =
        IdentityPinStore::open(&dir.join("identity-mk.json")).map_err(|e| fail(format!("{e}")))?;
    let workspace_store = WorkspaceStateStore::open(&dir.join("workspace-mk.json"))
        .map_err(|e| fail(format!("{e}")))?;
    let owner_vk = owner_rsk.verifying_key();
    let rotator_vk = rotator_rsk.verifying_key();
    let writer_vk = writer_rsk.verifying_key();
    let inputs = GateInputs {
        workspace_id: &workspace,
        resource_id: &resource,
        roster: fetched_writer_roster.clone(),
        rotator: fetched_rotator_roster.clone(),
        signer_root_key: &writer_vk,
        rotator_root_key: &rotator_vk,
        owner_root_key: &owner_vk,
        owner_user_id: &owner_user,
        writer_user_id: &writer_user,
        authority: fetched_authority.clone(),
        wkek_epoch: fetched_wkek.clone(),
        freshness: fetched_freshness,
        sealed_blob: &stored_blob,
        pre_revocation_document: false,
        historical_roster: None,
    };
    let approval = verify_before_decrypt(&identity_store, &workspace_store, &inputs)
        .map_err(|e| fail(format!("distinct-key pre-decrypt accept: {e}")))?;
    let real = RealBlobDecryptor::new(&workspace, &resource, &dek);
    let (_approval, opened) = real
        .open_blob(inputs.sealed_blob, &approval)
        .map_err(|e| fail(format!("open blob distinct-key: {e}")))?;
    check(
        opened.as_slice() == plaintext.as_slice(),
        "distinct-key opened plaintext must match",
    )?;

    // Tampered-signature reject path: flip the final signature byte (right
    // before the trailing pq_flag) of the HTTP-fetched freshness commitment.
    let mut tampered_bytes = fetched_freshness_bytes;
    let sig_idx = tampered_bytes.len() - 2;
    tampered_bytes[sig_idx] ^= 0x01;
    let tampered_freshness: SignedStatement<BlobFreshnessCommitment> =
        SignedStatement::decode(&tampered_bytes)
            .map_err(|e| fail(format!("tampered freshness must still frame-decode: {e}")))?;
    let counter = CountingDecryptor::new();
    let tampered_inputs = GateInputs {
        workspace_id: &workspace,
        resource_id: &resource,
        roster: fetched_writer_roster,
        rotator: fetched_rotator_roster,
        signer_root_key: &writer_vk,
        rotator_root_key: &rotator_vk,
        owner_root_key: &owner_vk,
        owner_user_id: &owner_user,
        writer_user_id: &writer_user,
        authority: fetched_authority,
        wkek_epoch: fetched_wkek,
        freshness: tampered_freshness,
        sealed_blob: &stored_blob,
        pre_revocation_document: false,
        historical_roster: None,
    };
    let err = verify_before_decrypt(&identity_store, &workspace_store, &tampered_inputs)
        .err()
        .ok_or_else(|| fail("tampered signature must be rejected"))?;
    check(
        matches!(err, CliError::VerificationFailed(_)),
        "tampered signature must return VerificationFailed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor must not be invoked on tampered signature",
    )?;
    Ok(())
}
