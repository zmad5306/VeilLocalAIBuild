//! End-to-end pre-decrypt tamper/rollback gate tests (Issue #39).
//!
//! Dual-backend suite: the gate is exercised against the in-memory
//! `veil_server::InMemoryKeyVaultStore` always, and against the real
//! PostgreSQL 16 `veil_server::PostgresKeyVaultStore` whenever `DATABASE_URL`
//! is set (zero `#[ignore]` carve-outs), paired with the `veil_storage`
//! `LocalStorageBackend` conformance driver.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;

use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use veil_cli::identity_pin_store::IdentityPinStore;
use veil_cli::pre_decrypt::{
    verify_before_decrypt, BlobDecryptor, CountingDecryptor, FailOnCallDecryptor, GateApproval,
    GateInputs, ManifestDecryptor, RealBlobDecryptor, RealManifestDecryptor,
};
use veil_cli::workspace_state_store::WorkspaceStateStore;
use veil_cli::CliError;
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
use veil_crypto::blob_stream::{AeadAlgorithm, DocumentMetadata, OpaqueBlobName, DEK_LEN};
use veil_crypto::signing::{
    wkek_key_commitment, BlobFreshnessCommitment, DeviceRecord, DeviceRosterStatement,
    DeviceStatus, SignedStatement, WkekEpochCommitment, WorkspaceAuthorityStatement,
    WorkspaceMember, WorkspaceRole, ED25519_SIG_LEN,
};
use veil_crypto::workspace_manifest::{
    decode_manifest_bounded, seal_manifest, FileEntry, FolderEntry, FolderId, ManifestContext,
    VirtualPath, WorkspaceManifest,
};
use veil_server::store::DEFAULT_COMMITMENT_PAGE_LIMIT;
use veil_server::{
    AuthorityStatementRecord, BlobFreshnessCommitmentInput, InMemoryKeyVaultStore, KeyVaultStore,
    OpaqueResource, PostgresKeyVaultStore, WkekEpochCommitmentRecord,
};
use veil_storage::{BlobAddress, LocalStorageBackend, StorageBackend, WriteCondition};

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
    format!("x{epoch:013x}-{n:04x}")
}

fn temp_dir(tag: &str) -> TestResult<PathBuf> {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "veil-cli-int-test-{}-{tag}-{n}",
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

// ---------------------------------------------------------------------------
// Fixture identity contract (see `GateFixture`): the gate verifies the
// WKEK-epoch rotator as a SEPARATE user (`rotator-user`) whose root key
// (`rotator_root_signer`) signs the rotator roster statement; the rotator
// roster lists that root key as an `Active` device (root-key recovery) plus
// the rotator device key (`rotator_signer`) as an `Active` device, and the
// WKEK epoch commitment is signed by `rotator_signer` so it verifies against
// exactly that device's `DPK_d`. The freshness writer key is resolved by
// device-id match in the primary roster (`writer_signer`), and the authority
// statement carries the rotator user as an `Admin` member.
// ---------------------------------------------------------------------------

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

/// Gate-then-decrypt helper proving the decryptor is called ONLY when
/// `verify_before_decrypt` returns `Ok(approval)`.
fn open_through_gate<D: BlobDecryptor>(
    identity_store: &IdentityPinStore,
    workspace_store: &WorkspaceStateStore,
    inputs: &GateInputs<'_>,
    decryptor: &D,
) -> veil_cli::Result<(GateApproval, zeroize::Zeroizing<Vec<u8>>)> {
    let approval = verify_before_decrypt(identity_store, workspace_store, inputs)?;
    let plaintext = decryptor.open_blob(inputs.sealed_blob, &approval)?;
    Ok((approval, plaintext.1))
}

struct GateFixture {
    dir: PathBuf,
    identity_store: IdentityPinStore,
    workspace_store: WorkspaceStateStore,
    /// Workspace Owner root signing key (`RSK_u`): signs the device roster and
    /// the workspace authority statement.
    owner_signer: SigningKey,
    /// Owner root verifying key (`RPK_u`), pinned by the identity store.
    owner_root_key: VerifyingKey,
    /// Writer device signing key (`DSK_d`): signs blob freshness commitments;
    /// its public key is registered in the roster's `DeviceRecord.ed25519_dpk`.
    writer_signer: SigningKey,
    /// Rotator device signing key (`DSK_d`): signs WKEK epoch commitments.
    rotator_signer: SigningKey,
    /// Rotator user root signing key (`RSK_u` of the `rotator-user` identity):
    /// signs the rotator roster statement; its verifying key is pinned in the
    /// identity store as the rotator user's root key.
    rotator_root_signer: SigningKey,
    rotator_root_vk: ed25519_dalek::VerifyingKey,
    rotator_user_id: UserId,
    rotator_device_id: DeviceId,
    workspace_id: WorkspaceId,
    resource_id: ResourceId,
    user_id: UserId,
    device_id: DeviceId,
    dek: [u8; DEK_LEN],
    wkek: [u8; 32],
    plaintext: Vec<u8>,
    sealed_blob: Vec<u8>,
    blob_id: OpaqueBlobName,
    blob_sha256: [u8; 32],
}

impl Drop for GateFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

type StandardStatements = (
    SignedStatement<DeviceRosterStatement>,
    SignedStatement<WorkspaceAuthorityStatement>,
    SignedStatement<WkekEpochCommitment>,
    SignedStatement<BlobFreshnessCommitment>,
);

impl GateFixture {
    fn new(tag: &str) -> TestResult<Self> {
        let dir = temp_dir(tag)?;
        let identity_store =
            IdentityPinStore::open(&dir.join("identity.json")).map_err(|e| fail(format!("{e}")))?;
        let workspace_store = WorkspaceStateStore::open(&dir.join("workspace.json"))
            .map_err(|e| fail(format!("{e}")))?;
        let owner_signer = signing_key(0x42);
        let owner_root_key = owner_signer.verifying_key();
        let writer_signer = signing_key(0x43);
        let rotator_signer = signing_key(0x44);
        let rotator_root_signer = signing_key(0x45);
        let rotator_user_id = user_id("rotator-user")?;
        let rotator_device_id = device_id("device-rotator")?;
        let suffix = unique_suffix();
        let workspace_id = workspace_id(&format!("ws-gate-{suffix}"))?;
        let resource_id = resource_id(&format!("res-gate-{suffix}"))?;
        let user_id = user_id("alice")?;
        let device_id = device_id("device-laptop")?;
        let dek = [0x5Au8; DEK_LEN];
        let wkek = [0xAAu8; 32];
        let plaintext = b"confidential client contract v1".to_vec();
        let metadata = DocumentMetadata {
            filename: "secret-contract.docx".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            created_at_ms: 100,
            modified_at_ms: 200,
            workspace_id: workspace_id.clone(),
            resource_id: resource_id.clone(),
            chunk_size: 4096,
        };
        let sealed_blob = veil_crypto::blob_stream::seal_blob_stream(
            &dek,
            AeadAlgorithm::default(),
            &metadata,
            &plaintext,
        )
        .map_err(|e| fail(format!("seal blob: {e}")))?;
        let blob_id = OpaqueBlobName::random().map_err(|e| fail(format!("blob name: {e}")))?;
        let blob_sha256 = sha256_bytes(&sealed_blob);
        Ok(Self {
            dir,
            identity_store,
            workspace_store,
            owner_signer,
            owner_root_key,
            writer_signer,
            rotator_signer,
            rotator_root_signer: rotator_root_signer.clone(),
            rotator_root_vk: rotator_root_signer.verifying_key(),
            rotator_user_id,
            rotator_device_id,
            workspace_id,
            resource_id,
            user_id,
            device_id,
            dek,
            wkek,
            plaintext,
            sealed_blob,
            blob_id,
            blob_sha256,
        })
    }

    fn seal_revision(&self, plaintext: &[u8]) -> TestResult<(Vec<u8>, OpaqueBlobName, [u8; 32])> {
        let metadata = DocumentMetadata {
            filename: "secret-contract.docx".to_owned(),
            mime_type: "application/octet-stream".to_owned(),
            created_at_ms: 100,
            modified_at_ms: 300,
            workspace_id: self.workspace_id.clone(),
            resource_id: self.resource_id.clone(),
            chunk_size: 4096,
        };
        let sealed = veil_crypto::blob_stream::seal_blob_stream(
            &self.dek,
            AeadAlgorithm::default(),
            &metadata,
            plaintext,
        )
        .map_err(|e| fail(format!("seal blob revision: {e}")))?;
        let blob_id = OpaqueBlobName::random().map_err(|e| fail(format!("blob name: {e}")))?;
        let digest = sha256_bytes(&sealed);
        Ok((sealed, blob_id, digest))
    }

    fn device_record(&self, dev: DeviceId, status: DeviceStatus) -> DeviceRecord {
        // The gate resolves the freshness writer key by device-id match against
        // `freshness.signer_device_id`, so only the writer device record carries
        // the writer verifying key. The rotator device record carries the
        // rotator device key (`rotator_signer`), which signs WKEK epoch
        // commitments; the rotator root key is registered in the ROTATOR roster.
        let dpk = if dev.as_str() == "device-rotator" {
            self.rotator_signer.verifying_key()
        } else {
            self.writer_signer.verifying_key()
        };
        self.device_record_with_dpk(dev, dpk, status)
    }

    fn device_record_with_dpk(
        &self,
        dev: DeviceId,
        dpk: VerifyingKey,
        status: DeviceStatus,
    ) -> DeviceRecord {
        DeviceRecord {
            device_id: dev,
            x25519_pk: [0x11; 32],
            ml_kem_ek: [0x22; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN],
            ed25519_dpk: dpk.to_bytes(),
            status,
        }
    }

    fn sign_roster(
        &self,
        signer: &SigningKey,
        root_generation: u64,
        roster_seq: u64,
        devices: Vec<DeviceRecord>,
    ) -> TestResult<SignedStatement<DeviceRosterStatement>> {
        self.sign_roster_as(
            signer,
            self.user_id.clone(),
            root_generation,
            roster_seq,
            devices,
        )
    }

    fn sign_roster_as(
        &self,
        signer: &SigningKey,
        user: UserId,
        root_generation: u64,
        roster_seq: u64,
        devices: Vec<DeviceRecord>,
    ) -> TestResult<SignedStatement<DeviceRosterStatement>> {
        SignedStatement::sign(
            signer,
            DeviceRosterStatement {
                user_id: user,
                root_generation,
                roster_seq,
                devices,
            },
        )
        .map_err(|e| fail(format!("sign roster: {e}")))
    }

    // The rotator user's signed roster: the rotator root key
    // (`rotator_root_signer`) signs this statement and its verifying key
    // is supplied to the gate EXPLICITLY via `GateInputs.rotator_root_key`
    // (never recovered from the device list); the roster lists only the
    // rotator's Active device key (`rotator_signer`), which signs WKEK
    // epoch commitments and verifies against exactly that device's
    // `DPK_d`.
    fn sign_rotator_roster(
        &self,
        root_generation: u64,
        roster_seq: u64,
    ) -> TestResult<SignedStatement<DeviceRosterStatement>> {
        self.sign_roster_as(
            &self.rotator_root_signer,
            self.rotator_user_id.clone(),
            root_generation,
            roster_seq,
            vec![self.device_record_with_dpk(
                self.rotator_device_id.clone(),
                self.rotator_signer.verifying_key(),
                DeviceStatus::Active,
            )],
        )
    }

    fn sign_authority(
        &self,
        signer: &SigningKey,
        authority_seq: u64,
        genesis_wk_version: u64,
    ) -> TestResult<SignedStatement<WorkspaceAuthorityStatement>> {
        SignedStatement::sign(
            signer,
            WorkspaceAuthorityStatement {
                workspace_id: self.workspace_id.clone(),
                authority_seq,
                genesis_wk_version,
                members: vec![
                    WorkspaceMember {
                        user_id: self.user_id.clone(),
                        role: WorkspaceRole::Owner,
                    },
                    WorkspaceMember {
                        user_id: self.rotator_user_id.clone(),
                        role: WorkspaceRole::Admin,
                    },
                ],
            },
        )
        .map_err(|e| fail(format!("sign authority: {e}")))
    }

    fn sign_epoch(
        &self,
        signer: &SigningKey,
        wk_version: u64,
        authority_seq: u64,
    ) -> TestResult<SignedStatement<WkekEpochCommitment>> {
        SignedStatement::sign(
            signer,
            WkekEpochCommitment {
                workspace_id: self.workspace_id.clone(),
                wk_version,
                authority_seq,
                wkek_key_commitment: wkek_key_commitment(&self.wkek),
                recipient_devices_hash: [0x44; 32],
            },
        )
        .map_err(|e| fail(format!("sign epoch: {e}")))
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_freshness(
        &self,
        signer: &SigningKey,
        revision: u64,
        key_version: u64,
        authority_seq: u64,
        blob_id: OpaqueBlobName,
        blob_sha256: [u8; 32],
        prev_blob_sha256: [u8; 32],
        signer_user: UserId,
        signer_root_generation: u64,
        signer_roster_seq: u64,
    ) -> TestResult<SignedStatement<BlobFreshnessCommitment>> {
        SignedStatement::sign(
            signer,
            BlobFreshnessCommitment {
                workspace_id: self.workspace_id.clone(),
                resource_id: self.resource_id.clone(),
                revision,
                key_version,
                opaque_blob_id: blob_id,
                blob_sha256,
                prev_blob_sha256,
                authority_seq,
                signer_user_id: signer_user,
                signer_root_generation,
                signer_roster_seq,
                signer_device_id: self.device_id.clone(),
            },
        )
        .map_err(|e| fail(format!("sign freshness: {e}")))
    }

    fn default_inputs<'a>(
        &'a self,
        roster: SignedStatement<DeviceRosterStatement>,
        authority: SignedStatement<WorkspaceAuthorityStatement>,
        wkek_epoch: SignedStatement<WkekEpochCommitment>,
        freshness: SignedStatement<BlobFreshnessCommitment>,
        sealed_blob: &'a [u8],
    ) -> TestResult<GateInputs<'a>> {
        Ok(GateInputs {
            workspace_id: &self.workspace_id,
            resource_id: &self.resource_id,
            roster,
            rotator: self.sign_rotator_roster(1, 1)?,
            owner_root_key: &self.owner_root_key,
            owner_user_id: &self.user_id,
            writer_user_id: &self.user_id,
            signer_root_key: &self.owner_root_key,
            rotator_root_key: &self.rotator_root_vk,
            authority,
            wkek_epoch,
            freshness,
            sealed_blob,
            pre_revocation_document: false,
            historical_roster: None,
        })
    }

    fn standard_statements(&self) -> TestResult<StandardStatements> {
        let roster = self.sign_roster(
            &self.owner_signer,
            1,
            1,
            vec![self.device_record(self.device_id.clone(), DeviceStatus::Active)],
        )?;
        let authority = self.sign_authority(&self.owner_signer, 1, 1)?;
        let epoch = self.sign_epoch(&self.rotator_signer, 1, 1)?;
        let freshness = self.sign_freshness(
            &self.writer_signer,
            1,
            1,
            1,
            self.blob_id.clone(),
            self.blob_sha256,
            [0u8; 32],
            self.user_id.clone(),
            1,
            1,
        )?;
        Ok((roster, authority, epoch, freshness))
    }
}

// ---------------------------------------------------------------------------
// Negative / cryptographic tamper tests (zero decrypt invocations proven)
// ---------------------------------------------------------------------------

#[test]
fn single_byte_tampering_of_blob_and_every_statement_never_invokes_decrypt() -> TestResult {
    let fx = GateFixture::new("single-byte-tamper")?;
    let counter = CountingDecryptor::new();
    let fail_on_call = FailOnCallDecryptor;

    // 1. Sealed blob single-byte flip.
    let (r, a, e, f) = fx.standard_statements()?;
    let mut bad_blob = fx.sealed_blob.clone();
    if let Some(last) = bad_blob.last_mut() {
        *last ^= 0x01;
    }
    let inputs = fx.default_inputs(r, a, e, f, &bad_blob)?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected tampered blob error"))?;
    // A single-byte flip inside the sealed blob breaks its AEAD authentication
    // tag; the gate fails closed with the typed authentication error.
    check(
        err == CliError::verification_failed("blob-sha256-mismatch"),
        "expected authentication-failed for a tampered sealed blob",
    )?;
    check(counter.calls() == 0, "decryptor called on tampered blob")?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &inputs,
            &fail_on_call,
        )
        .err()
            == Some(CliError::verification_failed("blob-sha256-mismatch")),
        "FailOnCallDecryptor was invoked on tampered blob",
    )?;

    // Neither store may have been mutated by the failed attempt.
    check(
        fx.identity_store
            .pin(&fx.user_id)
            .map_err(|e| fail(format!("{e}")))?
            .is_none(),
        "identity store mutated on failed gate",
    )?;
    check(
        fx.workspace_store
            .workspace_pin(&fx.workspace_id)
            .map_err(|e| fail(format!("{e}")))?
            .is_none(),
        "workspace store mutated on failed gate",
    )?;

    // 2. Tampered signature on each of the 4 statements.
    let (mut r, a, e, f) = fx.standard_statements()?;
    r.signature.ed25519_signature[0] ^= 0x01;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).is_err(),
        "tampered roster sig must fail",
    )?;

    let (r, mut a, e, f) = fx.standard_statements()?;
    a.signature.ed25519_signature[0] ^= 0x01;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).is_err(),
        "tampered authority sig must fail",
    )?;

    let (r, a, mut e, f) = fx.standard_statements()?;
    e.signature.ed25519_signature[0] ^= 0x01;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).is_err(),
        "tampered epoch sig must fail",
    )?;

    let (r, a, e, mut f) = fx.standard_statements()?;
    f.statement.revision = 2; // transcript tamper without re-signing
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).is_err(),
        "tampered freshness transcript must fail",
    )?;

    check(
        counter.calls() == 0,
        "decryptor called on tampered statement",
    )?;
    Ok(())
}

#[test]
fn malleable_high_s_small_order_r_trailing_bytes_and_pq_slot_fail_closed() -> TestResult {
    let fx = GateFixture::new("ed25519-strict")?;
    let counter = CountingDecryptor::new();

    // Malleable high-S (S >= L): fill upper 32 bytes with 0xff.
    let (r, a, e, mut f) = fx.standard_statements()?;
    f.signature.ed25519_signature[32..].fill(0xff);
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected malleable S error"))?;
    check(
        err == CliError::verification_failed("invalid-signature"),
        "expected invalid-signature for malleable S",
    )?;

    // Small-order R (all-zero signature = identity point R, S = 0). The epoch
    // is verified against the rotator device key; an all-zero signature never
    // strictly verifies, so the gate fails closed (invalid-signature or
    // rotator-device-absent when no Active rotator device matches).
    let (r, a, mut e, f) = fx.standard_statements()?;
    e.signature.ed25519_signature = [0u8; ED25519_SIG_LEN];
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected small-order R error"))?;
    check(
        err == CliError::verification_failed("invalid-signature")
            || err == CliError::verification_failed("rotator-device-absent"),
        "expected fail-closed error for small-order R",
    )?;

    // Unexpected pq_signature on classical Ed25519 envelope.
    let (r, mut a, e, f) = fx.standard_statements()?;
    a.signature.pq_signature = Some(vec![1, 2, 3, 4]);
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected unexpected pq signature error"))?;
    check(
        err == CliError::verification_failed("unexpected-pq-signature"),
        "expected unexpected-pq-signature",
    )?;

    // Non-canonical trailing bytes on wire decode for every statement type.
    let (r, a, e, f) = fx.standard_statements()?;
    let mut r_wire = r.encode().map_err(|e| fail(format!("{e}")))?;
    r_wire.push(0x00);
    check(
        SignedStatement::<DeviceRosterStatement>::decode(&r_wire).is_err(),
        "trailing byte in roster must fail decode",
    )?;
    let mut a_wire = a.encode().map_err(|e| fail(format!("{e}")))?;
    a_wire.push(0x00);
    check(
        SignedStatement::<WorkspaceAuthorityStatement>::decode(&a_wire).is_err(),
        "trailing byte in authority must fail decode",
    )?;
    let mut e_wire = e.encode().map_err(|e| fail(format!("{e}")))?;
    e_wire.push(0x00);
    check(
        SignedStatement::<WkekEpochCommitment>::decode(&e_wire).is_err(),
        "trailing byte in epoch must fail decode",
    )?;
    let mut f_wire = f.encode().map_err(|e| fail(format!("{e}")))?;
    f_wire.push(0x00);
    check(
        SignedStatement::<BlobFreshnessCommitment>::decode(&f_wire).is_err(),
        "trailing byte in freshness must fail decode",
    )?;

    check(counter.calls() == 0, "decryptor called on invalid Ed25519")?;
    Ok(())
}

#[test]
fn duplicate_missing_and_mismatched_roster_entries_fail_closed() -> TestResult {
    let fx = GateFixture::new("roster-checks")?;
    let counter = CountingDecryptor::new();

    // Duplicate device_id in roster.
    let dup_devices = vec![
        fx.device_record(fx.device_id.clone(), DeviceStatus::Active),
        fx.device_record(fx.device_id.clone(), DeviceStatus::Revoked),
    ];
    let r = fx.sign_roster(&fx.owner_signer, 1, 1, dup_devices)?;
    let (_, a, e, f) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("duplicate-roster-device")),
        "expected duplicate-roster-device",
    )?;

    // Missing signer device in roster (no historical snapshot supplied at
    // all): the gate must fail closed with signer-device-absent.
    let other_dev = device_id("device-other")?;
    let r = fx.sign_roster(
        &fx.owner_signer,
        1,
        1,
        vec![fx.device_record(other_dev, DeviceStatus::Active)],
    )?;
    let (_, a, e, f) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("signer-device-absent")),
        "expected signer-device-absent",
    )?;

    // Mismatched freshness.signer_user_id != roster.user_id.
    let (r, a, e, _) = fx.standard_statements()?;
    let f = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        user_id("mallory")?,
        1,
        1,
    )?;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("signer-user-mismatch")),
        "expected signer-user-mismatch",
    )?;

    check(counter.calls() == 0, "decryptor called on invalid roster")?;
    Ok(())
}

#[test]
fn historical_revoked_signer_cross_checks_pinned_identity_state() -> TestResult {
    let fx = GateFixture::new("revocation")?;
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    // Pin identity at (root_generation = 1, highest_roster_seq = 5).
    fx.identity_store
        .verify_and_advance(&fx.user_id, fx.owner_root_key.as_bytes(), 1, 5)
        .map_err(|e| fail(format!("{e}")))?;

    // Post-revocation document claiming roster_seq = 6 (NEWER than pinned 5)
    // MUST fail closed even when pre_revocation_document = true.
    let r_newer = fx.sign_roster(
        &fx.owner_signer,
        1,
        6,
        vec![
            fx.device_record(fx.device_id.clone(), DeviceStatus::Revoked),
            fx.device_record_with_dpk(
                device_id("device-rotator")?,
                fx.rotator_signer.verifying_key(),
                DeviceStatus::Revoked,
            ),
        ],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        6,
    )?;
    let mut inputs = fx.default_inputs(r_newer, a, e, f, &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("signer-device-absent")),
        "newer revoked signer must fail closed even with pre_revocation_document=true",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called for newer revoked signer",
    )?;

    // Verify pin was NOT advanced to 6.
    let pin = fx
        .identity_store
        .pin(&fx.user_id)
        .map_err(|e| fail(format!("{e}")))?
        .ok_or_else(|| fail("pin missing"))?;
    check(
        pin.highest_roster_seq == 5,
        "identity pin must not advance on rejected revoked signer",
    )?;

    // Historical document authored at signer_roster_seq = 4 with roster snapshot
    // at pinned roster_seq = 5 (device revoked at 5): rejected without hint,
    // accepted with pre_revocation_document = true.
    let r_pinned = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![
            fx.device_record(fx.device_id.clone(), DeviceStatus::Revoked),
            fx.device_record_with_dpk(
                device_id("device-rotator")?,
                fx.rotator_signer.verifying_key(),
                DeviceStatus::Revoked,
            ),
        ],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f_hist = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        4,
    )?;
    let inputs_no_hint = fx.default_inputs(
        r_pinned.clone(),
        a.clone(),
        e.clone(),
        f_hist.clone(),
        &fx.sealed_blob,
    )?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &inputs_no_hint,
            &counter,
        )
        .err()
            == Some(CliError::verification_failed("revoked-signer")),
        "revoked signer without pre_revocation hint must fail",
    )?;
    check(counter.calls() == 0, "decryptor called without hint")?;

    let mut inputs_hist = fx.default_inputs(r_pinned, a, e, f_hist, &fx.sealed_blob)?;
    inputs_hist.pre_revocation_document = true;
    inputs_hist.historical_roster = Some(
        SignedStatement::sign(
            &fx.owner_signer,
            DeviceRosterStatement {
                user_id: fx.user_id.clone(),
                root_generation: 1,
                roster_seq: 4,
                devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
            },
        )
        .map_err(|e| fail(format!("sign historical roster: {e}")))?,
    );
    let (_, pt) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs_hist, &real)
        .map_err(|e| fail(format!("historical open failed: {e}")))?;
    check(
        pt.as_slice() == fx.plaintext.as_slice(),
        "historical plaintext mismatch",
    )?;

    // Freshness claiming signer_roster_seq > roster.roster_seq fails closed.
    let r_seq5 = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![
            fx.device_record(fx.device_id.clone(), DeviceStatus::Active),
            fx.device_record_with_dpk(
                device_id("device-rotator")?,
                fx.rotator_signer.verifying_key(),
                DeviceStatus::Revoked,
            ),
        ],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f_ahead = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        6,
    )?;
    let inputs_ahead = fx.default_inputs(r_seq5, a, e, f_ahead, &fx.sealed_blob)?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &inputs_ahead,
            &counter,
        )
        .err()
            == Some(CliError::verification_failed("signer-roster-mismatch")),
        "expected signer-roster-mismatch",
    )?;
    check(counter.calls() == 0, "decryptor called on roster mismatch")?;
    Ok(())
}

#[test]
fn removed_signer_device_with_forged_or_unsigned_historical_roster_fails_closed() -> TestResult {
    let fx = GateFixture::new("removed-forged-hist")?;
    let counter = CountingDecryptor::new();

    // Pin identity at (root_generation = 1, highest_roster_seq = 5).
    fx.identity_store
        .verify_and_advance(&fx.user_id, fx.owner_root_key.as_bytes(), 1, 5)
        .map_err(|e| fail(format!("{e}")))?;

    // Current roster: the freshness signer device has been REMOVED entirely.
    let other_dev = device_id("device-other")?;
    let r = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![fx.device_record(other_dev, DeviceStatus::Active)],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        4,
    )?;

    // Attacker-forged historical roster signed with an ATTACKER keypair,
    // listing the removed signer device as Active with an attacker-controlled
    // DPK. The gate must reject it: the snapshot signature never verifies
    // against the pinned Owner RPK_u.
    let attacker_signer = signing_key(0x99);
    let attacker_dpk = attacker_signer.verifying_key();
    let forged_hist =
        fx.device_record_with_dpk(fx.device_id.clone(), attacker_dpk, DeviceStatus::Active);
    let forged = SignedStatement::sign(
        &attacker_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![forged_hist],
        },
    )
    .map_err(|e| fail(format!("sign forged historical roster: {e}")))?;

    let mut inputs =
        fx.default_inputs(r.clone(), a.clone(), e.clone(), f.clone(), &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(forged);
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected forged historical roster rejection"))?;
    check(
        err == CliError::verification_failed("invalid-signature"),
        "forged historical roster must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on forged historical roster",
    )?;

    // Unsigned variant: a self-declared historical roster signed with a DIFFERENT
    // (non-pinned) root key — its signature never verifies against the pinned
    // Owner RPK_u — also fails closed.
    let rogue_signer = signing_key(0x55);
    let zeroed = SignedStatement::sign(
        &rogue_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
        },
    )
    .map_err(|e| fail(format!("sign rogue historical roster: {e}")))?;
    let mut inputs = fx.default_inputs(r, a.clone(), e.clone(), f, &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(zeroed);
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected unsigned historical roster rejection"))?;
    check(
        err == CliError::verification_failed("invalid-signature"),
        "unsigned historical roster must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on unsigned historical roster",
    )?;
    Ok(())
}

#[test]
fn removed_signer_device_with_valid_historical_roster_requires_pre_revocation_hint() -> TestResult {
    let fx = GateFixture::new("removed-no-hint")?;
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    fx.identity_store
        .verify_and_advance(&fx.user_id, fx.owner_root_key.as_bytes(), 1, 5)
        .map_err(|e| fail(format!("{e}")))?;

    // Current roster without the signer device; historical snapshot at
    // roster_seq = 4 signed by the genuine Owner root key with the signer
    // device Active.
    let other_dev = device_id("device-other-3")?;
    let r = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![fx.device_record(other_dev, DeviceStatus::Active)],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        4,
    )?;
    let hist = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
        },
    )
    .map_err(|e| fail(format!("sign historical roster: {e}")))?;

    // pre_revocation_document = false: even a cryptographically valid
    // historical snapshot cannot rescue the removed signer device. The gate
    // fails closed with the signer-device-absent reason code.
    let mut inputs = fx.default_inputs(r, a.clone(), e.clone(), f, &fx.sealed_blob)?;
    inputs.historical_roster = Some(hist);
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected historical fallback rejection without hint"))?;
    check(
        err == CliError::verification_failed("signer-device-absent"),
        "historical fallback without pre_revocation hint must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called without pre_revocation hint",
    )?;

    // Positive regression: with pre_revocation_document = true the same
    // statements open end-to-end and the plaintext matches the fixture.
    let r_removed = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![fx.device_record(device_id("device-other-4")?, DeviceStatus::Active)],
    )?;
    let f_hist = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        4,
    )?;
    let hist_ok = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
        },
    )
    .map_err(|e| fail(format!("sign historical roster: {e}")))?;
    let mut inputs_ok =
        fx.default_inputs(r_removed, a.clone(), e.clone(), f_hist, &fx.sealed_blob)?;
    inputs_ok.pre_revocation_document = true;
    inputs_ok.historical_roster = Some(hist_ok);
    let (_, pt) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs_ok, &real)
        .map_err(|e| fail(format!("historical open failed: {e}")))?;
    check(
        pt.as_slice() == fx.plaintext.as_slice(),
        "historical plaintext mismatch",
    )?;
    Ok(())
}

#[test]
fn removed_signer_device_with_tampered_historical_snapshot_fails_closed() -> TestResult {
    let fx = GateFixture::new("removed-tampered-hist")?;
    let counter = CountingDecryptor::new();

    fx.identity_store
        .verify_and_advance(&fx.user_id, fx.owner_root_key.as_bytes(), 1, 5)
        .map_err(|e| fail(format!("{e}")))?;

    let other_dev = device_id("device-other-5")?;
    let r = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![fx.device_record(other_dev, DeviceStatus::Active)],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        4,
    )?;

    // 1. Historical snapshot whose signer device is Revoked: fails closed.
    let revoked_hist = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Revoked)],
        },
    )
    .map_err(|e| fail(format!("sign revoked historical roster: {e}")))?;
    let mut inputs =
        fx.default_inputs(r.clone(), a.clone(), e.clone(), f.clone(), &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(revoked_hist);
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("revoked-signer")),
        "Revoked signer in historical snapshot must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on revoked historical signer",
    )?;

    // 2. Historical snapshot with duplicate device_id entries.
    let dup_hist = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![
                fx.device_record(fx.device_id.clone(), DeviceStatus::Active),
                fx.device_record(fx.device_id.clone(), DeviceStatus::Active),
            ],
        },
    )
    .map_err(|e| fail(format!("sign duplicate historical roster: {e}")))?;
    let mut inputs =
        fx.default_inputs(r.clone(), a.clone(), e.clone(), f.clone(), &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(dup_hist);
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("duplicate-roster-device")),
        "duplicate historical device must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on duplicate historical devices",
    )?;

    // 3. Historical snapshot with the WRONG root_generation.
    let wrong_gen_hist = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 2,
            roster_seq: 4,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
        },
    )
    .map_err(|e| fail(format!("sign wrong-generation historical roster: {e}")))?;
    let mut inputs =
        fx.default_inputs(r.clone(), a.clone(), e.clone(), f.clone(), &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(wrong_gen_hist);
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("revoked-signer")),
        "wrong historical root_generation must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on wrong historical root_generation",
    )?;

    // 4. Historical snapshot with roster_seq >= current roster.roster_seq.
    let same_seq_hist = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 5,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
        },
    )
    .map_err(|e| fail(format!("sign same-seq historical roster: {e}")))?;
    let f_seq5 = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        5,
    )?;
    let mut inputs = fx.default_inputs(r, a, e, f_seq5, &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(same_seq_hist);
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("revoked-signer")),
        "historical roster_seq >= current must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on non-strictly-older historical roster",
    )?;
    Ok(())
}

#[test]
fn removed_signer_device_with_valid_active_historical_roster_opens_end_to_end() -> TestResult {
    let fx = GateFixture::new("removed-valid-hist")?;
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    fx.identity_store
        .verify_and_advance(&fx.user_id, fx.owner_root_key.as_bytes(), 1, 5)
        .map_err(|e| fail(format!("{e}")))?;

    // Current roster without the signer device; genuine historical snapshot at
    // roster_seq = 4 signed by the pinned Owner RPK_u with the signer device
    // Active; pre_revocation_document = true. The gate must approve and the
    // blob must decrypt to the fixture plaintext.
    let other_dev = device_id("device-other-6")?;
    let r = fx.sign_roster(
        &fx.owner_signer,
        1,
        5,
        vec![fx.device_record(other_dev, DeviceStatus::Active)],
    )?;
    let a = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let e = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let f = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        4,
    )?;
    let hist = SignedStatement::sign(
        &fx.owner_signer,
        DeviceRosterStatement {
            user_id: fx.user_id.clone(),
            root_generation: 1,
            roster_seq: 4,
            devices: vec![fx.device_record(fx.device_id.clone(), DeviceStatus::Active)],
        },
    )
    .map_err(|e| fail(format!("sign historical roster: {e}")))?;

    let mut inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    inputs.pre_revocation_document = true;
    inputs.historical_roster = Some(hist);
    let (_, pt) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &real)
        .map_err(|e| fail(format!("historical open failed: {e}")))?;
    check(
        pt.as_slice() == fx.plaintext.as_slice(),
        "historical plaintext mismatch",
    )?;
    check(
        counter.calls() == 0,
        "counting decryptor invoked unexpectedly",
    )?;
    Ok(())
}

#[test]
fn prev_blob_sha256_chain_break_and_reopen_enforced_by_gate() -> TestResult {
    let fx = GateFixture::new("chain-break")?;
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    // Revision 1 with non-zero prev_blob_sha256 fails closed.
    let (r, a, e, _) = fx.standard_statements()?;
    let f_bad_genesis = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0x77u8; 32],
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs = fx.default_inputs(r, a, e, f_bad_genesis, &fx.sealed_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("freshness-chain-genesis")),
        "expected freshness-chain-genesis",
    )?;

    // Legitimate rev 1 succeeds and pins blob_sha256.
    let (r, a, e, f1) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f1, &fx.sealed_blob)?;
    let (_, pt1) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &real)
        .map_err(|e| fail(format!("rev 1 open: {e}")))?;
    check(
        pt1.as_slice() == fx.plaintext.as_slice(),
        "rev 1 plaintext mismatch",
    )?;

    // Re-opening rev 1 with matching digest succeeds.
    let (r, a, e, f1_again) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f1_again, &fx.sealed_blob)?;
    let (_, pt1_again) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &real)
        .map_err(|e| fail(format!("rev 1 reopen: {e}")))?;
    check(
        pt1_again.as_slice() == fx.plaintext.as_slice(),
        "rev 1 reopen mismatch",
    )?;

    // Re-opening rev 1 with a substituted blob digest fails closed.
    let (rev2_blob, rev2_id, rev2_sha) = fx.seal_revision(b"confidential client contract v2")?;
    let (r, a, e, _) = fx.standard_statements()?;
    let f_equiv = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        rev2_id.clone(),
        rev2_sha,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs = fx.default_inputs(r, a, e, f_equiv, &rev2_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("freshness-chain-break")),
        "equivocated rev 1 must fail closed",
    )?;

    // Revision 5 served with all-zero prev_blob_sha256 fails closed.
    let (r, a, e, _) = fx.standard_statements()?;
    let f_rev5_zero = fx.sign_freshness(
        &fx.writer_signer,
        5,
        1,
        1,
        rev2_id.clone(),
        rev2_sha,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs = fx.default_inputs(r, a, e, f_rev5_zero, &rev2_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("freshness-chain-break")),
        "rev 5 with zero prev must fail closed",
    )?;

    // Revision 2 with arbitrary wrong prev_blob_sha256 fails closed.
    let (r, a, e, _) = fx.standard_statements()?;
    let f_rev2_bad = fx.sign_freshness(
        &fx.writer_signer,
        2,
        1,
        1,
        rev2_id.clone(),
        rev2_sha,
        [0xFEu8; 32],
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs = fx.default_inputs(r, a, e, f_rev2_bad, &rev2_blob)?;
    check(
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter).err()
            == Some(CliError::verification_failed("freshness-chain-break")),
        "rev 2 with wrong prev must fail closed",
    )?;

    check(counter.calls() == 0, "decryptor called on chain break")?;

    // Legitimate rev 2 chained to rev 1 succeeds!
    let (r, a, e, _) = fx.standard_statements()?;
    let f_rev2_ok = fx.sign_freshness(
        &fx.writer_signer,
        2,
        1,
        1,
        rev2_id,
        rev2_sha,
        fx.blob_sha256,
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs = fx.default_inputs(r, a, e, f_rev2_ok, &rev2_blob)?;
    let (approval, pt2) =
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &real)
            .map_err(|e| fail(format!("rev 2 open: {e}")))?;
    check(approval.revision == 2, "expected revision 2")?;
    check(
        pt2.as_slice() == b"confidential client contract v2",
        "rev 2 plaintext mismatch",
    )?;
    Ok(())
}

#[test]
fn manifest_decryptor_round_trips_real_bytes_and_binds_aad() -> TestResult {
    let fx = GateFixture::new("manifest-real")?;
    let folder_id = FolderId::new("fld-legal").map_err(|e| fail(format!("{e}")))?;
    let manifest = WorkspaceManifest {
        folders: vec![FolderEntry {
            id: folder_id.clone(),
            parent_id: None,
            name: "Legal".to_owned(),
        }],
        files: vec![FileEntry {
            resource_id: fx.resource_id.clone(),
            opaque_blob_id: fx.blob_id.clone(),
            folder_id: Some(folder_id),
            path: VirtualPath::parse("Legal/master-agreement.pdf")
                .map_err(|e| fail(format!("{e}")))?,
            attributes: BTreeMap::new(),
        }],
    };
    let ctx = ManifestContext::new(fx.workspace_id.clone(), 1, 1);
    let sealed = seal_manifest(&fx.wkek, &ctx, &manifest).map_err(|e| fail(format!("{e}")))?;

    let (r, a, e, f) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    let approval = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)
        .map_err(|e| fail(format!("gate: {e}")))?;

    let decryptor = RealManifestDecryptor::new(&fx.workspace_id, 1, 1, &fx.wkek);
    let plain_bytes = decryptor
        .open_manifest(&sealed, &approval)
        .map_err(|e| fail(format!("open manifest: {e}")))?;
    check(!plain_bytes.is_empty(), "manifest bytes must not be empty")?;
    let decoded = decode_manifest_bounded(&plain_bytes).map_err(|e| fail(format!("{e}")))?;
    check(decoded == manifest, "decoded manifest must equal original")?;

    // Mismatched workspace, wk_version, or manifest_revision fails closed.
    let wrong_ws = RealManifestDecryptor::new(&workspace_id("ws-wrong")?, 1, 1, &fx.wkek);
    check(
        wrong_ws.open_manifest(&sealed, &approval).is_err(),
        "wrong ws must fail",
    )?;
    let wrong_wk = RealManifestDecryptor::new(&fx.workspace_id, 2, 1, &fx.wkek);
    check(
        wrong_wk.open_manifest(&sealed, &approval).is_err(),
        "wrong wk_version must fail",
    )?;
    let wrong_rev = RealManifestDecryptor::new(&fx.workspace_id, 1, 2, &fx.wkek);
    check(
        wrong_rev.open_manifest(&sealed, &approval).is_err(),
        "wrong manifest_revision must fail",
    )?;
    Ok(())
}

#[test]
fn zero_knowledge_error_surface_and_pin_files_leak_no_secrets() -> TestResult {
    let fx = GateFixture::new("zero-leak")?;
    let (r, a, e, f) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f, &fx.sealed_blob)?;
    let _ = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)
        .map_err(|e| fail(format!("{e}")))?;

    for name in ["identity.json", "workspace.json"] {
        let raw = std::fs::read_to_string(fx.dir.join(name))
            .map_err(|e| fail(format!("read {name}: {e}")))?;
        check(!raw.contains("confidential"), "pin file leaked plaintext")?;
        check(!raw.contains("secret-contract"), "pin file leaked filename")?;
    }

    let mut bad_blob = fx.sealed_blob.clone();
    if let Some(first) = bad_blob.first_mut() {
        *first ^= 0xFF;
    }
    let (r, a, e, f) = fx.standard_statements()?;
    let inputs = fx.default_inputs(r, a, e, f, &bad_blob)?;
    let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)
        .err()
        .ok_or_else(|| fail("expected error"))?;
    let rendered = format!("{err} {err:?}");
    check(!rendered.contains("confidential"), "error leaked plaintext")?;
    check(
        !rendered.contains("secret-contract"),
        "error leaked filename",
    )?;
    check(
        !rendered.contains(&fx.dir.to_string_lossy().into_owned()),
        "error leaked raw filesystem path",
    )?;
    check(
        err.source().is_none(),
        "verification error must have no sensitive source",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Shared team document tests (Issue #63): the document writer is a DISTINCT
// identity from the workspace Owner, so the gate must verify the writer roster
// against the writer's OWN root key while the authority statement is verified
// strictly against the Owner's distinct root key.
// ---------------------------------------------------------------------------

/// Grouped parameters for [`shared_team_inputs`]: bundles the writer identity,
/// the signed statements, and the Owner root-key fields so the helper needs no
/// argument-count suppression.
struct SharedTeamParams<'a> {
    writer_user: &'a UserId,
    writer_device: DeviceId,
    writer_root_signer: &'a SigningKey,
    writer_root_vk: &'a VerifyingKey,
    authority: SignedStatement<WorkspaceAuthorityStatement>,
    wkek_epoch: SignedStatement<WkekEpochCommitment>,
    freshness: SignedStatement<BlobFreshnessCommitment>,
    sealed_blob: &'a [u8],
    owner_user_id: &'a UserId,
    owner_root_key: &'a VerifyingKey,
    /// Writer roster counters `(root_generation, roster_seq)`; defaults to
    /// `(1, 1)` for the standard shared-team fixtures.
    writer_roster_counters: Option<(u64, u64)>,
}

/// Build a shared-team [`GateInputs`]: the roster is signed by the writer's
/// own root key (`writer_root_signer`) and declares `writer_user_id`; the
/// authority statement is signed by the Owner's distinct root key and carries
/// the writer with `writer_role`.
fn shared_team_inputs<'a>(
    fx: &'a GateFixture,
    params: SharedTeamParams<'a>,
) -> TestResult<GateInputs<'a>> {
    let (root_generation, roster_seq) = params.writer_roster_counters.unwrap_or((1, 1));
    let roster = fx.sign_roster_as(
        params.writer_root_signer,
        params.writer_user.clone(),
        root_generation,
        roster_seq,
        vec![
            fx.device_record_with_dpk(
                params.writer_device.clone(),
                *params.writer_root_vk,
                DeviceStatus::Active,
            ),
            fx.device_record_with_dpk(
                device_id("device-rotator")?,
                fx.rotator_signer.verifying_key(),
                DeviceStatus::Active,
            ),
        ],
    )?;
    let rotator = fx.sign_rotator_roster(1, 1)?;
    Ok(GateInputs {
        workspace_id: &fx.workspace_id,
        resource_id: &fx.resource_id,
        roster,
        rotator,
        owner_root_key: params.owner_root_key,
        owner_user_id: params.owner_user_id,
        writer_user_id: params.writer_user,
        signer_root_key: params.writer_root_vk,
        rotator_root_key: &fx.rotator_root_vk,
        authority: params.authority,
        wkek_epoch: params.wkek_epoch,
        freshness: params.freshness,
        sealed_blob: params.sealed_blob,
        pre_revocation_document: false,
        historical_roster: None,
    })
}

/// Authority statement whose members are exactly: the Owner identity as
/// `WorkspaceRole::Owner`, the writer identity as `writer_role`, and the
/// rotator user as `WorkspaceRole::Admin`.
fn sign_shared_authority(
    fx: &GateFixture,
    owner_user: &UserId,
    writer_user: &UserId,
    writer_role: WorkspaceRole,
    signer: &SigningKey,
    authority_seq: u64,
    genesis_wk_version: u64,
) -> TestResult<SignedStatement<WorkspaceAuthorityStatement>> {
    SignedStatement::sign(
        signer,
        WorkspaceAuthorityStatement {
            workspace_id: fx.workspace_id.clone(),
            authority_seq,
            genesis_wk_version,
            members: vec![
                WorkspaceMember {
                    user_id: owner_user.clone(),
                    role: WorkspaceRole::Owner,
                },
                WorkspaceMember {
                    user_id: writer_user.clone(),
                    role: writer_role,
                },
                WorkspaceMember {
                    user_id: fx.rotator_user_id.clone(),
                    role: WorkspaceRole::Admin,
                },
            ],
        },
    )
    .map_err(|e| fail(format!("sign shared authority: {e}")))
}

/// Freshness commitment signed by the writer's OWN device key and declaring
/// `signer_user` as the signer identity.
fn sign_shared_freshness(
    fx: &GateFixture,
    writer_signer: &SigningKey,
    signer_user: UserId,
    signer_device: DeviceId,
    blob_sha256: [u8; 32],
    prev_blob_sha256: [u8; 32],
) -> TestResult<SignedStatement<BlobFreshnessCommitment>> {
    SignedStatement::sign(
        writer_signer,
        BlobFreshnessCommitment {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            revision: 1,
            key_version: 1,
            opaque_blob_id: fx.blob_id.clone(),
            blob_sha256,
            prev_blob_sha256,
            authority_seq: 1,
            signer_user_id: signer_user,
            signer_root_generation: 1,
            signer_roster_seq: 1,
            signer_device_id: signer_device,
        },
    )
    .map_err(|e| fail(format!("sign shared freshness: {e}")))
}

#[test]
fn shared_team_admin_and_editor_writer_open_end_to_end_with_distinct_owner_key() -> TestResult {
    let fx = GateFixture::new("shared-team-writers")?;
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    // The workspace Owner is a SEPARATE identity from the writer: a distinct
    // user id and a distinct root signing key.
    let owner_user = user_id("owner-user")?;
    let owner_root_signer = signing_key(0x60);
    let owner_root_vk = owner_root_signer.verifying_key();
    check(
        owner_root_vk != fx.owner_root_key,
        "test setup: owner root key must differ from fixture default",
    )?;

    for (writer_name, writer_role) in [
        ("writer-admin", WorkspaceRole::Admin),
        ("writer-editor", WorkspaceRole::Editor),
    ] {
        let writer_user = user_id(writer_name)?;
        let writer_root_signer = signing_key(if writer_role == WorkspaceRole::Admin {
            0x61
        } else {
            0x62
        });
        let writer_root_vk = writer_root_signer.verifying_key();
        let writer_device = device_id(&format!("device-{writer_name}"))?;

        let authority = sign_shared_authority(
            &fx,
            &owner_user,
            &writer_user,
            writer_role,
            &owner_root_signer,
            1,
            1,
        )?;
        let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
        let freshness = sign_shared_freshness(
            &fx,
            &writer_root_signer,
            writer_user.clone(),
            writer_device.clone(),
            fx.blob_sha256,
            [0u8; 32],
        )?;
        let inputs = shared_team_inputs(
            &fx,
            SharedTeamParams {
                writer_user: &writer_user,
                writer_device: writer_device.clone(),
                writer_root_signer: &writer_root_signer,
                writer_root_vk: &writer_root_vk,
                authority,
                wkek_epoch: epoch,
                freshness,
                sealed_blob: &fx.sealed_blob,
                owner_user_id: &owner_user,
                owner_root_key: &owner_root_vk,
                writer_roster_counters: None,
            },
        )?;
        let (_, pt) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &real)
            .map_err(|e| fail(format!("shared-team {writer_name} open: {e}")))?;
        check(
            pt.as_slice() == fx.plaintext.as_slice(),
            "shared-team plaintext mismatch",
        )?;

        // The OWNER root key — not the writer's — is bound as the workspace's
        // pinned `owner_rpk_u`.
        let ws_pin = fx
            .workspace_store
            .workspace_pin(&fx.workspace_id)
            .map_err(|e| fail(format!("{e}")))?
            .ok_or_else(|| fail("workspace pin missing"))?;
        let pinned_owner_hex = ws_pin
            .owner_rpk_u
            .as_deref()
            .ok_or_else(|| fail("owner_rpk_u missing"))?;
        let pinned_owner =
            hex::decode(pinned_owner_hex.as_bytes()).map_err(|_| fail("owner rpk hex"))?;
        check(
            pinned_owner == owner_root_vk.as_bytes(),
            "workspace owner_rpk_u must bind the OWNER root key",
        )?;

        // Distinct user pins: the Owner identity carries the Owner root key and
        // the writer identity carries the writer's own root key.
        let owner_pin = fx
            .identity_store
            .pin(&owner_user)
            .map_err(|e| fail(format!("{e}")))?
            .ok_or_else(|| fail("owner pin missing"))?;
        check(
            owner_pin.rpk_u.as_slice() == owner_root_vk.as_bytes(),
            "owner identity pin must carry the owner root key",
        )?;
        let writer_pin = fx
            .identity_store
            .pin(&writer_user)
            .map_err(|e| fail(format!("{e}")))?
            .ok_or_else(|| fail("writer pin missing"))?;
        check(
            writer_pin.rpk_u.as_slice() == writer_root_signer.verifying_key().as_bytes(),
            "writer identity pin must carry the writer root key",
        )?;
    }

    check(
        counter.calls() == 0,
        "counting decryptor invoked unexpectedly",
    )?;
    Ok(())
}

#[test]
fn shared_team_viewer_and_non_member_writer_fail_closed_before_decryption() -> TestResult {
    let fx = GateFixture::new("shared-team-role")?;
    let counter = CountingDecryptor::new();

    let owner_user = user_id("owner-user")?;
    let owner_root_signer = signing_key(0x60);
    let owner_root_vk = owner_root_signer.verifying_key();

    // Viewer-role writer: rejected with writer-role-forbidden.
    let viewer_user = user_id("writer-viewer")?;
    let viewer_signer = signing_key(0x63);
    let viewer_root_vk = viewer_signer.verifying_key();
    let viewer_device = device_id("device-writer-viewer")?;
    let authority = sign_shared_authority(
        &fx,
        &owner_user,
        &viewer_user,
        WorkspaceRole::Viewer,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness = sign_shared_freshness(
        &fx,
        &viewer_signer,
        viewer_user.clone(),
        viewer_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &viewer_user,
            writer_device: viewer_device.clone(),
            writer_root_signer: &viewer_signer,
            writer_root_vk: &viewer_root_vk,
            authority,
            wkek_epoch: epoch,
            freshness,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: None,
        },
    )?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected viewer rejection"))?;
    check(
        err == CliError::verification_failed("writer-role-forbidden"),
        "expected writer-role-forbidden for a Viewer writer",
    )?;
    check(counter.calls() == 0, "decryptor called for viewer writer")?;

    // Non-member writer: rejected with writer-absent.
    let outsider_user = user_id("writer-outsider")?;
    let outsider_signer = signing_key(0x64);
    let outsider_root_vk = outsider_signer.verifying_key();
    let outsider_device = device_id("device-writer-outsider")?;
    // The outsider is NOT in the membership: the authority lists the
    // Owner, the rotator, and an unrelated Editor member.
    let authority = SignedStatement::sign(
        &owner_root_signer,
        WorkspaceAuthorityStatement {
            workspace_id: fx.workspace_id.clone(),
            authority_seq: 1,
            genesis_wk_version: 1,
            members: vec![
                WorkspaceMember {
                    user_id: owner_user.clone(),
                    role: WorkspaceRole::Owner,
                },
                WorkspaceMember {
                    user_id: user_id("writer-editor-other")?,
                    role: WorkspaceRole::Editor,
                },
                WorkspaceMember {
                    user_id: fx.rotator_user_id.clone(),
                    role: WorkspaceRole::Admin,
                },
            ],
        },
    )
    .map_err(|e| fail(format!("sign authority: {e}")))?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness = sign_shared_freshness(
        &fx,
        &outsider_signer,
        outsider_user.clone(),
        outsider_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &outsider_user,
            writer_device: outsider_device.clone(),
            writer_root_signer: &outsider_signer,
            writer_root_vk: &outsider_root_vk,
            authority,
            wkek_epoch: epoch,
            freshness,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: None,
        },
    )?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected non-member rejection"))?;
    check(
        err == CliError::verification_failed("writer-absent"),
        "expected writer-absent for a non-member writer",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called for non-member writer",
    )?;

    // No store may have been mutated by the rejected attempts.
    check(
        fx.identity_store
            .pin(&outsider_user)
            .map_err(|e| fail(format!("{e}")))?
            .is_none(),
        "identity store mutated on rejected writer",
    )?;
    check(
        fx.workspace_store
            .workspace_pin(&fx.workspace_id)
            .map_err(|e| fail(format!("{e}")))?
            .is_none(),
        "workspace store mutated on rejected writer",
    )?;
    Ok(())
}

#[test]
fn shared_team_forged_or_swapped_owner_root_key_fails_closed() -> TestResult {
    let fx = GateFixture::new("shared-team-forged-owner")?;
    let counter = CountingDecryptor::new();

    let owner_user = user_id("owner-user")?;
    let owner_root_signer = signing_key(0x60);
    let owner_root_vk = owner_root_signer.verifying_key();
    let writer_user = user_id("writer-admin")?;
    let writer_root_signer = signing_key(0x61);
    let writer_root_vk = writer_root_signer.verifying_key();
    let writer_device = device_id("device-writer-admin")?;

    // 1. Forged initial owner_root_key: the caller supplies an attacker root
    // key as the Owner root key while the authority statement is signed by the
    // genuine Owner key — the authority signature never verifies.
    let attacker_root_signer = signing_key(0x70);
    let attacker_root_vk = attacker_root_signer.verifying_key();
    let authority = sign_shared_authority(
        &fx,
        &owner_user,
        &writer_user,
        WorkspaceRole::Admin,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness = sign_shared_freshness(
        &fx,
        &writer_root_signer,
        writer_user.clone(),
        writer_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &writer_user,
            writer_device: writer_device.clone(),
            writer_root_signer: &writer_root_signer,
            writer_root_vk: &writer_root_vk,
            authority,
            wkek_epoch: epoch,
            freshness,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &attacker_root_vk,
            writer_roster_counters: None,
        },
    )?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected forged owner root key rejection"))?;
    check(
        err == CliError::verification_failed("invalid-signature"),
        "forged initial owner_root_key must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on forged initial owner root key",
    )?;

    // 2. Post-pin swapped owner_root_key: first open with the genuine Owner
    // root key succeeds and binds it; a later open claiming a DIFFERENT Owner
    // root key for the same workspace fails closed with PinRollbackDetected.
    let authority = sign_shared_authority(
        &fx,
        &owner_user,
        &writer_user,
        WorkspaceRole::Admin,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness = sign_shared_freshness(
        &fx,
        &writer_root_signer,
        writer_user.clone(),
        writer_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);
    let inputs = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &writer_user,
            writer_device: writer_device.clone(),
            writer_root_signer: &writer_root_signer,
            writer_root_vk: &writer_root_vk,
            authority,
            wkek_epoch: epoch,
            freshness,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: None,
        },
    )?;
    let (_, pt) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &real)
        .map_err(|e| fail(format!("first shared-team open: {e}")))?;
    check(
        pt.as_slice() == fx.plaintext.as_slice(),
        "first shared-team plaintext mismatch",
    )?;

    // The attacker now presents a swapped Owner root key (and a matching
    // attacker-signed authority statement) for the same pinned workspace.
    let attacker_authority = sign_shared_authority(
        &fx,
        &owner_user,
        &writer_user,
        WorkspaceRole::Admin,
        &attacker_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness = sign_shared_freshness(
        &fx,
        &writer_root_signer,
        writer_user.clone(),
        writer_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &writer_user,
            writer_device: writer_device.clone(),
            writer_root_signer: &writer_root_signer,
            writer_root_vk: &writer_root_vk,
            authority: attacker_authority,
            wkek_epoch: epoch,
            freshness,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &attacker_root_vk,
            writer_roster_counters: None,
        },
    )?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected swapped owner root key rejection"))?;
    check(
        err == CliError::PinRollbackDetected,
        "swapped owner_root_key must fail with PinRollbackDetected",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on swapped owner root key",
    )?;

    // 3. Non-Owner owner_user_id: the supplied Owner identity does not hold
    // WorkspaceRole::Owner in the verified authority statement.
    let impostor_owner = user_id("impostor-owner")?;
    let authority = sign_shared_authority(
        &fx,
        &owner_user,
        &writer_user,
        WorkspaceRole::Admin,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness = sign_shared_freshness(
        &fx,
        &writer_root_signer,
        writer_user.clone(),
        writer_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &writer_user,
            writer_device: writer_device.clone(),
            writer_root_signer: &writer_root_signer,
            writer_root_vk: &writer_root_vk,
            authority,
            wkek_epoch: epoch,
            freshness,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &impostor_owner,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: None,
        },
    )?;
    let err = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs, &counter)
        .err()
        .ok_or_else(|| fail("expected non-owner owner_user_id rejection"))?;
    check(
        err == CliError::verification_failed("owner-absent"),
        "non-Owner owner_user_id must fail closed",
    )?;
    check(
        counter.calls() == 0,
        "decryptor called on non-Owner owner_user_id",
    )?;

    // The genuine Owner identity pin must still carry the genuine Owner root
    // key (never overwritten by the failed attempts).
    let owner_pin = fx
        .identity_store
        .pin(&owner_user)
        .map_err(|e| fail(format!("{e}")))?
        .ok_or_else(|| fail("owner pin missing"))?;
    check(
        owner_pin.rpk_u.as_slice() == owner_root_vk.as_bytes(),
        "owner identity pin must remain the genuine Owner root key",
    )?;
    Ok(())
}

/// Regression test for Issue #63: a distinct Workspace Owner must NEVER be
/// locked out (or have its IdentityPin counters poisoned) by a writer's
/// high `(root_generation, roster_seq)` roster lineage. Sequence: the Owner
/// opens writer-A's doc whose roster declares `(root_generation=2,
/// roster_seq=50)`, then opens writer-B's doc with lower `(1, 1)` counters,
/// then an Owner-authored doc with `(1, 1)` counters — all three opens pass
/// the gate and decrypt end-to-end, and the Owner's pin counters stay `(0, 0)`
/// (never advanced from any writer's roster statement).
#[test]
fn shared_team_distinct_owner_not_locked_out_by_high_seq_writer() -> TestResult {
    let fx = GateFixture::new("shared-team-owner-lockout")?;
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    let owner_user = user_id("owner-user")?;
    let owner_root_signer = signing_key(0x60);
    let owner_root_vk = owner_root_signer.verifying_key();

    // Writer A: high roster lineage (root_generation=2, roster_seq=50).
    let writer_a_user = user_id("writer-a")?;
    let writer_a_signer = signing_key(0x61);
    let writer_a_vk = writer_a_signer.verifying_key();
    let writer_a_device = device_id("device-writer-a")?;
    let authority_a = sign_shared_authority(
        &fx,
        &owner_user,
        &writer_a_user,
        WorkspaceRole::Editor,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness_a = sign_shared_freshness(
        &fx,
        &writer_a_signer,
        writer_a_user.clone(),
        writer_a_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs_a = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &writer_a_user,
            writer_device: writer_a_device,
            writer_root_signer: &writer_a_signer,
            writer_root_vk: &writer_a_vk,
            authority: authority_a,
            wkek_epoch: epoch,
            freshness: freshness_a,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: Some((2, 50)),
        },
    )?;
    let (_, pt_a) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs_a, &real)
        .map_err(|e| fail(format!("writer-A high-seq open: {e}")))?;
    check(
        pt_a.as_slice() == fx.plaintext.as_slice(),
        "writer-A plaintext mismatch",
    )?;

    // Writer B: LOW roster lineage (1, 1) — must NOT trip a
    // PinRollbackDetected against the Owner's pin.
    let writer_b_user = user_id("writer-b")?;
    let writer_b_signer = signing_key(0x62);
    let writer_b_vk = writer_b_signer.verifying_key();
    let writer_b_device = device_id("device-writer-b")?;
    let authority_b = sign_shared_authority(
        &fx,
        &owner_user,
        &writer_b_user,
        WorkspaceRole::Editor,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness_b = sign_shared_freshness(
        &fx,
        &writer_b_signer,
        writer_b_user.clone(),
        writer_b_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs_b = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &writer_b_user,
            writer_device: writer_b_device,
            writer_root_signer: &writer_b_signer,
            writer_root_vk: &writer_b_vk,
            authority: authority_b,
            wkek_epoch: epoch,
            freshness: freshness_b,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: Some((1, 1)),
        },
    )?;
    let (_, pt_b) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs_b, &real)
        .map_err(|e| fail(format!("writer-B low-seq open: {e}")))?;
    check(
        pt_b.as_slice() == fx.plaintext.as_slice(),
        "writer-B plaintext mismatch",
    )?;

    // Owner-authored doc with LOW (1, 1) roster counters: the Owner identity
    // must not be locked out by writer-A's (2, 50) lineage.
    let owner_writer_device = device_id("device-owner-writer")?;
    let authority_o = sign_shared_authority(
        &fx,
        &owner_user,
        &owner_user,
        WorkspaceRole::Owner,
        &owner_root_signer,
        1,
        1,
    )?;
    let epoch = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let freshness_o = sign_shared_freshness(
        &fx,
        &owner_root_signer,
        owner_user.clone(),
        owner_writer_device.clone(),
        fx.blob_sha256,
        [0u8; 32],
    )?;
    let inputs_o = shared_team_inputs(
        &fx,
        SharedTeamParams {
            writer_user: &owner_user,
            writer_device: owner_writer_device,
            writer_root_signer: &owner_root_signer,
            writer_root_vk: &owner_root_vk,
            authority: authority_o,
            wkek_epoch: epoch,
            freshness: freshness_o,
            sealed_blob: &fx.sealed_blob,
            owner_user_id: &owner_user,
            owner_root_key: &owner_root_vk,
            writer_roster_counters: Some((1, 1)),
        },
    )?;
    let (_, pt_o) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs_o, &real)
        .map_err(|e| fail(format!("owner-authored low-seq open: {e}")))?;
    check(
        pt_o.as_slice() == fx.plaintext.as_slice(),
        "owner-authored plaintext mismatch",
    )?;

    // The Owner's IdentityPin counters must NEVER inherit writer-A's
    // (2, 50) lineage: `pin_root_key_if_absent` binds them at (0, 0) while
    // the Owner is only a distinct-identity observer, and the final
    // Owner-authored open (where the Owner IS the writer) legitimately
    // advances the pin to exactly its own (1, 1) — never (2, 50).
    let owner_pin = fx
        .identity_store
        .pin(&owner_user)
        .map_err(|e| fail(format!("{e}")))?
        .ok_or_else(|| fail("owner pin missing"))?;
    check(
        owner_pin.rpk_u.as_slice() == owner_root_vk.as_bytes(),
        "owner identity pin must carry the owner root key",
    )?;
    check(
        owner_pin.root_generation == 1 && owner_pin.highest_roster_seq == 1,
        "owner identity pin counters must reflect only the Owner-authored roster, never a writer lineage",
    )?;

    // Writer pins carry their OWN root keys, independent of each other.
    let writer_a_pin = fx
        .identity_store
        .pin(&writer_a_user)
        .map_err(|e| fail(format!("{e}")))?
        .ok_or_else(|| fail("writer-A pin missing"))?;
    check(
        writer_a_pin.rpk_u.as_slice() == writer_a_vk.as_bytes()
            && writer_a_pin.root_generation == 2
            && writer_a_pin.highest_roster_seq == 50,
        "writer-A pin must carry writer-A's root key and (2, 50) counters",
    )?;
    let writer_b_pin = fx
        .identity_store
        .pin(&writer_b_user)
        .map_err(|e| fail(format!("{e}")))?
        .ok_or_else(|| fail("writer-B pin missing"))?;
    check(
        writer_b_pin.rpk_u.as_slice() == writer_b_vk.as_bytes()
            && writer_b_pin.root_generation == 1
            && writer_b_pin.highest_roster_seq == 1,
        "writer-B pin must carry writer-B's root key and (1, 1) counters",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Dual-backend end-to-end suite: KeyVaultStore + LocalStorageBackend
// ---------------------------------------------------------------------------

async fn run_dual_backend_gate_scenario<S: KeyVaultStore>(store: &S, tag: &str) -> TestResult {
    let fx = GateFixture::new(tag)?;
    let storage =
        LocalStorageBackend::new(fx.dir.join("storage")).map_err(|e| fail(format!("{e}")))?;
    let pk_bytes = fx.owner_root_key.to_bytes();
    let rotator_pk_bytes = fx.rotator_signer.verifying_key().to_bytes();
    let counter = CountingDecryptor::new();
    let real = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);

    // Bootstrap workspace WKEK epoch, authority statement, epoch commitment, and resource.
    store
        .create_wkek_epoch(fx.workspace_id.clone())
        .await
        .map_err(|e| fail(format!("create epoch: {e}")))?;
    let auth1 = fx.sign_authority(&fx.owner_signer, 1, 1)?;
    let auth1_raw = auth1.encode().map_err(|e| fail(format!("{e}")))?;
    store
        .put_authority_statement(
            &AuthorityStatementRecord {
                workspace_id: fx.workspace_id.clone(),
                raw_bytes: auth1_raw,
            },
            &pk_bytes,
        )
        .await
        .map_err(|e| fail(format!("put authority: {e}")))?;
    let epoch1 = fx.sign_epoch(&fx.rotator_signer, 1, 1)?;
    let epoch1_raw = epoch1.encode().map_err(|e| fail(format!("{e}")))?;
    store
        .put_wkek_epoch_commitment(
            &WkekEpochCommitmentRecord {
                workspace_id: fx.workspace_id.clone(),
                raw_bytes: epoch1_raw,
            },
            &rotator_pk_bytes,
        )
        .await
        .map_err(|e| fail(format!("put epoch commitment: {e}")))?;
    store
        .put_resource(&OpaqueResource {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            head_blob_sha256: None,
            revision: 0,
        })
        .await
        .map_err(|e| fail(format!("put resource: {e}")))?;

    // Publish rev 1 to LocalStorageBackend (IfNotExists) and commit freshness CAS.
    let addr1 = BlobAddress::new(fx.workspace_id.clone(), fx.blob_id.clone());
    storage
        .put_blob(&addr1, WriteCondition::IfNotExists, &fx.sealed_blob)
        .await
        .map_err(|e| fail(format!("put blob 1: {e}")))?;
    let fresh1 = fx.sign_freshness(
        &fx.writer_signer,
        1,
        1,
        1,
        fx.blob_id.clone(),
        fx.blob_sha256,
        [0u8; 32],
        fx.user_id.clone(),
        1,
        1,
    )?;
    let fresh1_raw = fresh1.encode().map_err(|e| fail(format!("{e}")))?;
    store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            expected_revision: 0,
            statement_raw_bytes: fresh1_raw,
            expected_signer_pk: fx.writer_signer.verifying_key().to_bytes(),
        })
        .await
        .map_err(|e| fail(format!("commit rev 1: {e}")))?;

    // Publish rev 2 chained to rev 1.
    let (rev2_blob, rev2_id, rev2_sha) = fx.seal_revision(b"confidential client contract v2")?;
    let addr2 = BlobAddress::new(fx.workspace_id.clone(), rev2_id.clone());
    storage
        .put_blob(&addr2, WriteCondition::IfNotExists, &rev2_blob)
        .await
        .map_err(|e| fail(format!("put blob 2: {e}")))?;
    let fresh2 = fx.sign_freshness(
        &fx.writer_signer,
        2,
        1,
        1,
        rev2_id.clone(),
        rev2_sha,
        fx.blob_sha256,
        fx.user_id.clone(),
        1,
        1,
    )?;
    let fresh2_raw = fresh2.encode().map_err(|e| fail(format!("{e}")))?;
    store
        .commit_blob_freshness(&BlobFreshnessCommitmentInput {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            expected_revision: 1,
            statement_raw_bytes: fresh2_raw,
            expected_signer_pk: fx.writer_signer.verifying_key().to_bytes(),
        })
        .await
        .map_err(|e| fail(format!("commit rev 2: {e}")))?;

    // Fetch live records back from the KeyVaultStore backend.
    let auth_rec = store
        .get_authority_statement(fx.workspace_id.clone())
        .await
        .map_err(|e| fail(format!("get authority: {e}")))?;
    let epoch_recs = store
        .get_wkek_epoch_commitments(fx.workspace_id.clone())
        .await
        .map_err(|e| fail(format!("get epochs: {e}")))?;
    let fresh_recs = store
        .get_blob_freshness_commitments(
            fx.workspace_id.clone(),
            fx.resource_id.clone(),
            DEFAULT_COMMITMENT_PAGE_LIMIT,
            None,
        )
        .await
        .map_err(|e| fail(format!("get freshness: {e}")))?;
    check(fresh_recs.len() == 2, "expected 2 freshness commitments")?;

    let decoded_auth = SignedStatement::<WorkspaceAuthorityStatement>::decode(&auth_rec.raw_bytes)
        .map_err(|e| fail(format!("{e}")))?;
    let decoded_epoch = SignedStatement::<WkekEpochCommitment>::decode(
        &epoch_recs
            .first()
            .ok_or_else(|| fail("missing epoch commitment"))?
            .raw_bytes,
    )
    .map_err(|e| fail(format!("{e}")))?;
    let decoded_f1 =
        SignedStatement::<BlobFreshnessCommitment>::decode(&fresh_recs[0].statement_raw_bytes)
            .map_err(|e| fail(format!("{e}")))?;
    let decoded_f2 =
        SignedStatement::<BlobFreshnessCommitment>::decode(&fresh_recs[1].statement_raw_bytes)
            .map_err(|e| fail(format!("{e}")))?;

    let fetched_b1 = storage
        .get_blob(&BlobAddress::new(
            fx.workspace_id.clone(),
            decoded_f1.statement.opaque_blob_id.clone(),
        ))
        .await
        .map_err(|e| fail(format!("get blob 1: {e}")))?;
    let fetched_b2 = storage
        .get_blob(&BlobAddress::new(
            fx.workspace_id.clone(),
            decoded_f2.statement.opaque_blob_id.clone(),
        ))
        .await
        .map_err(|e| fail(format!("get blob 2: {e}")))?;

    let roster = fx.sign_roster(
        &fx.owner_signer,
        1,
        1,
        vec![
            fx.device_record(fx.device_id.clone(), DeviceStatus::Active),
            fx.device_record_with_dpk(
                device_id("device-rotator")?,
                fx.rotator_signer.verifying_key(),
                DeviceStatus::Revoked,
            ),
        ],
    )?;

    // Open rev 1 through the gate and pin.
    let inputs1 = fx.default_inputs(
        roster.clone(),
        decoded_auth.clone(),
        decoded_epoch.clone(),
        decoded_f1.clone(),
        &fetched_b1,
    )?;
    let (_, pt1) = open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs1, &real)
        .map_err(|e| fail(format!("backend rev 1 open: {e}")))?;
    check(
        pt1.as_slice() == fx.plaintext.as_slice(),
        "backend rev 1 plaintext mismatch",
    )?;

    // Open rev 2 through the gate (chained prev_blob_sha256) and advance pin.
    let inputs2 = fx.default_inputs(
        roster.clone(),
        decoded_auth.clone(),
        decoded_epoch.clone(),
        decoded_f2.clone(),
        &fetched_b2,
    )?;
    let (approval2, pt2) =
        open_through_gate(&fx.identity_store, &fx.workspace_store, &inputs2, &real)
            .map_err(|e| fail(format!("backend rev 2 open: {e}")))?;
    check(approval2.revision == 2, "backend expected rev 2")?;
    check(
        pt2.as_slice() == b"confidential client contract v2",
        "backend rev 2 plaintext mismatch",
    )?;

    // Rollback attack: compromised server replays rev 1 after client pinned rev 2.
    let rollback_inputs = fx.default_inputs(
        roster.clone(),
        decoded_auth.clone(),
        decoded_epoch.clone(),
        decoded_f1,
        &fetched_b1,
    )?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &rollback_inputs,
            &counter,
        )
        .err()
            == Some(CliError::PinRollbackDetected),
        "backend-served rollback must fail with PinRollbackDetected",
    )?;

    // Storage swap attack: storage serves rev 1 blob bytes for rev 2 commitment.
    let swap_inputs = fx.default_inputs(
        roster.clone(),
        decoded_auth.clone(),
        decoded_epoch.clone(),
        decoded_f2.clone(),
        &fetched_b1,
    )?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &swap_inputs,
            &counter,
        )
        .err()
            == Some(CliError::verification_failed("blob-sha256-mismatch")),
        "storage blob swap must fail with blob-sha256-mismatch",
    )?;

    // Authority & genesis_wk_version rollback attacks.
    let auth2 = fx.sign_authority(&fx.owner_signer, 2, 2)?;
    let epoch2 = fx.sign_epoch(&fx.rotator_signer, 2, 2)?;
    let fresh2_kv2 = fx.sign_freshness(
        &fx.writer_signer,
        2,
        2,
        2,
        rev2_id.clone(),
        rev2_sha,
        fx.blob_sha256,
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs_auth2 = fx.default_inputs(roster.clone(), auth2, epoch2, fresh2_kv2, &fetched_b2)?;
    let _ = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs_auth2)
        .map_err(|e| fail(format!("advance auth to 2: {e}")))?;

    let auth_rollback = fx.sign_authority(&fx.owner_signer, 1, 2)?;
    let epoch2_again = fx.sign_epoch(&fx.rotator_signer, 2, 2)?;
    let fresh2_kv2_again = fx.sign_freshness(
        &fx.writer_signer,
        2,
        2,
        2,
        rev2_id.clone(),
        rev2_sha,
        fx.blob_sha256,
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs_auth_rb = fx.default_inputs(
        roster.clone(),
        auth_rollback,
        epoch2_again.clone(),
        fresh2_kv2_again,
        &fetched_b2,
    )?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &inputs_auth_rb,
            &counter,
        )
        .err()
            == Some(CliError::PinRollbackDetected),
        "authority_seq rollback must fail closed",
    )?;

    let genesis_rb = fx.sign_authority(&fx.owner_signer, 2, 1)?;
    let fresh2_kv2_gen = fx.sign_freshness(
        &fx.writer_signer,
        2,
        1,
        2,
        rev2_id.clone(),
        rev2_sha,
        fx.blob_sha256,
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs_genesis_rb = fx.default_inputs(
        roster.clone(),
        genesis_rb,
        epoch2_again,
        fresh2_kv2_gen,
        &fetched_b2,
    )?;
    check(
        open_through_gate(
            &fx.identity_store,
            &fx.workspace_store,
            &inputs_genesis_rb,
            &counter,
        )
        .err()
            == Some(CliError::PinRollbackDetected),
        "genesis_wk_version rollback must fail closed",
    )?;

    let auth2_again = fx.sign_authority(&fx.owner_signer, 2, 2)?;
    let stale_epoch = fx.sign_epoch(&fx.rotator_signer, 1, 2)?;
    let fresh2_kv2_stale = fx.sign_freshness(
        &fx.writer_signer,
        2,
        1,
        2,
        rev2_id.clone(),
        rev2_sha,
        fx.blob_sha256,
        fx.user_id.clone(),
        1,
        1,
    )?;
    let inputs_epoch_rb = fx.default_inputs(
        roster,
        auth2_again,
        stale_epoch,
        fresh2_kv2_stale,
        &fetched_b2,
    )?;
    let epoch_rb_err = open_through_gate(
        &fx.identity_store,
        &fx.workspace_store,
        &inputs_epoch_rb,
        &counter,
    )
    .err()
    .ok_or_else(|| fail("wk_version rollback must fail closed"))?;
    check(
        epoch_rb_err == CliError::PinRollbackDetected
            || epoch_rb_err == CliError::verification_failed("stale-wkek-epoch"),
        &format!("wk_version rollback must fail closed, got {epoch_rb_err:?}"),
    )?;

    check(counter.calls() == 0, "decryptor called on backend rollback")?;
    Ok(())
}

/// Read `DATABASE_URL` when configured. Fails closed when unset, empty, or
/// whitespace-only if `VEIL_REQUIRE_POSTGRES=1` or `CI=true`; any non-UTF-8
/// value also fails closed.
fn database_url() -> TestResult<Option<String>> {
    let require_pg = std::env::var("VEIL_REQUIRE_POSTGRES").ok().as_deref() == Some("1");
    let in_ci = std::env::var("CI").ok().as_deref() == Some("true");
    match std::env::var("DATABASE_URL") {
        Ok(url) if !url.trim().is_empty() => Ok(Some(url)),
        Ok(_) => {
            if require_pg || in_ci {
                Err(fail(
                    "DATABASE_URL must be set when VEIL_REQUIRE_POSTGRES=1 or CI=true",
                ))
            } else {
                Ok(None)
            }
        }
        Err(std::env::VarError::NotPresent) => {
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

#[tokio::test]
async fn dual_backend_in_memory_and_postgres_gate_parity() -> TestResult {
    let mem = InMemoryKeyVaultStore::new();
    run_dual_backend_gate_scenario(&mem, "mem-backend").await?;

    if let Some(database_url) = database_url()? {
        let pg = PostgresKeyVaultStore::connect(&database_url)
            .await
            .map_err(|e| fail(format!("postgres connect: {e}")))?;
        run_dual_backend_gate_scenario(&pg, "pg-backend").await?;
    }
    Ok(())
}
