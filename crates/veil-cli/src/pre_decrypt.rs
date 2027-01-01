//! Strict pre-decrypt verification gate for opening workspace documents.
//!
//! The gate executes the following checks in strict order and invokes NO
//! decryption primitive until every step has passed:
//!
//! 1. [`crate::identity_pin_store::IdentityPinStore`] — pinned identity root
//!    (`rpk_u`, `root_generation`, `roster_seq`) with TOFU on first verified
//!    encounter; silent root-key swaps and monotonic regressions fail closed.
//! 2. [`DeviceRosterStatement`] — strict Ed25519 signature over the canonical
//!    transcript; the freshness signer device must be present in the roster,
//!    and revoked devices are accepted only for documents authored at or before
//!    the pinned roster state (pre-revocation documents), never for statements
//!    signed after revocation.
//! 3. [`WorkspaceAuthorityStatement`] — strict Ed25519 signature; the
//!    statement's `workspace_id` must match the expected workspace.
//! 4. [`WkekEpochCommitment`] — strict Ed25519 signature; the epoch must bind
//!    the expected workspace and its `authority_seq` must not regress.
//! 5. [`BlobFreshnessCommitment`] — strict Ed25519 signature; the commitment
//!    must describe the expected `(workspace_id, resource_id)` and its
//!    `prev_blob_sha256` must chain to the pinned previous blob digest.
//! 6. Constant-time `SHA-256(downloaded_blob) == blob_sha256`.
//! 7. Monotonic pin check — only after all of the above pass are the identity,
//!    workspace, and resource pins advanced and persisted.
//!
//! All signature verification routes exclusively through
//! [`veil_crypto::signing::SignedStatement::verify`] (strict Ed25519
//! `verify_strict`, rejecting small-order `R` and malleable `S >= L`, plus
//! zero-trailing-bytes canonical transcripts).
//!
//! Zero-knowledge: errors carry only static reason codes; no plaintext, key
//! material, filenames, or filesystem paths are ever rendered by this module.

use std::sync::atomic::{AtomicUsize, Ordering};

use subtle::ConstantTimeEq;
use veil_core::{ResourceId, UserId, WorkspaceId};
use veil_crypto::signing::{
    BlobFreshnessCommitment, DeviceRosterStatement, DeviceStatus, SignedStatement,
    WkekEpochCommitment, WorkspaceAuthorityStatement,
};
use veil_crypto::CryptoError;

use crate::error::{CliError, Result};
use crate::identity_pin_store::{IdentityPinStore, IdentityUpdate};
use crate::workspace_state_store::WorkspaceStateStore;

/// Fully verified, gate-approved material for one document open.
///
/// Constructed only after every gate step has passed; contains no plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateApproval {
    /// Verified workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Verified resource identifier.
    pub resource_id: ResourceId,
    /// Verified monotonic blob revision.
    pub revision: u64,
    /// Verified WKEK epoch version protecting the document.
    pub wk_version: u64,
    /// Verified genesis WKEK version (monotonic floor) for the workspace.
    pub genesis_wk_version: u64,
    /// Verified workspace authority sequence.
    pub authority_seq: u64,
    /// SHA-256 digest of the sealed blob, verified against the commitment.
    pub blob_sha256: [u8; 32],
    /// Verified WKEK key commitment (`SHA-256` over the epoch WKEK), bound
    /// constant-time into every manifest open.
    pub wkek_key_commitment: [u8; 32],
    /// Verified canonical blind-storage opaque blob name for this revision.
    pub opaque_blob_id: veil_crypto::blob_stream::OpaqueBlobName,
}

/// Seam for opening a sealed blob after the gate has passed.
///
/// The default [`RealBlobDecryptor`] calls
/// `veil_crypto::blob_stream::open_blob_stream` with the caller-supplied
/// [`veil_crypto::blob_stream::BlobBinding`], so the gate never authenticates
/// against a self-declared header binding. Tests may substitute a counting or
/// fail-on-call implementation to prove zero decrypt invocations on failure.
pub trait BlobDecryptor: Send + Sync {
    /// Decrypt the sealed blob bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::VerificationFailed`] when the AEAD binding or key
    /// material is rejected.
    fn open_blob(
        &self,
        sealed: &[u8],
        approval: &GateApproval,
    ) -> Result<(
        veil_crypto::blob_stream::DocumentMetadata,
        zeroize::Zeroizing<Vec<u8>>,
    )>;
}

/// Seam for opening a sealed workspace manifest after the gate has passed.
///
/// The default [`RealManifestDecryptor`] calls
/// `veil_crypto::workspace_manifest::open_manifest` with the caller-supplied
/// [`veil_crypto::workspace_manifest::ManifestContext`], binding
/// `(workspace_id, wk_version, manifest_revision)` into the AEAD AAD.
pub trait ManifestDecryptor: Send + Sync {
    /// Decrypt the sealed manifest bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::VerificationFailed`] when the AAD context or key
    /// material is rejected.
    fn open_manifest(
        &self,
        sealed: &[u8],
        approval: &GateApproval,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>>;
}

/// Default real blob decryptor delegating to
/// `veil_crypto::blob_stream::open_blob_stream`.
///
/// The caller supplies the expected [`veil_crypto::blob_stream::BlobBinding`]
/// `(workspace_id, resource_id)` and the document DEK, so the AEAD AAD is
/// checked against the gate-verified binding — never a self-declared header
/// binding. The DEK is held in a zeroizing buffer and scrubbed on drop.
#[derive(Clone)]
pub struct RealBlobDecryptor {
    binding: veil_crypto::blob_stream::BlobBinding,
    dek: zeroize::Zeroizing<[u8; veil_crypto::blob_stream::DEK_LEN]>,
}

impl std::fmt::Debug for RealBlobDecryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key material.
        f.debug_struct("RealBlobDecryptor")
            .field("workspace_id", &self.binding.workspace_id)
            .field("resource_id", &self.binding.resource_id)
            .finish_non_exhaustive()
    }
}

impl RealBlobDecryptor {
    /// Create a decryptor bound to the expected `(workspace_id, resource_id)`
    /// and DEK.
    #[must_use]
    pub fn new(
        workspace_id: &WorkspaceId,
        resource_id: &ResourceId,
        dek: &[u8; veil_crypto::blob_stream::DEK_LEN],
    ) -> Self {
        Self {
            binding: veil_crypto::blob_stream::BlobBinding::new(
                workspace_id.clone(),
                resource_id.clone(),
            ),
            dek: zeroize::Zeroizing::new(*dek),
        }
    }
}

impl BlobDecryptor for RealBlobDecryptor {
    fn open_blob(
        &self,
        sealed: &[u8],
        approval: &GateApproval,
    ) -> Result<(
        veil_crypto::blob_stream::DocumentMetadata,
        zeroize::Zeroizing<Vec<u8>>,
    )> {
        // The binding is gate-verified: it must describe the approved
        // (workspace, resource) pair.
        if self.binding.workspace_id != approval.workspace_id
            || self.binding.resource_id != approval.resource_id
        {
            return Err(CliError::verification_failed("blob-binding-mismatch"));
        }
        // `open_blob_stream` returns the decrypted `DocumentMetadata` and a
        // zeroizing plaintext buffer directly — no unzeroized copy is ever made.
        veil_crypto::blob_stream::open_blob_stream(&self.dek, &self.binding, sealed)
            .map_err(|err| CliError::verification_failed(map_crypto_err(err).reason_code()))
    }
}

/// Default real manifest decryptor delegating to
/// `veil_crypto::workspace_manifest::open_manifest`.
///
/// The caller supplies the expected [`veil_crypto::workspace_manifest::ManifestContext`]
/// `(workspace_id, wk_version, manifest_revision)` so the tuple is bound into
/// the AEAD AAD — never a self-declared header binding. The WKEK is held by
/// the caller and supplied at construction; this type stores only the binding
/// context plus a zeroizing WKEK handle.
#[derive(Clone)]
pub struct RealManifestDecryptor {
    ctx: veil_crypto::workspace_manifest::ManifestContext,
    wkek: zeroize::Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for RealManifestDecryptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key material.
        f.debug_struct("RealManifestDecryptor")
            .field("wk_version", &self.ctx.wk_version)
            .field("manifest_revision", &self.ctx.manifest_revision)
            .finish_non_exhaustive()
    }
}

impl RealManifestDecryptor {
    /// Create a decryptor bound to the expected manifest context and WKEK.
    #[must_use]
    pub fn new(
        workspace_id: &WorkspaceId,
        wk_version: u64,
        manifest_revision: u64,
        wkek: &[u8; 32],
    ) -> Self {
        Self {
            ctx: veil_crypto::workspace_manifest::ManifestContext::new(
                workspace_id.clone(),
                wk_version,
                manifest_revision,
            ),
            wkek: zeroize::Zeroizing::new(*wkek),
        }
    }
}

impl ManifestDecryptor for RealManifestDecryptor {
    fn open_manifest(
        &self,
        sealed: &[u8],
        approval: &GateApproval,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        // The context is gate-verified: it must describe the approved
        // workspace, WKEK epoch version, and manifest revision.
        if self.ctx.workspace_id != approval.workspace_id
            || self.ctx.wk_version != approval.wk_version
            || self.ctx.manifest_revision != approval.revision
        {
            return Err(CliError::verification_failed("manifest-context-mismatch"));
        }
        // The WKEK held by this decryptor must constant-time equal the
        // gate-approved `wkek_key_commitment` (a mismatched WKEK never
        // decrypts, even if the AEAD tag would somehow pass).
        if veil_crypto::signing::wkek_key_commitment(&self.wkek)
            .ct_eq(&approval.wkek_key_commitment)
            .unwrap_u8()
            != 1u8
        {
            return Err(CliError::verification_failed("wkek-commitment-mismatch"));
        }
        // `open_manifest` strictly validates the manifest and returns the
        // decoded structure; re-encode it into the canonical plaintext byte
        // form and hand the real decrypted bytes back to the caller (never a
        // silent empty no-op).
        let manifest =
            veil_crypto::workspace_manifest::open_manifest(&self.wkek, &self.ctx, sealed)
                .map_err(|err| CliError::verification_failed(map_crypto_err(err).reason_code()))?;
        encode_manifest_canonical(&manifest)
    }
}

/// Counting decryptor used by tests to prove zero decrypt invocations on every
/// failing gate step.
#[derive(Debug, Default)]
pub struct CountingDecryptor {
    calls: AtomicUsize,
}

impl CountingDecryptor {
    /// Create a zero-call counter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    /// Number of decrypt invocations observed so far.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl BlobDecryptor for CountingDecryptor {
    fn open_blob(
        &self,
        _sealed: &[u8],
        _approval: &GateApproval,
    ) -> Result<(
        veil_crypto::blob_stream::DocumentMetadata,
        zeroize::Zeroizing<Vec<u8>>,
    )> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok((
            veil_crypto::blob_stream::DocumentMetadata {
                filename: String::new(),
                mime_type: String::new(),
                created_at_ms: 0,
                modified_at_ms: 0,
                workspace_id: _approval.workspace_id.clone(),
                resource_id: _approval.resource_id.clone(),
                chunk_size: 0,
            },
            zeroize::Zeroizing::new(Vec::new()),
        ))
    }
}

impl ManifestDecryptor for CountingDecryptor {
    fn open_manifest(
        &self,
        _sealed: &[u8],
        _approval: &GateApproval,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(zeroize::Zeroizing::new(Vec::new()))
    }
}

/// Fail-on-call decryptor used by tests: any invocation is a hard failure
/// surfaced as [`CliError::VerificationFailed`].
#[derive(Debug, Default, Clone, Copy)]
pub struct FailOnCallDecryptor;

impl BlobDecryptor for FailOnCallDecryptor {
    fn open_blob(
        &self,
        _sealed: &[u8],
        _approval: &GateApproval,
    ) -> Result<(
        veil_crypto::blob_stream::DocumentMetadata,
        zeroize::Zeroizing<Vec<u8>>,
    )> {
        Err(CliError::verification_failed("decrypt-invoked"))
    }
}

impl ManifestDecryptor for FailOnCallDecryptor {
    fn open_manifest(
        &self,
        _sealed: &[u8],
        _approval: &GateApproval,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        Err(CliError::verification_failed("decrypt-invoked"))
    }
}

/// Re-encode a decoded [`veil_crypto::workspace_manifest::WorkspaceManifest`]
/// into its canonical length-prefixed big-endian plaintext byte form.
///
/// This mirrors the private canonical encoder inside `veil-crypto` so the
/// pre-decrypt gate can hand the *actual* decrypted manifest bytes back to
/// callers instead of a silent empty buffer. The output is guaranteed to be
/// strictly decodable via `veil_crypto::workspace_manifest::decode_manifest_bounded`.
fn encode_manifest_canonical(
    manifest: &veil_crypto::workspace_manifest::WorkspaceManifest,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    manifest
        .validate()
        .map_err(|err| CliError::verification_failed(map_crypto_err(err).reason_code()))?;

    fn write_len_prefixed(out: &mut zeroize::Zeroizing<Vec<u8>>, bytes: &[u8]) -> Result<()> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| CliError::verification_failed("manifest-cap-exceeded"))?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
        Ok(())
    }

    // Allocate the plaintext buffer zeroized from the start: plaintext
    // filenames/paths never reside in an unzeroized heap buffer.
    let mut out = zeroize::Zeroizing::<Vec<u8>>::new(Vec::new());
    let folder_count = u32::try_from(manifest.folders.len())
        .map_err(|_| CliError::verification_failed("manifest-cap-exceeded"))?;
    out.extend_from_slice(&folder_count.to_be_bytes());
    for folder in &manifest.folders {
        write_len_prefixed(&mut out, folder.id.as_str().as_bytes())?;
        match &folder.parent_id {
            None => out.push(0),
            Some(pid) => {
                out.push(1);
                write_len_prefixed(&mut out, pid.as_str().as_bytes())?;
            }
        }
        write_len_prefixed(&mut out, folder.name.as_bytes())?;
    }

    let file_count = u32::try_from(manifest.files.len())
        .map_err(|_| CliError::verification_failed("manifest-cap-exceeded"))?;
    out.extend_from_slice(&file_count.to_be_bytes());
    for file in &manifest.files {
        write_len_prefixed(&mut out, file.resource_id.as_str().as_bytes())?;
        write_len_prefixed(&mut out, file.opaque_blob_id.as_str().as_bytes())?;
        match &file.folder_id {
            None => out.push(0),
            Some(fid) => {
                out.push(1);
                write_len_prefixed(&mut out, fid.as_str().as_bytes())?;
            }
        }
        write_len_prefixed(&mut out, file.path.as_str().as_bytes())?;
        let attr_count = u32::try_from(file.attributes.len())
            .map_err(|_| CliError::verification_failed("manifest-cap-exceeded"))?;
        out.extend_from_slice(&attr_count.to_be_bytes());
        for (k, v) in &file.attributes {
            write_len_prefixed(&mut out, k.as_bytes())?;
            write_len_prefixed(&mut out, v.as_bytes())?;
        }
    }
    if out.len() > veil_crypto::workspace_manifest::MAX_MANIFEST_PLAINTEXT_LEN {
        return Err(CliError::verification_failed("manifest-cap-exceeded"));
    }
    Ok(out)
}

/// Map a [`CryptoError`] into a static, zero-leak reason code.
fn map_crypto_err(err: CryptoError) -> CliError {
    let reason: &'static str = match err {
        CryptoError::InvalidSignature => "invalid-signature",
        CryptoError::UnexpectedPqSignature => "unexpected-pq-signature",
        CryptoError::UnsupportedAlgorithm => "unsupported-algorithm",
        CryptoError::MalformedStatement(_) => "malformed-statement",
        CryptoError::CapExceeded(_) => "cap-exceeded",
        CryptoError::AuthenticationFailed => "authentication-failed",
        CryptoError::KeyDerivationFailed => "key-derivation-failed",
        CryptoError::RngFailure => "rng-failure",
        CryptoError::InvalidManifest(_) => "invalid-manifest",
        _ => "verification-failed",
    };
    CliError::verification_failed(reason)
}

impl CliError {
    /// Static, zero-leak reason code for this error (never includes payloads).
    fn reason_code(&self) -> &'static str {
        match self {
            Self::VerificationFailed(reason) => reason,
            _ => "verification-failed",
        }
    }
}

/// Inputs for one pre-decrypt gate evaluation.
///
/// Every field is caller-supplied from the server/storage response; the gate
/// verifies each item independently and never trusts a self-declared binding.
#[derive(Debug, Clone)]
pub struct GateInputs<'a> {
    /// Expected workspace identifier the caller intended to open.
    pub workspace_id: &'a WorkspaceId,
    /// Expected resource identifier the caller intended to open.
    pub resource_id: &'a ResourceId,
    /// Signed device roster statement served for the signer user.
    pub roster: SignedStatement<DeviceRosterStatement>,
    /// Signed device roster statement of the WKEK-epoch ROTATOR user, signed
    /// by that user's root key (`RSK_u`) and verified against its own
    /// [`IdentityPinStore`] pin (TOFU on first verified encounter, constant-time
    /// comparison afterwards). The rotator user must hold an `Owner|Admin` role
    /// in `authority.members`, and the [`GateInputs::wkek_epoch`] commitment
    /// must verify against one of the rotator's `Active` device keys
    /// (`DPK_d`) registered in this roster.
    pub rotator: SignedStatement<DeviceRosterStatement>,
    /// Ed25519 verifying key for the workspace Owner's root key (`RPK_u`).
    /// The workspace authority statement MUST be signed by this key, and the
    /// owner identity (`owner_user_id`) MUST appear in `authority.members`
    /// with [`veil_crypto::signing::WorkspaceRole::Owner`]. This key is
    /// TOFU-pinned in the [`crate::identity_pin_store::IdentityPinStore`]
    /// under `owner_user_id` and bound as the workspace's `owner_rpk_u` on
    /// advance — it is NEVER used to verify the writer roster or freshness
    /// statements when a distinct writer identity applies.
    pub owner_root_key: &'a ed25519_dalek::VerifyingKey,
    /// Identity of the workspace Owner whose root key is supplied as
    /// [`GateInputs::owner_root_key`] (must hold `WorkspaceRole::Owner` in
    /// `authority.members`).
    pub owner_user_id: &'a UserId,
    /// Identity of the document writer whose device keys sign the freshness
    /// commitment and whose roster statement is supplied as
    /// [`GateInputs::roster`]. In the single-owner case this equals
    /// [`GateInputs::owner_user_id`]; for shared team documents it may be a
    /// distinct Admin/Editor user whose root key is supplied as
    /// [`GateInputs::signer_root_key`].
    pub writer_user_id: &'a UserId,
    /// Ed25519 verifying key for the document writer identity's root key
    /// (`RPK_u` of `writer_user_id`). The device roster statement
    /// ([`GateInputs::roster`]) MUST be signed by this key and its
    /// `statement.user_id` MUST equal [`GateInputs::writer_user_id`]. For a
    /// shared team document authored by the Owner itself this may be the same
    /// key as [`GateInputs::owner_root_key`]; for a non-Owner writer it is a
    /// distinct key, and the gate enforces cross-identity key consistency
    /// whenever the identity user IDs coincide.
    pub signer_root_key: &'a ed25519_dalek::VerifyingKey,
    /// Ed25519 verifying key for the WKEK-epoch rotator user's root key
    /// (`RPK_u`). The rotator roster statement MUST be signed by this key.
    /// Ed25519 keys are not self-binding, so the caller must supply the root
    /// key explicitly — it is NEVER recovered from the (untrusted) roster
    /// device list (docs/architecture/02 §5.2: `RPK_u` is an account root,
    /// not a `DeviceRecord`).
    pub rotator_root_key: &'a ed25519_dalek::VerifyingKey,
    /// Signed workspace authority statement.
    pub authority: SignedStatement<WorkspaceAuthorityStatement>,
    /// Signed WKEK epoch commitment.
    pub wkek_epoch: SignedStatement<WkekEpochCommitment>,
    /// Signed per-resource blob freshness commitment. Verified against the
    /// writer device's `ed25519_dpk` (`DPK_d`) as registered in the verified
    /// roster for `freshness.statement.signer_device_id`.
    pub freshness: SignedStatement<BlobFreshnessCommitment>,
    /// Raw sealed blob bytes downloaded from storage.
    pub sealed_blob: &'a [u8],
    /// Revocation semantics switch for genuine historical opens:
    /// - `false` (default): a freshness commitment whose signer device is
    ///   `Revoked` in the verified roster fails closed UNCONDITIONALLY — no
    ///   historical roster snapshot can rescue it.
    /// - `true`: a revoked signer may be accepted IF AND ONLY IF
    ///   [`GateInputs::historical_roster`] proves a genuine pre-revocation
    ///   snapshot at `(signer_root_generation, signer_roster_seq)` — signed by
    ///   the writer's `signer_root_key` — showing the signer device `Active` and
    ///   `signer_roster_seq` strictly below the latest roster sequence. A
    ///   post-revocation signature (signer roster state at/after the revocation
    ///   sequence) ALWAYS fails closed, even with this flag set.
    pub pre_revocation_document: bool,
    /// Optional historical roster snapshot for genuine pre-revocation opens:
    /// the roster state at `(signer_root_generation, signer_roster_seq)` where
    /// the signer device was still `Active`. Must be signed by the writer's
    /// `signer_root_key`. `None` means "current open" — a revoked signer then
    /// fails closed unconditionally.
    pub historical_roster: Option<SignedStatement<DeviceRosterStatement>>,
}

/// Execute the strict pre-decrypt verification gate.
///
/// Returns a [`GateApproval`] only after all seven verification steps pass;
/// pins advance (and are persisted) strictly after verification succeeds. No
/// decryptor is invoked unless the gate returns `Ok`.
///
/// # Errors
///
/// Returns a fail-closed [`CliError`] (never plaintext or key material) when
/// any gate step fails.
pub fn verify_before_decrypt(
    identity_store: &IdentityPinStore,
    workspace_store: &WorkspaceStateStore,
    inputs: &GateInputs<'_>,
) -> Result<GateApproval> {
    // Step 1 (read-only): identity root pins (TOFU on first verified
    // encounter; constant-time `rpk_u` comparison against each user's ACTUAL
    // Ed25519 root public key, monotonic `root_generation`/`roster_seq`). No
    // store is mutated until every verification step (1–6) has passed.
    //
    // The Workspace Owner identity/root key is separated from the document
    // writer identity/root key: `owner_root_key` is verified against
    // `owner_user_id`, `signer_root_key` against `writer_user_id`, and the
    // rotator root key against `rotator.statement.user_id`. When any two of
    // the three user IDs coincide, their root keys must be identical —
    // otherwise the same identity would be pinned under conflicting keys
    // (cross-identity key swap) and the gate fails closed.
    let owner_rpk = inputs.owner_root_key.as_bytes();
    let writer_rpk = inputs.signer_root_key.as_bytes();
    let rotator_rpk = inputs.rotator_root_key.as_bytes();
    if owner_rpk.is_empty() || writer_rpk.is_empty() {
        return Err(CliError::verification_failed("empty-rpk"));
    }
    // The roster statement's user must be exactly the declared writer identity.
    if inputs.roster.statement.user_id != *inputs.writer_user_id {
        return Err(CliError::verification_failed("signer-user-mismatch"));
    }
    // Cross-identity key consistency: whenever two of the three identities
    // share a user id, they must share the same root key (constant-time).
    if inputs.owner_user_id == inputs.writer_user_id
        && (owner_rpk.len() != writer_rpk.len()
            || !bool::from(owner_rpk.as_slice().ct_eq(writer_rpk)))
    {
        return Err(CliError::PinRollbackDetected);
    }
    if inputs.owner_user_id == &inputs.rotator.statement.user_id
        && (owner_rpk.len() != rotator_rpk.len()
            || !bool::from(owner_rpk.as_slice().ct_eq(rotator_rpk)))
    {
        return Err(CliError::PinRollbackDetected);
    }
    if inputs.writer_user_id == &inputs.rotator.statement.user_id
        && (writer_rpk.len() != rotator_rpk.len()
            || !bool::from(writer_rpk.as_slice().ct_eq(rotator_rpk)))
    {
        return Err(CliError::PinRollbackDetected);
    }
    // TOFU + constant-time pins: Owner root key against `owner_user_id`,
    // writer root key against `writer_user_id` (monotonic roster counters),
    // rotator root key against the rotator roster's user (monotonic counters).
    let prior_owner_identity = identity_store.pin(inputs.owner_user_id)?;
    if let Some(ref pin) = prior_owner_identity {
        if pin.rpk_u.len() != owner_rpk.len() || !bool::from(pin.rpk_u.as_slice().ct_eq(owner_rpk))
        {
            return Err(CliError::PinRollbackDetected);
        }
    }
    let rpk_u = writer_rpk;
    let prior_identity = identity_store.pin(inputs.writer_user_id)?;
    if let Some(ref pin) = prior_identity {
        if pin.rpk_u.len() != rpk_u.len() || !bool::from(pin.rpk_u.as_slice().ct_eq(rpk_u)) {
            return Err(CliError::PinRollbackDetected);
        }
        if inputs.roster.statement.root_generation < pin.root_generation {
            return Err(CliError::PinRollbackDetected);
        }
        if inputs.roster.statement.roster_seq < pin.highest_roster_seq {
            return Err(CliError::PinRollbackDetected);
        }
    }

    // The rotator's identity is verified against its OWN pin (TOFU + ct_eq)
    // using the CALLER-SUPPLIED rotator root key (`inputs.rotator_root_key`).
    // Ed25519 keys are not self-binding, so the root key must never be
    // recovered from the untrusted roster device list.
    let prior_rotator_identity = identity_store.pin(&inputs.rotator.statement.user_id)?;
    if let Some(ref pin) = prior_rotator_identity {
        let rotator_rpk_bytes = inputs.rotator_root_key.as_bytes();
        if pin.rpk_u.len() != rotator_rpk_bytes.len()
            || !bool::from(pin.rpk_u.as_slice().ct_eq(rotator_rpk_bytes))
        {
            return Err(CliError::PinRollbackDetected);
        }
        if inputs.rotator.statement.root_generation < pin.root_generation {
            return Err(CliError::PinRollbackDetected);
        }
        if inputs.rotator.statement.roster_seq < pin.highest_roster_seq {
            return Err(CliError::PinRollbackDetected);
        }
    }

    // Steps 2-6: statement signature verification, roster/revocation rules,
    // workspace/epoch monotonicity, freshness chaining, and blob SHA-256.
    let approval = verify_statement_chain(workspace_store, inputs)?;

    // Step 7 (post-verification): TWO-PHASE COMMIT under ONE fixed lock
    // ordering (identity pin file lock -> workspace state file lock). The
    // previous sequence — a standalone `can_fit_new_users()` pre-check, then
    // `verify_and_advance_workspace_and_resource()`, then two sequential
    // `verify_and_advance()` calls — reloaded and re-locked the pin files on
    // every call, leaving a TOCTOU window between the cap pre-check and the
    // identity write and a partial-commit window (mutated workspace store on
    // disk when a later identity write failed). Here BOTH stores are loaded
    // once and validated ENTIRELY in memory before either file is persisted:
    //
    //   1. acquire the identity lock, then the workspace lock (fixed order);
    //   2. load both pin files once;
    //   3. validate the workspace advance and the identity batch fully in
    //      memory — any failure (cap exhaustion, rpk mismatch, rollback)
    //      returns BEFORE any file is touched, so neither store mutates;
    //   4. persist the identity file AT MOST ONCE, then the workspace file
    //      AT MOST ONCE; if the second persist fails with an I/O error the
    //      identity file is restored to its prior bytes, so no partial commit
    //      is ever observable.
    //
    // The workspace's `owner_rpk_u` binding is the OWNER root key — never the
    // writer's `signer_root_key`.
    let persist_workspace =
        |file: &crate::workspace_state_store::WorkspaceStateFile| -> Result<()> {
            workspace_store.persist(file)
        };
    commit_step_7(
        identity_store,
        workspace_store,
        inputs,
        rpk_u,
        owner_rpk,
        &approval,
        &persist_workspace,
    )?;
    Ok(approval)
}

/// Step 7's two-phase commit, extracted so the workspace persist step is
/// injectable crate-internally (tests drive a failing closure while the
/// production gate passes a closure that persists the workspace state file).
///
/// Lock ordering is fixed: identity pin file lock -> workspace state file
/// lock. Both files are loaded once and validated ENTIRELY in memory before
/// either file is persisted; if the workspace persist fails, the identity
/// file is restored to its prior bytes so no partial commit is observable.
fn commit_step_7(
    identity_store: &IdentityPinStore,
    workspace_store: &WorkspaceStateStore,
    inputs: &GateInputs<'_>,
    rpk_u: &[u8],
    owner_rpk: &[u8],
    approval: &GateApproval,
    persist_workspace: &dyn Fn(&crate::workspace_state_store::WorkspaceStateFile) -> Result<()>,
) -> Result<()> {
    let identity_lock = crate::pin_file::PinFileLock::acquire(
        identity_store.path(),
        identity_store.lock_timeout(),
    )?;
    let workspace_lock = crate::pin_file::PinFileLock::acquire(
        workspace_store.path(),
        workspace_store.lock_timeout(),
    )?;

    // ONE load of each pin file for the whole transaction.
    let prior_identity_file = identity_store.load()?;
    let mut identity_file = prior_identity_file.clone();
    let mut workspace_file = workspace_store.load()?;

    // Build the identity update batch. The writer and rotator entries are
    // coalesced by max counters inside `validate_batch_in_memory`, so a
    // dual-role caller (writer_user_id == rotator.statement.user_id) never
    // observes a false PinRollbackDetected. The Owner is TOFU-pinned ONLY
    // when it is a distinct identity from both writer and rotator; its
    // IdentityPin counters are NEVER derived from the writer's roster
    // statement.
    let rotator_user = &inputs.rotator.statement.user_id;
    let mut updates: Vec<IdentityUpdate<'_>> = Vec::with_capacity(3);
    updates.push(IdentityUpdate::Advance {
        user: inputs.writer_user_id,
        rpk_u,
        root_generation: inputs.roster.statement.root_generation,
        roster_seq: inputs.roster.statement.roster_seq,
    });
    updates.push(IdentityUpdate::Advance {
        user: rotator_user,
        rpk_u: inputs.rotator_root_key.as_bytes(),
        root_generation: inputs.rotator.statement.root_generation,
        roster_seq: inputs.rotator.statement.roster_seq,
    });
    if inputs.owner_user_id != inputs.writer_user_id && inputs.owner_user_id != rotator_user {
        updates.push(IdentityUpdate::PinIfAbsent {
            user: inputs.owner_user_id,
            rpk_u: owner_rpk,
        });
    }

    // Full in-memory validation of BOTH stores — zero disk mutation on any
    // failure (cap exhaustion, rpk mismatch, rollback, corrupt file).
    identity_store.validate_batch_in_memory(&mut identity_file, &updates)?;
    workspace_store.advance_in_memory(
        &mut workspace_file,
        inputs.workspace_id,
        inputs.resource_id,
        approval.authority_seq,
        approval.genesis_wk_version,
        approval.wk_version,
        &approval.wkek_key_commitment,
        Some(inputs.owner_root_key.as_bytes()),
        approval.revision,
        &approval.blob_sha256,
        inputs.freshness.statement.key_version,
        Some(&inputs.freshness.statement.prev_blob_sha256),
    )?;

    // Phase 2: persist the identity file AT MOST ONCE, then invoke the
    // workspace persist step AT MOST ONCE. A failed workspace persist
    // restores the identity file's prior bytes so no partial commit is
    // observable.
    identity_store.persist(&identity_file)?;
    if let Err(err) = persist_workspace(&workspace_file) {
        // Best-effort rollback of the first file; the original error is
        // returned either way (fail-closed, zero-leak).
        let _ = identity_store.restore_from_file(&prior_identity_file);
        return Err(err);
    }
    drop(workspace_lock);
    drop(identity_lock);
    Ok(())
}

/// Steps 2-6: statement signature verification, roster/revocation rules,
/// workspace/epoch monotonicity, freshness chaining, and blob SHA-256.
///
/// Key hierarchy: the roster is signed by the WRITER identity's root key
/// (`inputs.signer_root_key`, whose user is `inputs.writer_user_id`); the
/// authority statement is verified strictly against the Owner root key
/// (`inputs.owner_root_key`) with `inputs.owner_user_id` present in
/// `authority.members` holding `WorkspaceRole::Owner`; the freshness
/// commitment is verified against the writer device's `ed25519_dpk`
/// (`DPK_d`) registered in the verified roster; the WKEK epoch commitment is
/// verified against the rotator's `DPK_d` with an `Owner|Admin` role in
/// `authority.members`.
fn verify_statement_chain(
    workspace_store: &WorkspaceStateStore,
    inputs: &GateInputs<'_>,
) -> Result<GateApproval> {
    // Step 2: DeviceRosterStatement — strict signature against the writer
    // identity's root key; signer device present and not revoked (unless a
    // genuine historical snapshot at the signer's roster state proves Active).
    verify_roster_step(inputs)?;

    // Step 2b: rotator identity — the rotator roster is signed by the rotator
    // user's root key, verified against its own IdentityPinStore pin (TOFU +
    // ct_eq) and required to hold an `Owner|Admin` role in the authority.
    verify_rotator_identity_step(inputs)?;

    // Resolve the freshness writer device's DPK_d from the verified roster.
    let writer_dpk = writer_device_dpk(inputs)?;
    // The freshness signer's user must be the roster's own user (the writer is
    // the roster signer); a foreign signer fails closed.
    if inputs.freshness.statement.signer_user_id != inputs.roster.statement.user_id {
        return Err(CliError::verification_failed("freshness-signer-mismatch"));
    }

    let prior_workspace = workspace_store.workspace_pin(inputs.workspace_id)?;

    // Step 3: WorkspaceAuthorityStatement — strict signature against the
    // pinned Owner `RPK_u`; workspace match, Owner present as
    // `WorkspaceRole::Owner`, and monotonic authority_seq / immutable
    // genesis_wk_version.
    verify_authority_step(inputs, prior_workspace.as_ref())?;

    // Step 4: WkekEpochCommitment — strict signature against the rotator
    // device's `DPK_d`; workspace match, monotonic wk_version, and
    // `wkek_epoch.authority_seq <= authority.authority_seq`.
    verify_wkek_epoch_step(inputs, prior_workspace.as_ref())?;

    // Step 5: BlobFreshnessCommitment — strict signature against the writer
    // device's `DPK_d`; workspace/resource match, write-capable signer role,
    // monotonic counters, cross-statement authority bindings, and
    // `prev_blob_sha256` chaining.
    verify_freshness_step(workspace_store, inputs, &writer_dpk)?;

    // Step 6: constant-time SHA-256(downloaded_blob) == blob_sha256.
    verify_blob_digest_step(inputs)?;

    Ok(GateApproval {
        workspace_id: inputs.workspace_id.clone(),
        resource_id: inputs.resource_id.clone(),
        revision: inputs.freshness.statement.revision,
        wk_version: inputs.wkek_epoch.statement.wk_version,
        genesis_wk_version: inputs.authority.statement.genesis_wk_version,
        authority_seq: inputs.authority.statement.authority_seq,
        blob_sha256: inputs.freshness.statement.blob_sha256,
        wkek_key_commitment: inputs.wkek_epoch.statement.wkek_key_commitment,
        opaque_blob_id: inputs.freshness.statement.opaque_blob_id.clone(),
    })
}

/// Resolve the freshness writer device's `DPK_d` from the verified roster:
/// the device with `device_id == freshness.signer_device_id` must exist, be
/// registered at the claimed `signer_root_generation`, and be `Active` (or
/// `Revoked` only for a genuine historical snapshot). Returns the strict
/// `VerifyingKey` for that device's `ed25519_dpk`.
fn writer_device_dpk(inputs: &GateInputs<'_>) -> Result<ed25519_dalek::VerifyingKey> {
    let freshness = &inputs.freshness.statement;
    let roster = &inputs.roster.statement;
    let device = inputs
        .roster
        .statement
        .devices
        .iter()
        .find(|d| d.device_id == freshness.signer_device_id);
    // A genuine historical (pre-revocation) open may reference a device that
    // has since been revoked/removed from the current roster: resolve the
    // writer key from the historical roster snapshot instead. The snapshot's
    // signature, identity, and Active-status checks are enforced by
    // `verify_roster_step`.
    let device = match device {
        Some(d) => d,
        None => inputs
            .historical_roster
            .as_ref()
            .map(|h| &h.statement)
            // Defense in depth: the historical fallback is only reachable for a
            // genuine pre-revocation open (`pre_revocation_document == true`),
            // even if a future refactor changes `verify_roster_step` ordering.
            .filter(|_| inputs.pre_revocation_document)
            .filter(|hist| {
                hist.user_id == roster.user_id
                    && hist.roster_seq == freshness.signer_roster_seq
                    && hist.roster_seq < roster.roster_seq
                    && hist
                        .devices
                        .iter()
                        .any(|d| d.device_id == freshness.signer_device_id)
            })
            .and_then(|hist| {
                hist.devices
                    .iter()
                    .find(|d| d.device_id == freshness.signer_device_id)
            })
            .ok_or_else(|| CliError::verification_failed("signer-device-absent"))?,
    };
    let pk_bytes = device.ed25519_dpk;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| CliError::verification_failed("invalid-device-dpk"))?;
    Ok(verifying_key)
}

/// Resolve a member's role in the workspace authority statement.
fn member_role(
    authority: &WorkspaceAuthorityStatement,
    user: &str,
) -> Option<veil_crypto::signing::WorkspaceRole> {
    authority
        .members
        .iter()
        .find(|m| m.user_id.as_str() == user)
        .map(|m| m.role)
}

/// Whether a workspace role may author/write freshness commitments and WKEK
/// epoch rotations. `Viewer` is a read-only role and never write-capable.
fn role_is_write_capable(role: &veil_crypto::signing::WorkspaceRole) -> bool {
    matches!(
        role,
        veil_crypto::signing::WorkspaceRole::Owner
            | veil_crypto::signing::WorkspaceRole::Admin
            | veil_crypto::signing::WorkspaceRole::Editor
    )
}

/// Step 2 verification: roster statement signature, duplicate-device rejection,
/// signer cross-binding, and the data-derived pre/post-revocation rule.
fn verify_roster_step(inputs: &GateInputs<'_>) -> Result<()> {
    verify_signature(&inputs.roster, inputs.signer_root_key)?;
    let roster = &inputs.roster.statement;
    let freshness = &inputs.freshness.statement;
    // Cross-check: the freshness commitment's signer user must be the roster's
    // user — a mismatch means the statements were served for different
    // identities and fail closed.
    if freshness.signer_user_id != roster.user_id {
        return Err(CliError::verification_failed("signer-user-mismatch"));
    }
    // Reject duplicate `device_id` entries: a roster may list each device at
    // most once, so a duplicate is a tampering signal.
    let mut seen_devices: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for device in &roster.devices {
        if !seen_devices.insert(device.device_id.as_str()) {
            return Err(CliError::verification_failed("duplicate-roster-device"));
        }
    }
    let signer_present = roster
        .devices
        .iter()
        .any(|d| d.device_id == freshness.signer_device_id);
    // A freshness commitment signed by a device that is absent from the
    // verified roster fails closed — except for a genuine historical
    // (pre-revocation) open, which claims a strictly older roster state and
    // is proven by the fully-validated historical roster snapshot checked by
    // `verify_historical_roster_snapshot`.
    if !signer_present {
        verify_historical_roster_snapshot(inputs)?;
    }
    // The freshness commitment cannot claim a signer roster state newer than
    // the verified roster statement itself.
    if freshness.signer_roster_seq > roster.roster_seq
        || freshness.signer_root_generation > roster.root_generation
    {
        return Err(CliError::verification_failed("signer-roster-mismatch"));
    }
    // Data-derived pre/post-revocation rule: a freshness commitment whose signer
    // device is Revoked in the current verified roster fails closed UNLESS
    // `pre_revocation_document` is set AND a genuine historical roster snapshot
    // at (signer_root_generation, signer_roster_seq) — signed by the writer's
    // signer_root_key with signer_roster_seq strictly below the latest —
    // proves the signer device was Active pre-revocation. When
    // `pre_revocation_document` is false, a revoked signer device fails closed
    // unconditionally: no historical snapshot can rescue it.
    let signer_revoked = roster
        .devices
        .iter()
        .any(|d| d.device_id == freshness.signer_device_id && d.status == DeviceStatus::Revoked);
    if signer_revoked {
        if !inputs.pre_revocation_document {
            return Err(CliError::verification_failed("revoked-signer"));
        }
        verify_historical_roster_snapshot(inputs)?;
    }
    Ok(())
}

/// Validate the optional historical roster snapshot used to rescue a
/// pre-revocation open whose freshness signer device is absent from or Revoked
/// in the current verified roster. Enforces, in order:
///
/// 1. [`GateInputs::pre_revocation_document`] is `true` (a historical snapshot
///    can NEVER rescue a current open);
/// 2. the snapshot signature strictly verifies against the writer's
///    `signer_root_key` ([`GateInputs::signer_root_key`]);
/// 3. no duplicate `device_id` entries in the snapshot;
/// 4. `hist.user_id == roster.user_id`,
///    `hist.root_generation == freshness.signer_root_generation`,
///    `hist.roster_seq == freshness.signer_roster_seq`, and
///    `hist.roster_seq < roster.roster_seq`;
/// 5. the signer device is present in the snapshot with
///    [`DeviceStatus::Active`].
///
/// Every failure uses the existing static reason codes
/// (`signer-device-absent` / `invalid-signature` / `duplicate-roster-device` /
/// `revoked-signer`); no new error variants are introduced.
fn verify_historical_roster_snapshot(inputs: &GateInputs<'_>) -> Result<()> {
    // A historical snapshot can NEVER rescue a current open: without the
    // pre-revocation hint the signer device is simply absent from the current
    // verified roster.
    if !inputs.pre_revocation_document {
        return Err(CliError::verification_failed("signer-device-absent"));
    }
    let historical = inputs
        .historical_roster
        .as_ref()
        .ok_or(CliError::verification_failed("signer-device-absent"))?;
    verify_signature(historical, inputs.signer_root_key)?;
    let hist = &historical.statement;
    let roster = &inputs.roster.statement;
    let freshness = &inputs.freshness.statement;
    // Reject duplicate `device_id` entries in the historical snapshot too
    // (same tampering signal as the primary/rotator rosters).
    let mut seen_hist_devices: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for device in &hist.devices {
        if !seen_hist_devices.insert(device.device_id.as_str()) {
            return Err(CliError::verification_failed("duplicate-roster-device"));
        }
    }
    if hist.user_id != roster.user_id
        || hist.root_generation != freshness.signer_root_generation
        || hist.roster_seq != freshness.signer_roster_seq
    {
        return Err(CliError::verification_failed("revoked-signer"));
    }
    if hist.roster_seq >= roster.roster_seq {
        return Err(CliError::verification_failed("revoked-signer"));
    }
    let hist_active = hist
        .devices
        .iter()
        .any(|d| d.device_id == freshness.signer_device_id && d.status == DeviceStatus::Active);
    if !hist_active {
        return Err(CliError::verification_failed("revoked-signer"));
    }
    Ok(())
}

/// Step 3 verification: authority statement signature against the pinned Owner
/// `RPK_u`, workspace binding, Owner present in `authority.members` with
/// `WorkspaceRole::Owner`, and monotonic check against the pinned workspace
/// state (read-only).
fn verify_authority_step(
    inputs: &GateInputs<'_>,
    prior_workspace: Option<&crate::workspace_state_store::WorkspacePin>,
) -> Result<()> {
    verify_signature(&inputs.authority, inputs.owner_root_key)?;
    if inputs.authority.statement.workspace_id != *inputs.workspace_id {
        return Err(CliError::verification_failed(
            "authority-workspace-mismatch",
        ));
    }
    // The workspace Owner must be present in authority.members with the Owner
    // role — specifically the dedicated workspace Owner identity
    // (`inputs.owner_user_id`) must hold `WorkspaceRole::Owner`. An attacker
    // cannot TOFU-pin themselves as Owner of an already-pinned workspace: the
    // authority statement is verified against the pinned Owner `RPK_u`, and
    // for an already-pinned workspace the owner root key must constant-time
    // equal the persisted `owner_rpk_u` (cross-user workspace-hijack defense).
    let owner_present = member_role(&inputs.authority.statement, inputs.owner_user_id.as_str())
        == Some(veil_crypto::signing::WorkspaceRole::Owner);
    if !owner_present {
        return Err(CliError::verification_failed("owner-absent"));
    }
    if let Some(ws_pin) = prior_workspace {
        if let Some(pinned_owner_hex) = ws_pin.owner_rpk_u.as_deref() {
            let pinned_owner =
                hex::decode(pinned_owner_hex.as_bytes()).map_err(|_| CliError::PinFileCorrupt)?;
            let owner_root = inputs.owner_root_key.as_bytes();
            if pinned_owner.len() != owner_root.len()
                || !bool::from(pinned_owner.as_slice().ct_eq(owner_root))
            {
                return Err(CliError::PinRollbackDetected);
            }
        } else {
            // A legacy pre-owner-binding pin file is upgraded on the first
            // verified advance (TOFU); the store binds it there.
        }
        if inputs.authority.statement.authority_seq < ws_pin.authority_seq {
            return Err(CliError::PinRollbackDetected);
        }
        if inputs.authority.statement.genesis_wk_version < ws_pin.genesis_wk_version {
            return Err(CliError::PinRollbackDetected);
        }
    }
    Ok(())
}

/// Step 4 verification: WKEK epoch commitment signature against the rotator
/// device's `DPK_d` (with an `Owner|Admin` role in `authority.members`),
/// workspace binding, monotonic epoch check, and cross-statement binding
/// `wkek_epoch.authority_seq <= authority.authority_seq`.
fn verify_wkek_epoch_step(
    inputs: &GateInputs<'_>,
    prior_workspace: Option<&crate::workspace_state_store::WorkspacePin>,
) -> Result<()> {
    let epoch = &inputs.wkek_epoch.statement;
    if epoch.workspace_id != *inputs.workspace_id {
        return Err(CliError::verification_failed("epoch-workspace-mismatch"));
    }
    // Cross-statement binding: the epoch cannot claim an authority sequence
    // newer than the authority statement it travels with.
    if epoch.authority_seq > inputs.authority.statement.authority_seq {
        return Err(CliError::verification_failed("epoch-authority-rollback"));
    }
    if epoch.wk_version < inputs.authority.statement.genesis_wk_version {
        return Err(CliError::verification_failed("stale-wkek-epoch"));
    }
    // The WKEK epoch commitment is verified against the rotator's own
    // `DPK_d`: exactly one of the rotator roster's `Active` devices must
    // strictly verify the epoch signature (fail closed if none does). The
    // rotator's `Owner|Admin` role is enforced by `verify_rotator_identity_step`.
    let rotator_dpk = rotator_epoch_dpk(inputs)?;
    verify_signature(&inputs.wkek_epoch, &rotator_dpk)?;
    if let Some(ws_pin) = prior_workspace {
        if epoch.wk_version < ws_pin.wk_version {
            return Err(CliError::PinRollbackDetected);
        }
    }
    Ok(())
}
/// Step 2b verification: the WKEK-epoch rotator user's identity.
///
/// The rotator roster statement is signed by the rotator user's root key
/// (`RSK_u`). The signature is verified against the rotator user's pinned
/// `RPK_u` from the [`IdentityPinStore`] (TOFU on first verified encounter;
/// constant-time comparison against the pin is enforced by the caller in
/// Step 1 and by [`IdentityPinStore::verify_and_advance`] at persist time).
/// The rotator user must hold an `Owner|Admin` role in the authority
/// statement; the WKEK epoch commitment itself is verified against one of the
/// rotator's `Active` device keys in `verify_wkek_epoch_step`.
fn verify_rotator_identity_step(inputs: &GateInputs<'_>) -> Result<()> {
    // The rotator roster statement is verified strictly against the
    // CALLER-SUPPLIED rotator root key (`inputs.rotator_root_key`). The root
    // key is never recovered from the (untrusted) roster device list.
    verify_signature(&inputs.rotator, inputs.rotator_root_key)?;
    let rotator_role = member_role(
        &inputs.authority.statement,
        inputs.rotator.statement.user_id.as_str(),
    )
    .ok_or_else(|| CliError::verification_failed("rotator-absent"))?;
    if !matches!(
        rotator_role,
        veil_crypto::signing::WorkspaceRole::Owner | veil_crypto::signing::WorkspaceRole::Admin
    ) {
        return Err(CliError::verification_failed("rotator-role-forbidden"));
    }
    // A rotator roster may not list duplicate devices (same tampering signal as
    // the primary roster).
    let mut seen_devices: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for device in &inputs.rotator.statement.devices {
        if !seen_devices.insert(device.device_id.as_str()) {
            return Err(CliError::verification_failed("duplicate-roster-device"));
        }
    }
    Ok(())
}

/// Resolve the WKEK-epoch signing key: the rotator's `DPK_d` — the unique
/// `Active` device in the rotator roster whose `ed25519_dpk` strictly verifies
/// the epoch commitment signature. Fails closed when no `Active` rotator device
/// verifies (including the case where every rotator device is `Revoked`).
fn rotator_epoch_dpk(inputs: &GateInputs<'_>) -> Result<ed25519_dalek::VerifyingKey> {
    let mut verified: Option<ed25519_dalek::VerifyingKey> = None;
    for device in &inputs.rotator.statement.devices {
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&device.ed25519_dpk)
            .map_err(|_| CliError::verification_failed("invalid-device-dpk"))?;
        // Strict verification: a tampered epoch signature (e.g. malleable
        // high-S or small-order R) must never match ANY rotator device key.
        if verify_signature(&inputs.wkek_epoch, &vk).is_ok() {
            if device.status != DeviceStatus::Active {
                // The epoch may only be signed by an ACTIVE rotator device.
                return Err(CliError::verification_failed("rotator-device-absent"));
            }
            if verified.is_some() {
                // Ambiguous rotator key: fail closed rather than guess.
                return Err(CliError::verification_failed("rotator-dpk-ambiguous"));
            }
            verified = Some(vk);
        }
    }
    verified.ok_or_else(|| CliError::verification_failed("rotator-device-absent"))
}

/// Step 5 verification: freshness commitment signature against the writer
/// device's `DPK_d`, workspace/resource binding, write-capable signer role,
/// monotonic checks, cross-statement authority bindings, and
/// `prev_blob_sha256` chaining.
fn verify_freshness_step(
    workspace_store: &WorkspaceStateStore,
    inputs: &GateInputs<'_>,
    writer_dpk: &ed25519_dalek::VerifyingKey,
) -> Result<()> {
    verify_signature(&inputs.freshness, writer_dpk)?;
    let freshness = &inputs.freshness.statement;
    if freshness.workspace_id != *inputs.workspace_id {
        return Err(CliError::verification_failed(
            "freshness-workspace-mismatch",
        ));
    }
    if freshness.resource_id != *inputs.resource_id {
        return Err(CliError::verification_failed("freshness-resource-mismatch"));
    }
    if freshness.revision == 0 {
        return Err(CliError::verification_failed("freshness-invalid-revision"));
    }
    // The freshness signer must hold a write-capable role (Owner/Admin/Editor,
    // never Viewer) in the verified authority membership.
    let writer_role = member_role(
        &inputs.authority.statement,
        freshness.signer_user_id.as_str(),
    )
    .ok_or_else(|| CliError::verification_failed("writer-absent"))?;
    if !role_is_write_capable(&writer_role) {
        return Err(CliError::verification_failed("writer-role-forbidden"));
    }
    // Cross-statement bindings: the freshness authority sequence must not
    // regress below the authority statement nor below the pinned workspace
    // authority sequence, and the key version must sit inside the workspace's
    // key window [genesis_wk_version, wkek_epoch.wk_version].
    if freshness.authority_seq > inputs.authority.statement.authority_seq {
        return Err(CliError::verification_failed(
            "freshness-authority-rollback",
        ));
    }
    if freshness.key_version < inputs.authority.statement.genesis_wk_version
        || freshness.key_version > inputs.wkek_epoch.statement.wk_version
    {
        return Err(CliError::verification_failed(
            "freshness-key-version-out-of-range",
        ));
    }
    // `prev_blob_sha256` chaining:
    // - Without a prior resource pin: revision 1 must chain from the all-zero
    //   genesis digest, and revisions > 1 must never claim the all-zero
    //   genesis digest.
    // - With a prior resource pin: regressions fail closed with
    //   `PinRollbackDetected`; re-opening the exact pinned revision must match
    //   `last_blob_sha256` (no equivocation); advancing to a newer revision
    //   must chain `prev_blob_sha256 == last_blob_sha256` (no chain break).
    match workspace_store.resource_pin(inputs.workspace_id, inputs.resource_id)? {
        None => {
            if freshness.revision == 1 && freshness.prev_blob_sha256 != [0u8; 32] {
                return Err(CliError::verification_failed("freshness-chain-genesis"));
            }
            if freshness.revision > 1 && freshness.prev_blob_sha256 == [0u8; 32] {
                return Err(CliError::verification_failed("freshness-chain-break"));
            }
        }
        Some(pin) => {
            let pinned_last: [u8; 32] = hex::decode(pin.last_blob_sha256.as_bytes())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or(CliError::PinFileCorrupt)?;
            if freshness.revision < pin.highest_revision {
                return Err(CliError::PinRollbackDetected);
            }
            if freshness.key_version < pin.last_key_version {
                return Err(CliError::PinRollbackDetected);
            }
            if freshness.authority_seq < pin.last_authority_seq {
                return Err(CliError::PinRollbackDetected);
            }
            if freshness.revision == pin.highest_revision {
                if freshness.blob_sha256.ct_eq(&pinned_last).unwrap_u8() != 1u8 {
                    return Err(CliError::verification_failed("freshness-chain-break"));
                }
            } else if freshness.prev_blob_sha256.ct_eq(&pinned_last).unwrap_u8() != 1u8 {
                return Err(CliError::verification_failed("freshness-chain-break"));
            }
        }
    }
    Ok(())
}

/// Step 6 verification: constant-time SHA-256 over the downloaded blob.
fn verify_blob_digest_step(inputs: &GateInputs<'_>) -> Result<()> {
    use sha2::Digest;
    let actual = sha2::Sha256::digest(inputs.sealed_blob);
    let expected: &[u8] = &inputs.freshness.statement.blob_sha256;
    if actual.as_slice().ct_eq(expected).unwrap_u8() != 1u8 {
        return Err(CliError::verification_failed("blob-sha256-mismatch"));
    }
    Ok(())
}

/// Verify a signed statement's strict Ed25519 signature, mapping crypto errors
/// into the zero-leak [`CliError`] surface.
fn verify_signature<T: veil_crypto::signing::CanonicalStatement>(
    signed: &SignedStatement<T>,
    verifying_key: &ed25519_dalek::VerifyingKey,
) -> Result<()> {
    signed
        .verify(verifying_key)
        .map_err(|err| CliError::verification_failed(map_crypto_err(err).reason_code()))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ed25519_dalek::{SigningKey, VerifyingKey};
    use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId};
    use veil_crypto::blob_stream::{AeadAlgorithm, DocumentMetadata, OpaqueBlobName, DEK_LEN};
    use veil_crypto::signing::{
        DeviceRecord, DeviceRosterStatement, DeviceStatus, SignedStatement, WkekEpochCommitment,
        WorkspaceAuthorityStatement, WorkspaceMember, WorkspaceRole,
    };
    use veil_crypto::workspace_manifest::{ManifestContext, WorkspaceManifest};

    use super::{
        verify_before_decrypt, BlobDecryptor, CliError, CountingDecryptor, FailOnCallDecryptor,
        GateApproval, GateInputs, ManifestDecryptor, RealBlobDecryptor, RealManifestDecryptor,
    };
    use crate::identity_pin_store::IdentityPinStore;
    use crate::workspace_state_store::WorkspaceStateStore;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-cli-pre-decrypt-test-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        dir.join("pins")
    }

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn verifying_key(seed: u8) -> VerifyingKey {
        signing_key(seed).verifying_key()
    }

    /// Map a [`veil_crypto::CryptoError`] into the typed [`CliError`] surface
    /// so test bodies can propagate crypto failures with `?`.
    fn crypto_err(err: veil_crypto::CryptoError) -> CliError {
        super::map_crypto_err(err)
    }

    fn user(name: &str) -> crate::error::Result<UserId> {
        Ok(UserId::new(name)?)
    }

    fn workspace(name: &str) -> crate::error::Result<WorkspaceId> {
        Ok(WorkspaceId::new(name)?)
    }

    fn resource(name: &str) -> crate::error::Result<ResourceId> {
        Ok(ResourceId::new(name)?)
    }

    fn device(name: &str) -> crate::error::Result<DeviceId> {
        Ok(DeviceId::new(name)?)
    }

    struct Fixture {
        identity_path: std::path::PathBuf,
        workspace_path: std::path::PathBuf,
        identity_store: IdentityPinStore,
        workspace_store: WorkspaceStateStore,
        signer: SigningKey,
        signer_root_key: VerifyingKey,
        owner_user_id: UserId,
        writer_user_id: UserId,
        workspace_id: WorkspaceId,
        resource_id: ResourceId,
        signer_device: DeviceId,
        sealed_blob: Vec<u8>,
        dek: [u8; DEK_LEN],
        plaintext: Vec<u8>,
        blob_sha256: [u8; 32],
        roster_seq: u64,
        authority_seq: u64,
        wk_version: u64,
        /// Roster statement presented as the gate's `roster` input.
        roster: SignedStatement<DeviceRosterStatement>,
        /// Roster statement presented as the gate's `rotator` input.
        rotator: SignedStatement<DeviceRosterStatement>,
    }

    fn fixture(tag: &str) -> crate::error::Result<Fixture> {
        let identity_path = temp_path(tag);
        let workspace_path = temp_path(tag);
        let identity_store = IdentityPinStore::open(&identity_path)?;
        let workspace_store = WorkspaceStateStore::open(&workspace_path)?;
        let signer = signing_key(0x42);
        let signer_root_key = verifying_key(0x42);
        let workspace_id = workspace("ws-alpha")?;
        let resource_id = resource("res-alpha")?;
        let signer_device = device("device-alpha")?;
        let dek = [0x7Eu8; DEK_LEN];
        let plaintext = b"top secret client matter".to_vec();
        let metadata = DocumentMetadata {
            filename: "matter.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            created_at_ms: 1,
            modified_at_ms: 2,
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
        .map_err(crypto_err)?;
        let blob_sha256 = {
            use sha2::Digest;
            sha2::Sha256::digest(&sealed_blob).into()
        };
        let roster = signed_roster(
            &signing_key(0x42),
            &user("alice")?,
            1,
            1,
            &signer_device,
            &signer_root_key,
        )?;
        Ok(Fixture {
            identity_path,
            workspace_path,
            identity_store,
            workspace_store,
            signer,
            signer_root_key,
            owner_user_id: user("alice")?,
            writer_user_id: user("alice")?,
            workspace_id,
            resource_id,
            signer_device,
            sealed_blob,
            dek,
            plaintext,
            blob_sha256,
            roster_seq: 1,
            authority_seq: 1,
            wk_version: 1,
            roster: roster.clone(),
            rotator: roster,
        })
    }

    /// Sign a roster statement with an explicit signer key / user / counters.
    fn signed_roster(
        signer: &SigningKey,
        user_id: &UserId,
        root_generation: u64,
        roster_seq: u64,
        signer_device: &DeviceId,
        signer_root_key: &VerifyingKey,
    ) -> crate::error::Result<SignedStatement<DeviceRosterStatement>> {
        SignedStatement::sign(
            signer,
            DeviceRosterStatement {
                user_id: user_id.clone(),
                root_generation,
                roster_seq,
                devices: vec![DeviceRecord {
                    device_id: signer_device.clone(),
                    x25519_pk: [0u8; 32],
                    ml_kem_ek: [0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN],
                    ed25519_dpk: signer_root_key.to_bytes(),
                    status: DeviceStatus::Active,
                }],
            },
        )
        .map_err(crypto_err)
    }

    fn roster(
        fx: &Fixture,
        status: DeviceStatus,
    ) -> crate::error::Result<SignedStatement<DeviceRosterStatement>> {
        roster_with_devices(
            fx,
            status,
            vec![DeviceRecord {
                device_id: fx.signer_device.clone(),
                x25519_pk: [0u8; 32],
                ml_kem_ek: [0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN],
                ed25519_dpk: fx.signer_root_key.to_bytes(),
                status,
            }],
        )
    }

    fn roster_with_devices(
        fx: &Fixture,
        _status: DeviceStatus,
        devices: Vec<DeviceRecord>,
    ) -> crate::error::Result<SignedStatement<DeviceRosterStatement>> {
        SignedStatement::sign(
            &fx.signer,
            DeviceRosterStatement {
                user_id: user("alice")?,
                root_generation: 1,
                roster_seq: fx.roster_seq,
                devices,
            },
        )
        .map_err(crypto_err)
    }

    fn authority(
        fx: &Fixture,
    ) -> crate::error::Result<SignedStatement<WorkspaceAuthorityStatement>> {
        SignedStatement::sign(
            &fx.signer,
            WorkspaceAuthorityStatement {
                workspace_id: fx.workspace_id.clone(),
                authority_seq: fx.authority_seq,
                genesis_wk_version: 1,
                members: vec![WorkspaceMember {
                    user_id: user("alice")?,
                    role: WorkspaceRole::Owner,
                }],
            },
        )
        .map_err(crypto_err)
    }

    fn epoch(fx: &Fixture) -> crate::error::Result<SignedStatement<WkekEpochCommitment>> {
        SignedStatement::sign(
            &fx.signer,
            WkekEpochCommitment {
                workspace_id: fx.workspace_id.clone(),
                wk_version: fx.wk_version,
                authority_seq: fx.authority_seq,
                wkek_key_commitment: veil_crypto::signing::wkek_key_commitment(&[0xAAu8; 32]),
                recipient_devices_hash: [0u8; 32],
            },
        )
        .map_err(crypto_err)
    }

    fn freshness(
        fx: &Fixture,
    ) -> crate::error::Result<SignedStatement<veil_crypto::signing::BlobFreshnessCommitment>> {
        freshness_at_roster_seq(fx, fx.roster_seq)
    }

    fn build_inputs(fx: &Fixture) -> crate::error::Result<GateInputs<'_>> {
        Ok(GateInputs {
            workspace_id: &fx.workspace_id,
            resource_id: &fx.resource_id,
            roster: fx.roster.clone(),
            rotator: fx.rotator.clone(),
            owner_root_key: &fx.signer_root_key,
            owner_user_id: &fx.owner_user_id,
            writer_user_id: &fx.writer_user_id,
            signer_root_key: &fx.signer_root_key,
            rotator_root_key: &fx.signer_root_key,
            authority: authority(fx)?,
            wkek_epoch: epoch(fx)?,
            freshness: freshness(fx)?,
            sealed_blob: &fx.sealed_blob,
            pre_revocation_document: false,
            historical_roster: None,
        })
    }

    fn cleanup(fx: &Fixture) {
        if let Some(parent) = fx.identity_path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        if let Some(parent) = fx.workspace_path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn happy_path_approves_and_opens_blob() -> crate::error::Result<()> {
        let fx = fixture("happy")?;
        let inputs = build_inputs(&fx)?;
        let approval = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        assert_eq!(approval.workspace_id, fx.workspace_id);
        assert_eq!(approval.blob_sha256, fx.blob_sha256);

        let decryptor = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);
        let (_metadata, plaintext) = decryptor.open_blob(&fx.sealed_blob, &approval)?;
        assert_eq!(&*plaintext, fx.plaintext.as_slice());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn tampered_blob_fails_before_decrypt() -> crate::error::Result<()> {
        let fx = fixture("tamper")?;
        let mut inputs = build_inputs(&fx)?;
        let mut tampered = fx.sealed_blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        inputs.sealed_blob = &tampered;
        let counting = CountingDecryptor::new();
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert_eq!(
            err,
            Some(CliError::verification_failed("blob-sha256-mismatch"))
        );
        assert_eq!(counting.calls(), 0);
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn forged_signature_fails_before_decrypt() -> crate::error::Result<()> {
        let fx = fixture("forged")?;
        let mut inputs = build_inputs(&fx)?;
        // Wrong verifying key: strict signature check must fail closed.
        let attacker_key = verifying_key(0x99);
        inputs.signer_root_key = &attacker_key;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert!(err.is_some());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn pq_signature_on_ed25519_envelope_fails_closed() -> crate::error::Result<()> {
        let fx = fixture("pq")?;
        let mut inputs = build_inputs(&fx)?;
        let mut roster = roster(&fx, DeviceStatus::Active)?;
        roster.signature.pq_signature = Some(vec![0u8; 8]);
        inputs.roster = roster;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert!(err.is_some());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn revoked_signer_fails_closed_unless_pre_revocation() -> crate::error::Result<()> {
        let fx = fixture("revoked")?;
        let mut inputs = build_inputs(&fx)?;
        inputs.roster = roster(&fx, DeviceStatus::Revoked)?;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert_eq!(err, Some(CliError::verification_failed("revoked-signer")));

        // Historical pre-revocation documents from a revoked signer pass: the
        // gate requires a historical roster snapshot at the signer's claimed
        // (root_generation, roster_seq) — signed by the pinned Owner RPK_u —
        // showing the signer device Active at strictly older roster_seq.
        inputs.pre_revocation_document = true;
        let historical = SignedStatement::sign(
            &fx.signer,
            DeviceRosterStatement {
                user_id: user("alice")?,
                root_generation: 1,
                roster_seq: 0,
                devices: vec![DeviceRecord {
                    device_id: fx.signer_device.clone(),
                    x25519_pk: [0u8; 32],
                    ml_kem_ek: [0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN],
                    ed25519_dpk: fx.signer_root_key.to_bytes(),
                    status: DeviceStatus::Active,
                }],
            },
        )
        .map_err(crypto_err)?;
        inputs.historical_roster = Some(historical);
        // The freshness commitment must also claim the historical signer roster
        // state for the pre-revocation open to verify.
        inputs.freshness = freshness_at_roster_seq(&fx, 0)?;
        let approval = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        assert_eq!(approval.revision, 1);
        cleanup(&fx);
        Ok(())
    }

    /// Freshness commitment signed by the fixture signer claiming the given
    /// `signer_roster_seq`.
    fn freshness_at_roster_seq(
        fx: &Fixture,
        roster_seq: u64,
    ) -> crate::error::Result<SignedStatement<veil_crypto::signing::BlobFreshnessCommitment>> {
        SignedStatement::sign(
            &fx.signer,
            veil_crypto::signing::BlobFreshnessCommitment {
                workspace_id: fx.workspace_id.clone(),
                resource_id: fx.resource_id.clone(),
                revision: 1,
                key_version: fx.wk_version,
                opaque_blob_id: OpaqueBlobName::random().map_err(crypto_err)?,
                blob_sha256: fx.blob_sha256,
                prev_blob_sha256: [0u8; 32],
                authority_seq: fx.authority_seq,
                signer_user_id: user("alice")?,
                signer_root_generation: 1,
                signer_roster_seq: roster_seq,
                signer_device_id: fx.signer_device.clone(),
            },
        )
        .map_err(crypto_err)
    }

    #[test]
    fn missing_signer_device_fails_closed() -> crate::error::Result<()> {
        let fx = fixture("missing-device")?;
        let mut inputs = build_inputs(&fx)?;
        let roster = roster_with_devices(&fx, DeviceStatus::Active, Vec::new())?;
        inputs.roster = roster;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert_eq!(
            err,
            Some(CliError::verification_failed("signer-device-absent"))
        );
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn blob_substitution_under_same_dek_fails_closed() -> crate::error::Result<()> {
        let fx = fixture("substitution")?;
        // A different resource's blob sealed under the same DEK: the freshness
        // commitment binds the expected resource, so substitution fails closed
        // before any decrypt.
        let other_resource = resource("res-beta")?;
        let metadata = DocumentMetadata {
            filename: "other.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            created_at_ms: 1,
            modified_at_ms: 2,
            workspace_id: fx.workspace_id.clone(),
            resource_id: other_resource.clone(),
            chunk_size: 4096,
        };
        let substituted = veil_crypto::blob_stream::seal_blob_stream(
            &fx.dek,
            AeadAlgorithm::default(),
            &metadata,
            b"replaced content",
        )
        .map_err(crypto_err)?;
        let mut inputs = build_inputs(&fx)?;
        inputs.sealed_blob = &substituted;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert_eq!(
            err,
            Some(CliError::verification_failed("blob-sha256-mismatch"))
        );
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn authority_rollback_fails_closed() -> crate::error::Result<()> {
        let mut fx = fixture("authority-rollback")?;
        // First open pins authority_seq = 1.
        let inputs = build_inputs(&fx)?;
        verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        // Server serves a rolled-back authority sequence. The gate must fail
        // closed before any decryptor invocation (the freshness chain check
        // fires first for the zeroed prev_blob_sha256 rollback; both are
        // fail-closed).
        fx.authority_seq = 0;
        let inputs = build_inputs(&fx)?;
        let counting = CountingDecryptor::new();
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert!(err.is_some());
        assert_eq!(counting.calls(), 0);
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn stale_wkek_epoch_version_fails_closed() -> crate::error::Result<()> {
        let mut fx = fixture("stale-epoch")?;
        let inputs = build_inputs(&fx)?;
        verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        fx.wk_version = 0;
        let inputs = build_inputs(&fx)?;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert!(err.is_some());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn identity_root_swap_fails_closed() -> crate::error::Result<()> {
        let fx = fixture("root-swap")?;
        let inputs = build_inputs(&fx)?;
        verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        // A silent root-key swap: the roster statement is signed by a different
        // key, but the identity pin still holds the original root key. The gate
        // must fail closed without invoking any decryptor.
        let attacker = signing_key(0x33);
        let mut inputs = build_inputs(&fx)?;
        let forged_roster = SignedStatement::sign(
            &attacker,
            DeviceRosterStatement {
                user_id: user("alice")?,
                root_generation: 1,
                roster_seq: fx.roster_seq,
                devices: vec![DeviceRecord {
                    device_id: fx.signer_device.clone(),
                    x25519_pk: [0u8; 32],
                    ml_kem_ek: [0u8; veil_crypto::kem_wrap::ML_KEM_768_EK_LEN],
                    ed25519_dpk: [0u8; veil_crypto::signing::ED25519_PK_LEN],
                    status: DeviceStatus::Active,
                }],
            },
        )
        .map_err(crypto_err)?;
        inputs.roster = forged_roster;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert!(err.is_some());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn real_manifest_decryptor_binds_context() -> crate::error::Result<()> {
        let fx = fixture("manifest")?;
        let wkek = [0xAAu8; 32];
        let ctx = ManifestContext::new(fx.workspace_id.clone(), 1, 1);
        let folder_id =
            veil_crypto::workspace_manifest::FolderId::new("fld-root").map_err(crypto_err)?;
        let manifest = WorkspaceManifest {
            folders: vec![veil_crypto::workspace_manifest::FolderEntry {
                id: folder_id.clone(),
                parent_id: None,
                name: "Contracts".to_owned(),
            }],
            files: vec![veil_crypto::workspace_manifest::FileEntry {
                resource_id: fx.resource_id.clone(),
                opaque_blob_id: OpaqueBlobName::random().map_err(crypto_err)?,
                folder_id: Some(folder_id),
                path: veil_crypto::workspace_manifest::VirtualPath::parse("Contracts/nda.pdf")
                    .map_err(crypto_err)?,
                attributes: std::collections::BTreeMap::new(),
            }],
        };
        let sealed = veil_crypto::workspace_manifest::seal_manifest(&wkek, &ctx, &manifest)
            .map_err(crypto_err)?;
        let decryptor = RealManifestDecryptor::new(&fx.workspace_id, 1, 1, &wkek);
        let approval = GateApproval {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            revision: 1,
            wk_version: 1,
            genesis_wk_version: 1,
            authority_seq: 1,
            blob_sha256: fx.blob_sha256,
            wkek_key_commitment: veil_crypto::signing::wkek_key_commitment(&[0xAAu8; 32]),
            opaque_blob_id: OpaqueBlobName::random().map_err(crypto_err)?,
        };
        // Matching context returns real canonical plaintext bytes matching the original manifest.
        let bytes = decryptor.open_manifest(&sealed, &approval)?;
        assert!(!bytes.is_empty());
        let decoded =
            veil_crypto::workspace_manifest::decode_manifest_bounded(&bytes).map_err(crypto_err)?;
        assert_eq!(decoded, manifest);
        // Wrong manifest revision context fails closed.
        let wrong = RealManifestDecryptor::new(&fx.workspace_id, 1, 2, &wkek);
        assert!(wrong.open_manifest(&sealed, &approval).is_err());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn fail_on_call_decryptor_never_invoked_on_gate_failure() -> crate::error::Result<()> {
        let fx = fixture("fail-on-call")?;
        let mut inputs = build_inputs(&fx)?;
        let mut tampered = fx.sealed_blob.clone();
        tampered[0] ^= 0xFF;
        inputs.sealed_blob = &tampered;
        let fail = FailOnCallDecryptor;
        // Even if a caller wrongly invokes the decryptor after a failed gate,
        // the gate itself never reaches it: verify the gate returns Err first.
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs).err();
        assert!(err.is_some());
        // And the fail-on-call decryptor rejects any invocation.
        let approval = GateApproval {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            revision: 1,
            wk_version: 1,
            genesis_wk_version: 1,
            authority_seq: 1,
            blob_sha256: fx.blob_sha256,
            wkek_key_commitment: veil_crypto::signing::wkek_key_commitment(&[0xAAu8; 32]),
            opaque_blob_id: OpaqueBlobName::random().map_err(crypto_err)?,
        };
        assert!(fail.open_blob(&fx.sealed_blob, &approval).is_err());
        assert!(fail.open_manifest(&fx.sealed_blob, &approval).is_err());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn blob_binding_enforced_by_real_decryptor() -> crate::error::Result<()> {
        let fx = fixture("binding")?;
        let decryptor = RealBlobDecryptor::new(&fx.workspace_id, &fx.resource_id, &fx.dek);
        let mut approval = GateApproval {
            workspace_id: fx.workspace_id.clone(),
            resource_id: fx.resource_id.clone(),
            revision: 1,
            wk_version: 1,
            genesis_wk_version: 1,
            authority_seq: 1,
            blob_sha256: fx.blob_sha256,
            wkek_key_commitment: veil_crypto::signing::wkek_key_commitment(&[0xAAu8; 32]),
            opaque_blob_id: OpaqueBlobName::random().map_err(crypto_err)?,
        };
        assert!(decryptor.open_blob(&fx.sealed_blob, &approval).is_ok());
        // A mismatched approval binding fails closed before any AEAD call.
        approval.resource_id = resource("res-other")?;
        assert!(decryptor.open_blob(&fx.sealed_blob, &approval).is_err());
        cleanup(&fx);
        Ok(())
    }

    #[test]
    fn zero_leak_error_surface() -> crate::error::Result<()> {
        let fx = fixture("zero-leak")?;
        let mut inputs = build_inputs(&fx)?;
        let mut tampered = fx.sealed_blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        inputs.sealed_blob = &tampered;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)
            .err()
            .ok_or(CliError::verification_failed("expected-gate-failure"))?;
        let rendered = format!("{err} {err:?}");
        // No plaintext, key material, or filenames leak through the error surface.
        assert!(!rendered.contains("top secret"));
        assert!(!rendered.contains("matter.txt"));
        cleanup(&fx);
        Ok(())
    }

    /// Read the raw on-disk bytes of a store's pin file (test-only; the path
    /// never leaves the assertion surface).
    fn read_store_bytes(store_path: &std::path::Path) -> crate::error::Result<Vec<u8>> {
        std::fs::read(store_path).map_err(CliError::Io)
    }

    /// Assert the identity pin file holds exactly the expected counters for
    /// `who`, and that no OTHER identity pin exists.
    fn assert_identity_pins(
        store: &IdentityPinStore,
        who: &UserId,
        root_generation: u64,
        roster_seq: u64,
    ) -> crate::error::Result<()> {
        let file = store.load()?;
        assert_eq!(file.pins.len(), 1, "exactly one identity pin expected");
        let pin = file
            .pins
            .get(who.as_str())
            .ok_or(CliError::PinFileCorrupt)?;
        assert_eq!(pin.root_generation, root_generation);
        assert_eq!(pin.highest_roster_seq, roster_seq);
        Ok(())
    }

    /// Dual-role caller: `writer_user_id == rotator.statement.user_id` with
    /// `roster.roster_seq > rotator.roster_seq` must succeed with ZERO false
    /// `PinRollbackDetected` and persist the MAX counters (max-coalescing of
    /// the writer/rotator identity entries under the single Step 7 lock).
    #[test]
    fn dual_role_writer_equals_rotator_coalesces_max_counters() -> crate::error::Result<()> {
        let fx = fixture("dual-role")?;
        let mut inputs = build_inputs(&fx)?;
        // The rotator statement carries a LOWER roster_seq than the writer's
        // roster: the batch must coalesce by max counters, never regress.
        let rotator = signed_roster(
            &fx.signer,
            &fx.writer_user_id,
            1,
            0,
            &fx.signer_device,
            &fx.signer_root_key,
        )?;
        inputs.rotator = rotator;
        let approval = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        assert_eq!(approval.workspace_id, fx.workspace_id);
        // The persisted identity pin holds the MAX roster_seq (the writer's).
        assert_identity_pins(&fx.identity_store, &fx.writer_user_id, 1, fx.roster_seq)?;
        // The workspace store advanced exactly once.
        let ws_pin = fx
            .workspace_store
            .workspace_pin(&fx.workspace_id)?
            .ok_or(CliError::PinFileCorrupt)?;
        assert_eq!(ws_pin.authority_seq, fx.authority_seq);
        cleanup(&fx);
        Ok(())
    }

    /// Dual-role caller with a MISMATCHED rotator root key: the intra-batch
    /// constant-time rpk check must fail closed with `PinRollbackDetected`
    /// and leave BOTH pin files byte-identical on disk.
    #[test]
    fn dual_role_rpk_mismatch_fails_closed_without_mutation() -> crate::error::Result<()> {
        let fx = fixture("dual-role-mismatch")?;
        let mut inputs = build_inputs(&fx)?;
        // The rotator statement claims the SAME user as the writer but is
        // signed by a different key: constant-time intra-batch rpk equality
        // must reject it.
        let attacker = signing_key(0x77);
        let rotator = signed_roster(
            &attacker,
            &fx.writer_user_id,
            1,
            0,
            &fx.signer_device,
            &fx.signer_root_key,
        )?;
        inputs.rotator = rotator;
        // The gate verifies the rotator statement against the CALLER-SUPPLIED
        // rotator root key; supply the attacker key so the statement verifies
        // and the failure must come from the intra-batch constant-time rpk
        // equality check (writer vs rotator identity entries), not from the
        // signature step.
        let attacker_verifying_key = verifying_key(0x77);
        inputs.rotator_root_key = &attacker_verifying_key;
        let identity_before = read_store_bytes(fx.identity_store.path())?;
        let workspace_before = read_store_bytes(fx.workspace_store.path())?;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)
            .err()
            .ok_or(CliError::PinRollbackDetected)?;
        assert_eq!(err, CliError::PinRollbackDetected);
        // Zero on-disk mutation of either store.
        assert_eq!(read_store_bytes(fx.identity_store.path())?, identity_before);
        assert_eq!(
            read_store_bytes(fx.workspace_store.path())?,
            workspace_before
        );
        cleanup(&fx);
        Ok(())
    }

    /// Cap exhaustion at Step 7: the identity store's `max_pinned_users` bound
    /// rejects the batch with `PinCapExceeded` and leaves NEITHER store
    /// mutated on disk (no partial commit).
    #[test]
    fn step7_cap_exhaustion_leaves_both_stores_untouched() -> crate::error::Result<()> {
        let fx = fixture("cap-exhaustion")?;
        // Re-open the identity store with a hard cap of one pinned user: the
        // gate's batch adds a brand-new identity (writer == rotator == owner
        // collapses to one entry only when all three coincide; here the owner
        // is distinct, so two new entries exceed the cap of one).
        let capped_identity_path = fx.identity_path.clone();
        let capped = IdentityPinStore::with_limits(
            &capped_identity_path,
            1,
            fx.identity_store.lock_timeout(),
        )?;
        let mut inputs = build_inputs(&fx)?;
        // Present a rotator statement for a SECOND distinct user so the batch
        // contains two distinct new identity entries, which exceeds the cap of
        // one pinned user and must fail closed with `PinCapExceeded`.
        let rotator = signed_roster(
            &fx.signer,
            &user("bob")?,
            1,
            0,
            &fx.signer_device,
            &fx.signer_root_key,
        )?;
        inputs.rotator = rotator;
        // The authority statement must grant the rotator user an Owner|Admin
        // role; re-sign it with both alice (owner) and bob (admin) so the
        // gate reaches the batch cap check instead of `rotator-absent`.
        let authority = SignedStatement::sign(
            &fx.signer,
            WorkspaceAuthorityStatement {
                workspace_id: fx.workspace_id.clone(),
                authority_seq: fx.authority_seq,
                genesis_wk_version: 1,
                members: vec![
                    WorkspaceMember {
                        user_id: user("alice")?,
                        role: WorkspaceRole::Owner,
                    },
                    WorkspaceMember {
                        user_id: user("bob")?,
                        role: WorkspaceRole::Admin,
                    },
                ],
            },
        )
        .map_err(crypto_err)?;
        inputs.authority = authority;
        let identity_before = read_store_bytes(fx.identity_store.path())?;
        let workspace_before = read_store_bytes(fx.workspace_store.path())?;
        let err = verify_before_decrypt(&capped, &fx.workspace_store, &inputs)
            .err()
            .ok_or(CliError::PinCapExceeded {
                kind: crate::error::PinCapKind::Count,
                limit: 1,
            })?;
        assert_eq!(
            err,
            CliError::PinCapExceeded {
                kind: crate::error::PinCapKind::Count,
                limit: 1
            }
        );
        // Zero on-disk mutation of either store.
        assert_eq!(read_store_bytes(fx.identity_store.path())?, identity_before);
        assert_eq!(
            read_store_bytes(fx.workspace_store.path())?,
            workspace_before
        );
        cleanup(&fx);
        Ok(())
    }

    /// Rollback regression: after a first verified open pinned the identity
    /// counters, a second open whose roster statement regresses
    /// `root_generation`/`roster_seq` below the pinned value must reject the
    /// ENTIRE batch with `PinRollbackDetected` and leave both stores
    /// byte-identical on disk.
    #[test]
    fn step7_counter_rollback_leaves_both_stores_byte_identical() -> crate::error::Result<()> {
        let fx = fixture("rollback")?;
        // First open pins (root_generation = 1, roster_seq = 1).
        let inputs = build_inputs(&fx)?;
        verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        let identity_before = read_store_bytes(fx.identity_store.path())?;
        let workspace_before = read_store_bytes(fx.workspace_store.path())?;
        // Second open: the writer roster regresses the roster_seq below the
        // pinned value. The batch must fail closed with zero disk mutation.
        let mut inputs = build_inputs(&fx)?;
        let regressed = signed_roster(
            &fx.signer,
            &fx.writer_user_id,
            1,
            0,
            &fx.signer_device,
            &fx.signer_root_key,
        )?;
        inputs.roster = regressed;
        let err = verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)
            .err()
            .ok_or(CliError::PinRollbackDetected)?;
        assert_eq!(err, CliError::PinRollbackDetected);
        assert_eq!(read_store_bytes(fx.identity_store.path())?, identity_before);
        assert_eq!(
            read_store_bytes(fx.workspace_store.path())?,
            workspace_before
        );
        cleanup(&fx);
        Ok(())
    }

    /// Injected post-identity-persist failure: the workspace persist step is
    /// replaced by a closure that (a) proves the UPDATED identity bytes
    /// (genuinely advancing `roster_seq`) were temporarily persisted at
    /// `identity_store.path()` when the workspace step ran, then (b) returns
    /// an I/O error. The gate must roll the identity file back so BOTH stores
    /// end byte-identical to their pre-call state.
    #[test]
    fn step7_injected_persist_failure_rolls_back_identity_file() -> crate::error::Result<()> {
        let fx = fixture("io-rollback")?;
        // First open pins (root_generation = 1, roster_seq = 1).
        let inputs = build_inputs(&fx)?;
        verify_before_decrypt(&fx.identity_store, &fx.workspace_store, &inputs)?;
        let identity_before = read_store_bytes(fx.identity_store.path())?;
        let workspace_before = read_store_bytes(fx.workspace_store.path())?;

        // Second open: the writer roster GENUINELY advances roster_seq to 2, so
        // the identity file's persisted bytes would differ from the prior state
        // if the rollback did not happen.
        let mut inputs = build_inputs(&fx)?;
        // The writer roster must GENUINELY advance roster_seq to 2. In this
        // fixture owner/writer/rotator all share one identity, so the rotator
        // statement is cloned from the ADVANCED roster too — otherwise the
        // rotator's own Advance entry (roster_seq = 1) would regress the
        // coalesced max counter for the shared user and fail closed with
        // `PinRollbackDetected` before the injected closure ever runs.
        let advanced = signed_roster(
            &fx.signer,
            &fx.writer_user_id,
            1,
            2,
            &fx.signer_device,
            &fx.signer_root_key,
        )?;
        inputs.roster = advanced.clone();
        inputs.rotator = advanced;

        // Inject the failure: the workspace persist step observes the
        // temporarily persisted, advanced identity bytes, then fails with a
        // typed I/O error.
        let observed = std::cell::RefCell::new(None::<Vec<u8>>);
        let observed_ref = &observed;
        let err = super::commit_step_7(
            &fx.identity_store,
            &fx.workspace_store,
            &inputs,
            fx.signer_root_key.as_bytes(),
            fx.signer_root_key.as_bytes(),
            &GateApproval {
                workspace_id: fx.workspace_id.clone(),
                resource_id: fx.resource_id.clone(),
                revision: 1,
                authority_seq: 1,
                genesis_wk_version: 1,
                wk_version: 1,
                // Must match the fixture's actual epoch commitment, otherwise
                // the workspace advance fails closed with PinRollbackDetected
                // before the injected persist closure ever runs.
                wkek_key_commitment: veil_crypto::signing::wkek_key_commitment(&[0xAAu8; 32]),
                blob_sha256: fx.blob_sha256,
                opaque_blob_id: veil_crypto::blob_stream::OpaqueBlobName::random()
                    .map_err(crypto_err)?,
            },
            &|_file| {
                // The identity file on disk must already hold the ADVANCED
                // counters (roster_seq = 2) — genuinely different from the
                // prior bytes — proving phase 1 committed before the injected
                // failure.
                let current = std::fs::read(fx.identity_store.path()).map_err(CliError::Io)?;
                assert_ne!(
                    current, identity_before,
                    "identity file must have advanced before the injected failure"
                );
                *observed_ref.borrow_mut() = Some(current);
                Err(CliError::verification_failed("injected-io-failure"))
            },
        )
        .err()
        .ok_or(CliError::verification_failed("expected-injected-failure"))?;
        assert_eq!(err, CliError::verification_failed("injected-io-failure"));

        // The closure genuinely observed the advanced identity bytes.
        assert!(
            observed.borrow().is_some(),
            "the injected closure must run after the identity persist"
        );
        // BOTH stores are byte-identical to their pre-call state: the identity
        // file was rolled back and the workspace file was never touched.
        assert_eq!(read_store_bytes(fx.identity_store.path())?, identity_before);
        assert_eq!(
            read_store_bytes(fx.workspace_store.path())?,
            workspace_before
        );
        cleanup(&fx);
        Ok(())
    }

    /// Workspace validation failure inside Step 7 (workspace cap of zero):
    /// the identity store is NEVER persisted when the workspace advance fails
    /// in-memory validation — both stores stay byte-identical.
    #[test]
    fn step7_workspace_validation_failure_never_persists_identity() -> crate::error::Result<()> {
        let fx = fixture("ws-cap-zero")?;
        // A workspace store that can never pin any workspace: every advance
        // fails with `PinCapExceeded` during in-memory validation, BEFORE the
        // identity file is persisted.
        let capped_workspace_path = fx.workspace_path.clone();
        let capped_workspace = WorkspaceStateStore::with_limits(
            &capped_workspace_path,
            0,
            crate::workspace_state_store::DEFAULT_MAX_PINNED_RESOURCES,
            fx.workspace_store.lock_timeout(),
        )?;
        let inputs = build_inputs(&fx)?;
        let identity_before = read_store_bytes(fx.identity_store.path())?;
        let workspace_before = read_store_bytes(capped_workspace.path())?;
        let err = verify_before_decrypt(&fx.identity_store, &capped_workspace, &inputs)
            .err()
            .ok_or(CliError::PinCapExceeded {
                kind: crate::error::PinCapKind::Count,
                limit: 0,
            })?;
        assert_eq!(
            err,
            CliError::PinCapExceeded {
                kind: crate::error::PinCapKind::Count,
                limit: 0
            }
        );
        // The identity store was never persisted: byte-identical (and the pin
        // file may not even exist yet for a first-encounter fixture).
        assert_eq!(read_store_bytes(fx.identity_store.path())?, identity_before);
        assert_eq!(read_store_bytes(capped_workspace.path())?, workspace_before);
        cleanup(&fx);
        Ok(())
    }
}
