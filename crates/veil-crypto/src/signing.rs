//! Canonical big-endian length-prefixed signed statement transcripts and
//! strict Ed25519 verification (`docs/architecture/02-cryptography-and-key-lifecycle.md` §5).
//!
//! Covers the four client-verifiable statements:
//! - [`DeviceRosterStatement`] (signed by user `RSK_u`)
//! - [`WorkspaceAuthorityStatement`] (signed by Owner `RSK_u`)
//! - [`WkekEpochCommitment`] (signed by rotating Owner/Admin `DSK_d`)
//! - [`BlobFreshnessCommitment`] (signed by writer `DSK_d`)
//!
//! Invariants:
//! - Bijective, deterministic big-endian length-prefixed binary transcripts with
//!   unique domain-separated tags, exact canonical tag ordering, zero trailing bytes.
//! - Verification calls `ed25519_dalek::VerifyingKey::verify_strict` (rejecting
//!   small-order `R` and malleable `S >= L` signatures).
//! - Decoders AND verifiers reject `pq_signature.is_some()` whenever
//!   `signature_algorithm == SignatureAlgorithm::Ed25519`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use veil_core::{DeviceId, ResourceId, UserId, WorkspaceId, MAX_ID_LEN};

use crate::blob_stream::OpaqueBlobName;
use crate::error::{CryptoError, Result};
use crate::kem_wrap::{ML_KEM_768_EK_LEN, X25519_KEY_LEN};

/// Domain tag for `DeviceRosterStatement` transcripts.
const DOMAIN_DEVICE_ROSTER: &[u8] = b"VEIL-SIG-DEVICE-ROSTER-V1";
/// Domain tag for `WorkspaceAuthorityStatement` transcripts.
const DOMAIN_WORKSPACE_AUTHORITY: &[u8] = b"VEIL-SIG-WORKSPACE-AUTHORITY-V1";
/// Domain tag for `WkekEpochCommitment` transcripts.
const DOMAIN_WKEK_EPOCH: &[u8] = b"VEIL-SIG-WKEK-EPOCH-V1";
/// Domain tag for `BlobFreshnessCommitment` transcripts.
const DOMAIN_BLOB_FRESHNESS: &[u8] = b"VEIL-SIG-BLOB-FRESHNESS-V1";
/// Domain tag for 32-character Crockford Base32 SAS pairing digests.
const DOMAIN_SAS: &[u8] = b"VEIL-SAS-DEVICE-PAIRING-V1";
/// Domain tag for `WKEK` commitment hashes.
const DOMAIN_WKEK_COMMITMENT: &[u8] = b"VEIL-WKEK-COMMITMENT-V1";

/// Hard cap on devices per roster statement.
pub const MAX_ROSTER_DEVICES: usize = 1_024;
/// Hard cap on members per workspace authority statement.
pub const MAX_AUTHORITY_MEMBERS: usize = 10_000;
/// Hard cap on a reserved future PQ signature payload.
pub const MAX_PQ_SIGNATURE_LEN: usize = 8_192;
/// Ed25519 signature byte length.
pub const ED25519_SIG_LEN: usize = 64;
/// Ed25519 public key byte length.
pub const ED25519_PK_LEN: usize = 32;
/// SHA-256 hash byte length.
pub const SHA256_LEN: usize = 32;

/// Crockford Base32 alphabet (excludes I, L, O, U).
const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Algorithm-agile signature algorithm identifier.
///
/// **Separation requirement:** each algorithm tag MUST bind exactly one
/// signature scheme, and a signature produced under one tag MUST NEVER be
/// accepted under another. When `Ed25519MlDsa65` (tag 2) is implemented, its
/// verifier must require `pq_signature.is_some()` (the inverse of the
/// `Ed25519` rule enforced by [`SignatureEnvelope::validate`] and
/// [`SignatureEnvelope::decode_from`]) and must verify the ML-DSA-65 leg
/// against the PQ slot — cross-tag substitution must fail closed with
/// [`CryptoError::UnexpectedPqSignature`] or a malformed-statement error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    /// Classical strict Ed25519 (`pq_signature` MUST be `None`).
    Ed25519 = 1,
    /// Reserved hybrid Ed25519 + ML-DSA-65 identifier (`pq_signature` MUST be
    /// `Some` once implemented; see the separation requirement above).
    Ed25519MlDsa65 = 2,
}

impl SignatureAlgorithm {
    fn from_wire(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Ed25519),
            2 => Ok(Self::Ed25519MlDsa65),
            _ => Err(CryptoError::MalformedStatement(
                "unknown signature algorithm",
            )),
        }
    }

    fn to_wire(self) -> u8 {
        self as u8
    }
}

/// Wire signature envelope carrying algorithm tag, Ed25519 signature, and
/// optional future PQ signature slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEnvelope {
    /// Signature algorithm tag.
    pub signature_algorithm: SignatureAlgorithm,
    /// Ed25519 signature bytes.
    pub ed25519_signature: [u8; ED25519_SIG_LEN],
    /// Optional PQ signature bytes (MUST be `None` when algorithm is `Ed25519`).
    pub pq_signature: Option<Vec<u8>>,
}

impl SignatureEnvelope {
    /// Validate invariants (rejects `pq_signature.is_some()` for `Ed25519`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::UnexpectedPqSignature`] or [`CryptoError::CapExceeded`].
    pub fn validate(&self) -> Result<()> {
        if self.signature_algorithm == SignatureAlgorithm::Ed25519 && self.pq_signature.is_some() {
            return Err(CryptoError::UnexpectedPqSignature);
        }
        if let Some(pq) = &self.pq_signature {
            if pq.len() > MAX_PQ_SIGNATURE_LEN {
                return Err(CryptoError::CapExceeded("pq_signature length"));
            }
        }
        Ok(())
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        self.validate()?;
        out.push(self.signature_algorithm.to_wire());
        out.extend_from_slice(&self.ed25519_signature);
        match &self.pq_signature {
            None => out.push(0),
            Some(pq) => {
                out.push(1);
                write_bytes(out, pq)?;
            }
        }
        Ok(())
    }

    fn decode_from(cursor: &mut &[u8]) -> Result<Self> {
        let alg = SignatureAlgorithm::from_wire(read_u8(cursor)?)?;
        let ed25519_signature = read_arr::<ED25519_SIG_LEN>(cursor)?;
        let pq_flag = read_u8(cursor)?;
        let pq_signature = match pq_flag {
            0 => None,
            1 => {
                // Reject the forbidden PQ slot for classical Ed25519 BEFORE
                // reading the bounded blob, so even an oversized declared
                // length fails closed with `UnexpectedPqSignature` (never a
                // length/cap error).
                if alg == SignatureAlgorithm::Ed25519 {
                    return Err(CryptoError::UnexpectedPqSignature);
                }
                let pq = read_bytes_bounded(cursor, MAX_PQ_SIGNATURE_LEN, "pq_signature")?;
                Some(pq.to_vec())
            }
            _ => return Err(CryptoError::MalformedStatement("invalid pq_signature flag")),
        };
        let env = Self {
            signature_algorithm: alg,
            ed25519_signature,
            pq_signature,
        };
        env.validate()?;
        Ok(env)
    }
}

/// Active or revoked status of a device inside a [`DeviceRosterStatement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Device is currently authorized.
    Active = 1,
    /// Device has been revoked.
    Revoked = 2,
}

impl DeviceStatus {
    fn from_wire(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Active),
            2 => Ok(Self::Revoked),
            _ => Err(CryptoError::MalformedStatement("unknown device status")),
        }
    }
}

/// Device record inside a [`DeviceRosterStatement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Device identifier.
    pub device_id: DeviceId,
    /// X25519 public key.
    pub x25519_pk: [u8; X25519_KEY_LEN],
    /// ML-KEM-768 encapsulation key.
    pub ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
    /// Ed25519 device signing public key (`DPK_d`).
    pub ed25519_dpk: [u8; ED25519_PK_LEN],
    /// Active or revoked status.
    pub status: DeviceStatus,
}

/// User device roster signed by `RSK_u`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRosterStatement {
    /// Owning user identifier.
    pub user_id: UserId,
    /// Monotonic root key generation.
    pub root_generation: u64,
    /// Monotonic roster sequence number.
    pub roster_seq: u64,
    /// Full device list (active and revoked).
    pub devices: Vec<DeviceRecord>,
}

/// Workspace member role inside a [`WorkspaceAuthorityStatement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceRole {
    /// Workspace owner.
    Owner = 1,
    /// Workspace administrator.
    Admin = 2,
    /// Read-write editor.
    Editor = 3,
    /// Read-only viewer.
    Viewer = 4,
}

impl WorkspaceRole {
    fn from_wire(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Owner),
            2 => Ok(Self::Admin),
            3 => Ok(Self::Editor),
            4 => Ok(Self::Viewer),
            _ => Err(CryptoError::MalformedStatement("unknown workspace role")),
        }
    }
}

/// Authorized member entry inside a [`WorkspaceAuthorityStatement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceMember {
    /// Member user identifier.
    pub user_id: UserId,
    /// Assigned role.
    pub role: WorkspaceRole,
}

/// Workspace governance authority statement signed by Owner `RSK_u`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceAuthorityStatement {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Monotonic authority sequence number.
    pub authority_seq: u64,
    /// Immutable genesis workspace key version.
    pub genesis_wk_version: u64,
    /// Authorized members and roles.
    pub members: Vec<WorkspaceMember>,
}

/// Workspace key epoch commitment signed by rotating Owner/Admin `DSK_d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WkekEpochCommitment {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Workspace key epoch version (`WKEK_v`).
    pub wk_version: u64,
    /// Authority sequence number under which this rotation occurred.
    pub authority_seq: u64,
    /// `SHA-256(DOMAIN_WKEK_COMMITMENT || WKEK_v)`.
    pub wkek_key_commitment: [u8; SHA256_LEN],
    /// `SHA-256` hash over the sorted active recipient devices.
    pub recipient_devices_hash: [u8; SHA256_LEN],
}

/// Per-resource blob freshness commitment signed by writer `DSK_d`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobFreshnessCommitment {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Resource identifier.
    pub resource_id: ResourceId,
    /// Monotonic blob revision (`1` for initial write).
    pub revision: u64,
    /// Workspace key version that wraps the document DEK.
    pub key_version: u64,
    /// Canonical blind-storage opaque blob name.
    pub opaque_blob_id: OpaqueBlobName,
    /// SHA-256 digest of the sealed `.vblob` bytes.
    pub blob_sha256: [u8; SHA256_LEN],
    /// Previous revision's blob SHA-256 (`[0; 32]` when `revision == 1`).
    pub prev_blob_sha256: [u8; SHA256_LEN],
    /// Authority sequence active at write time.
    pub authority_seq: u64,
    /// Signer user identifier.
    pub signer_user_id: UserId,
    /// Signer root generation.
    pub signer_root_generation: u64,
    /// Signer roster sequence.
    pub signer_roster_seq: u64,
    /// Signer device identifier.
    pub signer_device_id: DeviceId,
}

/// Trait implemented by every canonically signable Veil statement.
pub trait CanonicalStatement: Sized {
    /// Unique domain-separated transcript tag.
    const DOMAIN_TAG: &'static [u8];

    /// Encode this statement into its deterministic big-endian length-prefixed
    /// canonical transcript bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::CapExceeded`] or [`CryptoError::MalformedStatement`].
    fn encode_canonical_transcript(&self) -> Result<Vec<u8>>;

    /// Decode this statement strictly from canonical transcript bytes,
    /// checking domain tag, ordering, caps, and zero trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::MalformedStatement`] or [`CryptoError::CapExceeded`].
    fn decode_canonical_transcript(bytes: &[u8]) -> Result<Self>;
}

/// A canonically encoded statement paired with its [`SignatureEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStatement<T: CanonicalStatement> {
    /// Decoded statement body.
    pub statement: T,
    /// Attached signature envelope.
    pub signature: SignatureEnvelope,
}

impl<T: CanonicalStatement> SignedStatement<T> {
    /// Sign `statement` using `signing_key` (strict Ed25519 over the canonical
    /// transcript).
    ///
    /// # Errors
    ///
    /// Returns an error if canonical transcript encoding fails.
    pub fn sign(signing_key: &SigningKey, statement: T) -> Result<Self> {
        let transcript = statement.encode_canonical_transcript()?;
        let sig = signing_key.sign(&transcript);
        Ok(Self {
            statement,
            signature: SignatureEnvelope {
                signature_algorithm: SignatureAlgorithm::Ed25519,
                ed25519_signature: sig.to_bytes(),
                pq_signature: None,
            },
        })
    }

    /// Strictly verify the statement signature using
    /// `ed25519_dalek::VerifyingKey::verify_strict`.
    ///
    /// Rejects `pq_signature.is_some()` whenever `signature_algorithm == Ed25519`,
    /// rejects unsupported algorithms, and rejects small-order `R` / malleable
    /// `S >= L` Ed25519 signatures.
    ///
    /// # Errors
    ///
    /// Fails closed on any malformed, unexpected-PQ, unsupported, or invalid signature.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<()> {
        self.signature.validate()?;
        if self.signature.signature_algorithm != SignatureAlgorithm::Ed25519 {
            return Err(CryptoError::UnsupportedAlgorithm);
        }
        let transcript = self.statement.encode_canonical_transcript()?;
        let sig = Signature::from_bytes(&self.signature.ed25519_signature);
        verifying_key
            .verify_strict(&transcript, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// Encode signed statement into wire format:
    /// `[u32_be(transcript_len)][transcript][SignatureEnvelope]`.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding or signature validation fails.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.signature.validate()?;
        let transcript = self.statement.encode_canonical_transcript()?;
        let mut out = Vec::with_capacity(4 + transcript.len() + 1 + ED25519_SIG_LEN + 1);
        write_bytes(&mut out, &transcript)?;
        self.signature.encode_into(&mut out)?;
        Ok(out)
    }

    /// Decode signed statement strictly from wire bytes (zero trailing bytes,
    /// rejects `pq_signature.is_some()` for `Ed25519`).
    ///
    /// # Errors
    ///
    /// Fails closed on bad framing, unexpected PQ payloads, invalid IDs, caps,
    /// or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut cursor = bytes;
        let transcript = read_bytes_bounded(&mut cursor, 4 * 1024 * 1024, "transcript")?;
        let statement = T::decode_canonical_transcript(transcript)?;
        let signature = SignatureEnvelope::decode_from(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(CryptoError::MalformedStatement(
                "trailing bytes after signature envelope",
            ));
        }
        Ok(Self {
            statement,
            signature,
        })
    }
}

/// Compute `SHA-256(DOMAIN_WKEK_COMMITMENT || wkek)`.
#[must_use]
pub fn wkek_key_commitment(wkek: &[u8; 32]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_WKEK_COMMITMENT);
    hasher.update(wkek);
    let digest = hasher.finalize();
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Compute the 32-character Crockford Base32 SAS pairing digest grouped as
/// `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` (first 160 bits of domain-separated
/// SHA-256).
#[must_use]
pub fn sas_pairing_digest(rpk_u: &[u8; ED25519_PK_LEN], device: &DeviceRecord) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_SAS);
    hasher.update(rpk_u);
    hasher.update(device.device_id.as_str().as_bytes());
    hasher.update(device.x25519_pk);
    hasher.update(device.ml_kem_ek);
    hasher.update(device.ed25519_dpk);
    let digest = hasher.finalize();
    // Encode first 20 bytes (160 bits) as 32 5-bit Crockford Base32 symbols.
    let mut chars = String::with_capacity(39);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut emitted = 0usize;
    for &b in &digest.as_slice()[..20] {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = usize::try_from((acc >> bits) & 0x1f).unwrap_or(0);
            if emitted > 0 && emitted % 4 == 0 {
                chars.push('-');
            }
            chars.push(char::from(CROCKFORD_ALPHABET[idx]));
            emitted += 1;
        }
    }
    chars
}

fn write_tag(out: &mut Vec<u8>, tag: &[u8]) -> Result<()> {
    write_bytes(out, tag)
}

fn write_bytes(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len =
        u32::try_from(data.len()).map_err(|_| CryptoError::CapExceeded("transcript field"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn read_u8(cursor: &mut &[u8]) -> Result<u8> {
    if cursor.is_empty() {
        return Err(CryptoError::MalformedStatement("truncated byte"));
    }
    let val = cursor[0];
    *cursor = &cursor[1..];
    Ok(val)
}

fn read_u32(cursor: &mut &[u8]) -> Result<u32> {
    let arr = read_arr::<4>(cursor)?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u64(cursor: &mut &[u8]) -> Result<u64> {
    let arr = read_arr::<8>(cursor)?;
    Ok(u64::from_be_bytes(arr))
}

fn read_arr<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N]> {
    if cursor.len() < N {
        return Err(CryptoError::MalformedStatement("truncated fixed field"));
    }
    let (head, tail) = cursor.split_at(N);
    *cursor = tail;
    head.try_into()
        .map_err(|_| CryptoError::MalformedStatement("fixed field width mismatch"))
}

fn read_bytes_bounded<'a>(
    cursor: &mut &'a [u8],
    max_len: usize,
    field: &'static str,
) -> Result<&'a [u8]> {
    let len = usize::try_from(read_u32(cursor)?).map_err(|_| CryptoError::CapExceeded(field))?;
    if len > max_len {
        return Err(CryptoError::CapExceeded(field));
    }
    if cursor.len() < len {
        return Err(CryptoError::MalformedStatement("truncated variable field"));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_str_bounded(cursor: &mut &[u8], max_len: usize, field: &'static str) -> Result<String> {
    let raw = read_bytes_bounded(cursor, max_len, field)?;
    std::str::from_utf8(raw)
        .map(ToOwned::to_owned)
        .map_err(|_| CryptoError::MalformedStatement("non-UTF-8 string field"))
}

fn expect_tag(cursor: &mut &[u8], expected: &[u8]) -> Result<()> {
    let actual = read_bytes_bounded(cursor, 64, "domain tag")?;
    if actual != expected {
        return Err(CryptoError::MalformedStatement("domain tag mismatch"));
    }
    Ok(())
}

impl CanonicalStatement for DeviceRosterStatement {
    const DOMAIN_TAG: &'static [u8] = DOMAIN_DEVICE_ROSTER;

    fn encode_canonical_transcript(&self) -> Result<Vec<u8>> {
        if self.devices.len() > MAX_ROSTER_DEVICES {
            return Err(CryptoError::CapExceeded("roster device count"));
        }
        let mut out = Vec::new();
        write_tag(&mut out, Self::DOMAIN_TAG)?;
        write_bytes(&mut out, self.user_id.as_str().as_bytes())?;
        write_u64(&mut out, self.root_generation);
        write_u64(&mut out, self.roster_seq);
        let count = u32::try_from(self.devices.len())
            .map_err(|_| CryptoError::CapExceeded("roster device count"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for d in &self.devices {
            write_bytes(&mut out, d.device_id.as_str().as_bytes())?;
            out.extend_from_slice(&d.x25519_pk);
            out.extend_from_slice(&d.ml_kem_ek);
            out.extend_from_slice(&d.ed25519_dpk);
            out.push(d.status as u8);
        }
        Ok(out)
    }

    fn decode_canonical_transcript(bytes: &[u8]) -> Result<Self> {
        let mut cursor = bytes;
        expect_tag(&mut cursor, Self::DOMAIN_TAG)?;
        let user_id = UserId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "user_id")?)?;
        let root_generation = read_u64(&mut cursor)?;
        let roster_seq = read_u64(&mut cursor)?;
        let count = usize::try_from(read_u32(&mut cursor)?)
            .map_err(|_| CryptoError::CapExceeded("roster device count"))?;
        if count > MAX_ROSTER_DEVICES {
            return Err(CryptoError::CapExceeded("roster device count"));
        }
        let min_rec = 4 + X25519_KEY_LEN + ML_KEM_768_EK_LEN + ED25519_PK_LEN + 1;
        if count.saturating_mul(min_rec) > cursor.len() {
            return Err(CryptoError::MalformedStatement(
                "roster device count exceeds remaining bytes",
            ));
        }
        let mut devices = Vec::with_capacity(count);
        for _ in 0..count {
            let device_id =
                DeviceId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "device_id")?)?;
            let x25519_pk = read_arr::<X25519_KEY_LEN>(&mut cursor)?;
            let ml_kem_ek = read_arr::<ML_KEM_768_EK_LEN>(&mut cursor)?;
            let ed25519_dpk = read_arr::<ED25519_PK_LEN>(&mut cursor)?;
            let status = DeviceStatus::from_wire(read_u8(&mut cursor)?)?;
            devices.push(DeviceRecord {
                device_id,
                x25519_pk,
                ml_kem_ek,
                ed25519_dpk,
                status,
            });
        }
        if !cursor.is_empty() {
            return Err(CryptoError::MalformedStatement(
                "trailing bytes in DeviceRosterStatement",
            ));
        }
        Ok(Self {
            user_id,
            root_generation,
            roster_seq,
            devices,
        })
    }
}

impl CanonicalStatement for WorkspaceAuthorityStatement {
    const DOMAIN_TAG: &'static [u8] = DOMAIN_WORKSPACE_AUTHORITY;

    fn encode_canonical_transcript(&self) -> Result<Vec<u8>> {
        if self.members.len() > MAX_AUTHORITY_MEMBERS {
            return Err(CryptoError::CapExceeded("authority member count"));
        }
        let mut out = Vec::new();
        write_tag(&mut out, Self::DOMAIN_TAG)?;
        write_bytes(&mut out, self.workspace_id.as_str().as_bytes())?;
        write_u64(&mut out, self.authority_seq);
        write_u64(&mut out, self.genesis_wk_version);
        let count = u32::try_from(self.members.len())
            .map_err(|_| CryptoError::CapExceeded("authority member count"))?;
        out.extend_from_slice(&count.to_be_bytes());
        for m in &self.members {
            write_bytes(&mut out, m.user_id.as_str().as_bytes())?;
            out.push(m.role as u8);
        }
        Ok(out)
    }

    fn decode_canonical_transcript(bytes: &[u8]) -> Result<Self> {
        let mut cursor = bytes;
        expect_tag(&mut cursor, Self::DOMAIN_TAG)?;
        let workspace_id =
            WorkspaceId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "workspace_id")?)?;
        let authority_seq = read_u64(&mut cursor)?;
        let genesis_wk_version = read_u64(&mut cursor)?;
        let count = usize::try_from(read_u32(&mut cursor)?)
            .map_err(|_| CryptoError::CapExceeded("authority member count"))?;
        if count > MAX_AUTHORITY_MEMBERS {
            return Err(CryptoError::CapExceeded("authority member count"));
        }
        if count.saturating_mul(5) > cursor.len() {
            return Err(CryptoError::MalformedStatement(
                "authority member count exceeds remaining bytes",
            ));
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            let user_id = UserId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "user_id")?)?;
            let role = WorkspaceRole::from_wire(read_u8(&mut cursor)?)?;
            members.push(WorkspaceMember { user_id, role });
        }
        if !cursor.is_empty() {
            return Err(CryptoError::MalformedStatement(
                "trailing bytes in WorkspaceAuthorityStatement",
            ));
        }
        Ok(Self {
            workspace_id,
            authority_seq,
            genesis_wk_version,
            members,
        })
    }
}

impl CanonicalStatement for WkekEpochCommitment {
    const DOMAIN_TAG: &'static [u8] = DOMAIN_WKEK_EPOCH;

    fn encode_canonical_transcript(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        write_tag(&mut out, Self::DOMAIN_TAG)?;
        write_bytes(&mut out, self.workspace_id.as_str().as_bytes())?;
        write_u64(&mut out, self.wk_version);
        write_u64(&mut out, self.authority_seq);
        out.extend_from_slice(&self.wkek_key_commitment);
        out.extend_from_slice(&self.recipient_devices_hash);
        Ok(out)
    }

    fn decode_canonical_transcript(bytes: &[u8]) -> Result<Self> {
        let mut cursor = bytes;
        expect_tag(&mut cursor, Self::DOMAIN_TAG)?;
        let workspace_id =
            WorkspaceId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "workspace_id")?)?;
        let wk_version = read_u64(&mut cursor)?;
        let authority_seq = read_u64(&mut cursor)?;
        let wkek_key_commitment = read_arr::<SHA256_LEN>(&mut cursor)?;
        let recipient_devices_hash = read_arr::<SHA256_LEN>(&mut cursor)?;
        if !cursor.is_empty() {
            return Err(CryptoError::MalformedStatement(
                "trailing bytes in WkekEpochCommitment",
            ));
        }
        Ok(Self {
            workspace_id,
            wk_version,
            authority_seq,
            wkek_key_commitment,
            recipient_devices_hash,
        })
    }
}

impl CanonicalStatement for BlobFreshnessCommitment {
    const DOMAIN_TAG: &'static [u8] = DOMAIN_BLOB_FRESHNESS;

    fn encode_canonical_transcript(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        write_tag(&mut out, Self::DOMAIN_TAG)?;
        write_bytes(&mut out, self.workspace_id.as_str().as_bytes())?;
        write_bytes(&mut out, self.resource_id.as_str().as_bytes())?;
        write_u64(&mut out, self.revision);
        write_u64(&mut out, self.key_version);
        write_bytes(&mut out, self.opaque_blob_id.as_str().as_bytes())?;
        out.extend_from_slice(&self.blob_sha256);
        out.extend_from_slice(&self.prev_blob_sha256);
        write_u64(&mut out, self.authority_seq);
        write_bytes(&mut out, self.signer_user_id.as_str().as_bytes())?;
        write_u64(&mut out, self.signer_root_generation);
        write_u64(&mut out, self.signer_roster_seq);
        write_bytes(&mut out, self.signer_device_id.as_str().as_bytes())?;
        Ok(out)
    }

    fn decode_canonical_transcript(bytes: &[u8]) -> Result<Self> {
        let mut cursor = bytes;
        expect_tag(&mut cursor, Self::DOMAIN_TAG)?;
        let workspace_id =
            WorkspaceId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "workspace_id")?)?;
        let resource_id =
            ResourceId::new(&read_str_bounded(&mut cursor, MAX_ID_LEN, "resource_id")?)?;
        let revision = read_u64(&mut cursor)?;
        let key_version = read_u64(&mut cursor)?;
        let opaque_blob_id = OpaqueBlobName::parse(&read_str_bounded(
            &mut cursor,
            crate::blob_stream::BLOB_NAME_LEN,
            "opaque_blob_id",
        )?)?;
        let blob_sha256 = read_arr::<SHA256_LEN>(&mut cursor)?;
        let prev_blob_sha256 = read_arr::<SHA256_LEN>(&mut cursor)?;
        let authority_seq = read_u64(&mut cursor)?;
        let signer_user_id = UserId::new(&read_str_bounded(
            &mut cursor,
            MAX_ID_LEN,
            "signer_user_id",
        )?)?;
        let signer_root_generation = read_u64(&mut cursor)?;
        let signer_roster_seq = read_u64(&mut cursor)?;
        let signer_device_id = DeviceId::new(&read_str_bounded(
            &mut cursor,
            MAX_ID_LEN,
            "signer_device_id",
        )?)?;
        if !cursor.is_empty() {
            return Err(CryptoError::MalformedStatement(
                "trailing bytes in BlobFreshnessCommitment",
            ));
        }
        Ok(Self {
            workspace_id,
            resource_id,
            revision,
            key_version,
            opaque_blob_id,
            blob_sha256,
            prev_blob_sha256,
            authority_seq,
            signer_user_id,
            signer_root_generation,
            signer_roster_seq,
            signer_device_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sample_roster() -> Result<DeviceRosterStatement> {
        Ok(DeviceRosterStatement {
            user_id: UserId::new("user-alice")?,
            root_generation: 1,
            roster_seq: 4,
            devices: vec![DeviceRecord {
                device_id: DeviceId::new("dev-laptop")?,
                x25519_pk: [0x11; X25519_KEY_LEN],
                ml_kem_ek: [0x22; ML_KEM_768_EK_LEN],
                ed25519_dpk: [0x33; ED25519_PK_LEN],
                status: DeviceStatus::Active,
            }],
        })
    }

    fn sample_authority() -> Result<WorkspaceAuthorityStatement> {
        Ok(WorkspaceAuthorityStatement {
            workspace_id: WorkspaceId::new("ws-1")?,
            authority_seq: 2,
            genesis_wk_version: 1,
            members: vec![WorkspaceMember {
                user_id: UserId::new("user-alice")?,
                role: WorkspaceRole::Owner,
            }],
        })
    }

    fn sample_wkek() -> Result<WkekEpochCommitment> {
        Ok(WkekEpochCommitment {
            workspace_id: WorkspaceId::new("ws-1")?,
            wk_version: 3,
            authority_seq: 2,
            wkek_key_commitment: wkek_key_commitment(&[0xaa; 32]),
            recipient_devices_hash: [0xbb; SHA256_LEN],
        })
    }

    fn sample_freshness() -> Result<BlobFreshnessCommitment> {
        Ok(BlobFreshnessCommitment {
            workspace_id: WorkspaceId::new("ws-1")?,
            resource_id: ResourceId::new("res-1")?,
            revision: 1,
            key_version: 3,
            opaque_blob_id: OpaqueBlobName::random()?,
            blob_sha256: [0xcc; SHA256_LEN],
            prev_blob_sha256: [0x00; SHA256_LEN],
            authority_seq: 2,
            signer_user_id: UserId::new("user-alice")?,
            signer_root_generation: 1,
            signer_roster_seq: 4,
            signer_device_id: DeviceId::new("dev-laptop")?,
        })
    }

    fn assert_statement_round_trip_and_pq_reject<
        T: CanonicalStatement + Clone + PartialEq + std::fmt::Debug,
    >(
        stmt: T,
    ) -> Result<()> {
        let sk = test_signing_key(7);
        let vk = sk.verifying_key();
        let signed = SignedStatement::sign(&sk, stmt)?;
        signed.verify(&vk)?;

        let wire = signed.encode()?;
        let decoded = SignedStatement::<T>::decode(&wire)?;
        assert_eq!(decoded, signed);
        decoded.verify(&vk)?;

        // Single-byte trailing garbage rejected.
        let mut with_trailing = wire.clone();
        with_trailing.push(0x00);
        assert!(SignedStatement::<T>::decode(&with_trailing).is_err());

        // Single-byte signature tamper rejected.
        let mut bad_sig = signed.clone();
        bad_sig.signature.ed25519_signature[0] ^= 0x01;
        assert_eq!(bad_sig.verify(&vk), Err(CryptoError::InvalidSignature));

        // pq_signature.is_some() MUST be rejected in verifier AND decoder when algorithm == Ed25519.
        let mut with_pq = signed.clone();
        with_pq.signature.pq_signature = Some(vec![1, 2, 3, 4]);
        assert_eq!(with_pq.verify(&vk), Err(CryptoError::UnexpectedPqSignature));
        assert_eq!(with_pq.encode(), Err(CryptoError::UnexpectedPqSignature));

        // Craft raw wire bytes with pq_flag = 1 and Ed25519 algorithm tag.
        let mut crafted = wire[..wire.len() - 1].to_vec();
        crafted.push(1);
        crafted.extend_from_slice(&4u32.to_be_bytes());
        crafted.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(
            SignedStatement::<T>::decode(&crafted),
            Err(CryptoError::UnexpectedPqSignature)
        );
        Ok(())
    }

    #[test]
    fn all_four_statements_round_trip_and_reject_pq_slot() -> Result<()> {
        assert_statement_round_trip_and_pq_reject(sample_roster()?)?;
        assert_statement_round_trip_and_pq_reject(sample_authority()?)?;
        assert_statement_round_trip_and_pq_reject(sample_wkek()?)?;
        assert_statement_round_trip_and_pq_reject(sample_freshness()?)?;
        Ok(())
    }

    #[test]
    fn rejects_oversized_forbidden_pq_slot_with_unexpected_pq_signature() -> Result<()> {
        // Craft a raw envelope: Ed25519 alg tag, pq_flag = 1, and a declared
        // PQ length that exceeds `MAX_PQ_SIGNATURE_LEN`. The decoder MUST
        // return `UnexpectedPqSignature` (not a length/cap error) because the
        // algorithm/PQ-slot check happens before bounded reading.
        let mut crafted = Vec::new();
        crafted.push(SignatureAlgorithm::Ed25519.to_wire());
        crafted.extend_from_slice(&[0u8; ED25519_SIG_LEN]);
        crafted.push(1); // pq_flag = 1
        let oversized_len = MAX_PQ_SIGNATURE_LEN + 1;
        crafted.extend_from_slice(&(oversized_len as u32).to_be_bytes());
        crafted.extend_from_slice(&[0u8; 64]);
        let mut cursor = crafted.as_slice();
        assert_eq!(
            SignatureEnvelope::decode_from(&mut cursor),
            Err(CryptoError::UnexpectedPqSignature)
        );
        Ok(())
    }

    #[test]
    fn rejects_malleable_and_small_order_ed25519_signatures() -> Result<()> {
        let sk = test_signing_key(9);
        let vk = sk.verifying_key();
        let mut signed = SignedStatement::sign(&sk, sample_wkek()?)?;

        // All-zero signature has identity R (small-order) and S = 0.
        signed.signature.ed25519_signature = [0u8; ED25519_SIG_LEN];
        assert_eq!(signed.verify(&vk), Err(CryptoError::InvalidSignature));

        // Non-canonical S >= L (0xff repeated in upper half) must fail strict verify.
        let valid = SignedStatement::sign(&sk, sample_wkek()?)?;
        let mut non_canonical_s = valid.clone();
        non_canonical_s.signature.ed25519_signature[32..].fill(0xff);
        assert_eq!(
            non_canonical_s.verify(&vk),
            Err(CryptoError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn rejects_cross_statement_domain_tag_confusion() -> Result<()> {
        let auth_bytes = sample_authority()?.encode_canonical_transcript()?;
        assert!(WkekEpochCommitment::decode_canonical_transcript(&auth_bytes).is_err());
        Ok(())
    }

    #[test]
    fn sas_pairing_digest_format() -> Result<()> {
        let roster = sample_roster()?;
        let sas = sas_pairing_digest(&[0x44; ED25519_PK_LEN], &roster.devices[0]);
        let groups: Vec<&str> = sas.split('-').collect();
        assert_eq!(groups.len(), 8);
        assert!(groups.iter().all(|g| g.len() == 4));
        Ok(())
    }
}
