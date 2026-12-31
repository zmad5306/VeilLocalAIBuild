//! Chunked AEAD blob streaming with whole-stream metadata binding and
//! canonical opaque blob naming.
//!
//! Format (`VEILBLOB`, version `1`):
//! - `[0..8]`   Magic: `b"VEILBLOB"`
//! - `[8]`      Format version: `1`
//! - `[9]`      Cipher ID: `1` = `AES-256-GCM` (default), `2` = `ChaCha20-Poly1305`
//! - `[10..22]` Fresh random 96-bit base nonce
//! - `[22..26]` Chunk size (`u32` big-endian, default 64 KiB)
//! - `[26..34]` Chunk count (`u64` big-endian)
//! - `[34..42]` Plaintext total length (`u64` big-endian)
//! - `[42..46]` Encrypted header length (`u32` big-endian, includes 16-byte AEAD tag)
//! - `[46..]`   Encrypted header (`DocumentMetadata`), followed by `chunk_count`
//!   AEAD-sealed chunks (each `len + 16` bytes, final chunk may be shorter).
//!
//! Nonce uniqueness:
//! - Header uses `base_nonce` directly with header domain AAD.
//! - Chunk `i` (0-indexed) XORs bytes `[4..12]` of `base_nonce` with `(i + 1).to_be_bytes()`,
//!   ensuring zero nonce collision between header and any chunk under the same DEK.
//!
//! Whole-stream binding:
//! - `open_blob_stream` requires a caller-supplied [`BlobBinding`] (`workspace_id`,
//!   `resource_id`) and authenticates it into BOTH the header AAD and every chunk AAD.

use std::fmt;
use std::str::FromStr;

use aes_gcm::aead::{array::Array, Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use veil_core::{ResourceId, WorkspaceId, MAX_ID_LEN};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};

/// Magic header prefix for sealed blob streams.
const BLOB_MAGIC: &[u8; 8] = b"VEILBLOB";
/// Current wire format version.
const BLOB_VERSION: u8 = 1;
/// Fixed preamble length: magic(8) + ver(1) + cipher(1) + nonce(12) +
/// chunk_size(4) + chunk_count(8) + plaintext_len(8) + header_ct_len(4).
const PREAMBLE_LEN: usize = 8 + 1 + 1 + NONCE_LEN + 4 + 8 + 8 + 4;

/// AAD domain byte for the encrypted metadata header.
const AAD_DOMAIN_HEADER: u8 = 0x01;
/// AAD domain byte for each encrypted payload chunk.
const AAD_DOMAIN_CHUNK: u8 = 0x02;

/// Default streaming chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
/// Minimum allowed chunk size (1 byte).
pub const MIN_CHUNK_SIZE: usize = 1;
/// Maximum allowed chunk size (16 MiB).
pub const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;
/// Maximum allowed serialized header plaintext size (64 KiB).
pub const MAX_HEADER_PLAINTEXT_LEN: usize = 64 * 1024;
/// Maximum allowed filename length in UTF-8 bytes.
pub const MAX_FILENAME_LEN: usize = 1024;
/// Maximum allowed MIME hint length in UTF-8 bytes.
pub const MAX_MIME_LEN: usize = 255;
/// Hard cap on total chunks per blob.
pub const MAX_TOTAL_CHUNKS: u64 = 1_u64 << 32;
/// AEAD nonce length in bytes (96-bit).
pub const NONCE_LEN: usize = 12;
/// AEAD authentication tag length in bytes (128-bit).
pub const TAG_LEN: usize = 16;
/// Document DEK length in bytes (256-bit).
pub const DEK_LEN: usize = 32;

/// Supported AEAD ciphers for blob streaming.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-256-GCM (default).
    #[default]
    Aes256Gcm = 1,
    /// ChaCha20-Poly1305 (optional).
    ChaCha20Poly1305 = 2,
}

impl AeadAlgorithm {
    fn from_wire(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::Aes256Gcm),
            2 => Ok(Self::ChaCha20Poly1305),
            _ => Err(CryptoError::MalformedBlob("unknown cipher id")),
        }
    }

    fn to_wire(self) -> u8 {
        self as u8
    }
}

/// Caller-supplied binding verified against BOTH the encrypted header and
/// every chunk AAD during [`open_blob_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobBinding {
    /// Workspace identifier that owns the blob.
    pub workspace_id: WorkspaceId,
    /// Resource identifier bound to the blob.
    pub resource_id: ResourceId,
}

impl BlobBinding {
    /// Construct a new binding from validated IDs.
    #[must_use]
    pub fn new(workspace_id: WorkspaceId, resource_id: ResourceId) -> Self {
        Self {
            workspace_id,
            resource_id,
        }
    }
}

/// Encrypted document metadata carried inside the blob header.
///
/// Zero-knowledge debug policy: [`DocumentMetadata`] intentionally does NOT
/// derive `Debug`. The hand-written [`fmt::Debug`] impl below emits only field
/// names, lengths, and counts — never the plaintext `filename`, `mime_type`,
/// or identifier values — so logging/debugging can never leak plaintext
/// metadata (see `docs/architecture/02-cryptography-and-key-lifecycle.md`).
#[derive(Clone, PartialEq, Eq)]
pub struct DocumentMetadata {
    /// Original human-readable filename (client-only; never leaves RAM/vault).
    pub filename: String,
    /// MIME type hint.
    pub mime_type: String,
    /// Creation timestamp (epoch milliseconds).
    pub created_at_ms: i64,
    /// Last modification timestamp (epoch milliseconds).
    pub modified_at_ms: i64,
    /// Workspace identifier bound to this blob.
    pub workspace_id: WorkspaceId,
    /// Resource identifier bound to this blob.
    pub resource_id: ResourceId,
    /// Chunk size used to seal the payload bytes.
    pub chunk_size: u32,
}

impl DocumentMetadata {
    /// Build a [`BlobBinding`] from this metadata's IDs.
    #[must_use]
    pub fn binding(&self) -> BlobBinding {
        BlobBinding {
            workspace_id: self.workspace_id.clone(),
            resource_id: self.resource_id.clone(),
        }
    }

    fn validate(&self) -> Result<usize> {
        validate_header_text(&self.filename, MAX_FILENAME_LEN, "filename")?;
        validate_header_text(&self.mime_type, MAX_MIME_LEN, "mime_type")?;
        let chunk_size = usize::try_from(self.chunk_size)
            .map_err(|_| CryptoError::CapExceeded("chunk_size does not fit in usize"))?;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(CryptoError::InvalidMetadata("chunk_size out of bounds"));
        }
        Ok(chunk_size)
    }
}

impl Drop for DocumentMetadata {
    fn drop(&mut self) {
        self.filename.zeroize();
        self.mime_type.zeroize();
    }
}

impl fmt::Debug for DocumentMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentMetadata")
            .field("filename_len", &self.filename.len())
            .field("mime_type_len", &self.mime_type.len())
            .field("created_at_ms", &self.created_at_ms)
            .field("modified_at_ms", &self.modified_at_ms)
            .field("workspace_id_len", &self.workspace_id.as_str().len())
            .field("resource_id_len", &self.resource_id.as_str().len())
            .field("chunk_size", &self.chunk_size)
            .finish()
    }
}

fn validate_header_text(value: &str, max_len: usize, field: &'static str) -> Result<()> {
    if value.len() > max_len {
        return Err(CryptoError::CapExceeded(field));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(CryptoError::InvalidMetadata("control character in field"));
    }
    Ok(())
}

/// Strictly canonical lowercase opaque blob name: `blob_<uuid-v4>.vblob`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpaqueBlobName(String);

const BLOB_NAME_PREFIX: &str = "blob_";
const BLOB_NAME_SUFFIX: &str = ".vblob";
const UUID_HYPHENATED_LEN: usize = 36;
/// Canonical length in bytes of `blob_<uuid-v4>.vblob`.
pub(crate) const BLOB_NAME_LEN: usize =
    BLOB_NAME_PREFIX.len() + UUID_HYPHENATED_LEN + BLOB_NAME_SUFFIX.len();

impl OpaqueBlobName {
    /// Generate a fresh random canonical `blob_<uuid-v4>.vblob` using fallible
    /// OS randomness (`getrandom::fill`).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::RngFailure`] if the OS CSPRNG fails.
    pub fn random() -> Result<Self> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|_| CryptoError::RngFailure)?;
        // RFC 4122 version 4 and variant bits.
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let uuid = Uuid::from_bytes(bytes);
        let name = format!("{BLOB_NAME_PREFIX}{}{BLOB_NAME_SUFFIX}", uuid.hyphenated());
        Ok(Self(name))
    }

    /// Strictly parse a canonical lowercase `blob_<uuid-v4>.vblob` string.
    ///
    /// Rejects uppercase hex, non-v4 UUIDs, non-RFC4122 variants, path
    /// separators (`/` or `\`), NUL, and any control character.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidBlobName`] when validation fails.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.chars().any(|c| c.is_control()) {
            return Err(CryptoError::InvalidBlobName("control character"));
        }
        if raw.contains('/') || raw.contains('\\') {
            return Err(CryptoError::InvalidBlobName("path separator"));
        }
        if raw.len() != BLOB_NAME_LEN {
            return Err(CryptoError::InvalidBlobName("invalid length"));
        }
        let Some(rest) = raw.strip_prefix(BLOB_NAME_PREFIX) else {
            return Err(CryptoError::InvalidBlobName("missing blob_ prefix"));
        };
        let Some(uuid_str) = rest.strip_suffix(BLOB_NAME_SUFFIX) else {
            return Err(CryptoError::InvalidBlobName("missing .vblob suffix"));
        };
        if !uuid_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f' | b'-'))
        {
            return Err(CryptoError::InvalidBlobName(
                "must contain only lowercase hex and hyphens",
            ));
        }
        let uuid = Uuid::parse_str(uuid_str)
            .map_err(|_| CryptoError::InvalidBlobName("invalid UUID syntax"))?;
        if uuid.get_version() != Some(uuid::Version::Random) {
            return Err(CryptoError::InvalidBlobName("UUID must be version 4"));
        }
        if uuid.get_variant() != uuid::Variant::RFC4122 {
            return Err(CryptoError::InvalidBlobName("UUID must be RFC4122 variant"));
        }
        let canonical = format!("{BLOB_NAME_PREFIX}{}{BLOB_NAME_SUFFIX}", uuid.hyphenated());
        if canonical != raw {
            return Err(CryptoError::InvalidBlobName("non-canonical form"));
        }
        Ok(Self(canonical))
    }

    /// Borrow the validated canonical string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for OpaqueBlobName {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for OpaqueBlobName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for OpaqueBlobName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Serialize for OpaqueBlobName {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OpaqueBlobName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Derive a deterministic per-chunk 96-bit nonce from `base_nonce` and `chunk_index`.
///
/// Adds 1 to `chunk_index` before XORing into bytes `[4..12]` so chunk 0 never
/// shares the header's `base_nonce`.
fn derive_chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_index: u64) -> Result<[u8; NONCE_LEN]> {
    let counter = chunk_index
        .checked_add(1)
        .ok_or(CryptoError::CapExceeded("chunk_index overflow"))?;
    let mut nonce = *base_nonce;
    let counter_bytes = counter.to_be_bytes();
    for (dst, src) in nonce[4..12].iter_mut().zip(counter_bytes.iter()) {
        *dst ^= *src;
    }
    Ok(nonce)
}

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| CryptoError::CapExceeded("field length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn build_header_aad(
    algorithm: AeadAlgorithm,
    base_nonce: &[u8; NONCE_LEN],
    chunk_size: u32,
    chunk_count: u64,
    plaintext_len: u64,
    binding: &BlobBinding,
) -> Result<Vec<u8>> {
    let mut aad = Vec::with_capacity(
        BLOB_MAGIC.len()
            + 3
            + NONCE_LEN
            + 4
            + 8
            + 8
            + 8
            + binding.workspace_id.as_str().len()
            + binding.resource_id.as_str().len(),
    );
    aad.extend_from_slice(BLOB_MAGIC);
    aad.push(BLOB_VERSION);
    aad.push(algorithm.to_wire());
    aad.push(AAD_DOMAIN_HEADER);
    aad.extend_from_slice(base_nonce);
    aad.extend_from_slice(&chunk_size.to_be_bytes());
    aad.extend_from_slice(&chunk_count.to_be_bytes());
    aad.extend_from_slice(&plaintext_len.to_be_bytes());
    push_len_prefixed(&mut aad, binding.workspace_id.as_str().as_bytes())?;
    push_len_prefixed(&mut aad, binding.resource_id.as_str().as_bytes())?;
    Ok(aad)
}

fn build_chunk_aad(
    algorithm: AeadAlgorithm,
    base_nonce: &[u8; NONCE_LEN],
    chunk_size: u32,
    chunk_index: u64,
    is_final: bool,
    binding: &BlobBinding,
) -> Result<Vec<u8>> {
    let mut aad = Vec::with_capacity(
        BLOB_MAGIC.len()
            + 4
            + NONCE_LEN
            + 4
            + 8
            + 8
            + binding.workspace_id.as_str().len()
            + binding.resource_id.as_str().len(),
    );
    aad.extend_from_slice(BLOB_MAGIC);
    aad.push(BLOB_VERSION);
    aad.push(algorithm.to_wire());
    aad.push(AAD_DOMAIN_CHUNK);
    aad.extend_from_slice(base_nonce);
    aad.extend_from_slice(&chunk_size.to_be_bytes());
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    push_len_prefixed(&mut aad, binding.workspace_id.as_str().as_bytes())?;
    push_len_prefixed(&mut aad, binding.resource_id.as_str().as_bytes())?;
    Ok(aad)
}

fn encode_metadata(metadata: &DocumentMetadata) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        64 + metadata.filename.len()
            + metadata.mime_type.len()
            + metadata.workspace_id.as_str().len()
            + metadata.resource_id.as_str().len(),
    ));
    push_len_prefixed(&mut buf, metadata.filename.as_bytes())?;
    push_len_prefixed(&mut buf, metadata.mime_type.as_bytes())?;
    buf.extend_from_slice(&metadata.created_at_ms.to_be_bytes());
    buf.extend_from_slice(&metadata.modified_at_ms.to_be_bytes());
    push_len_prefixed(&mut buf, metadata.workspace_id.as_str().as_bytes())?;
    push_len_prefixed(&mut buf, metadata.resource_id.as_str().as_bytes())?;
    buf.extend_from_slice(&metadata.chunk_size.to_be_bytes());
    if buf.len() > MAX_HEADER_PLAINTEXT_LEN {
        return Err(CryptoError::CapExceeded("encoded header plaintext"));
    }
    Ok(buf)
}

fn read_bytes<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if input.len() < len {
        return Err(CryptoError::MalformedBlob("truncated header field"));
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Ok(head)
}

fn read_u32_be(input: &mut &[u8]) -> Result<u32> {
    let raw = read_bytes(input, 4)?;
    let arr: [u8; 4] = raw
        .try_into()
        .map_err(|_| CryptoError::MalformedBlob("u32 width mismatch"))?;
    Ok(u32::from_be_bytes(arr))
}

fn read_u64_be(input: &mut &[u8]) -> Result<u64> {
    let raw = read_bytes(input, 8)?;
    let arr: [u8; 8] = raw
        .try_into()
        .map_err(|_| CryptoError::MalformedBlob("u64 width mismatch"))?;
    Ok(u64::from_be_bytes(arr))
}

fn read_i64_be(input: &mut &[u8]) -> Result<i64> {
    let raw = read_bytes(input, 8)?;
    let arr: [u8; 8] = raw
        .try_into()
        .map_err(|_| CryptoError::MalformedBlob("i64 width mismatch"))?;
    Ok(i64::from_be_bytes(arr))
}

fn read_len_prefixed_string(
    input: &mut &[u8],
    max_len: usize,
    field: &'static str,
) -> Result<String> {
    let raw_len = read_u32_be(input)?;
    let len = usize::try_from(raw_len).map_err(|_| CryptoError::CapExceeded(field))?;
    if len > max_len {
        return Err(CryptoError::CapExceeded(field));
    }
    let slice = read_bytes(input, len)?;
    let s = std::str::from_utf8(slice)
        .map_err(|_| CryptoError::InvalidMetadata("non-UTF-8 string field"))?;
    Ok(s.to_owned())
}

fn decode_metadata(bytes: &[u8]) -> Result<DocumentMetadata> {
    if bytes.len() > MAX_HEADER_PLAINTEXT_LEN {
        return Err(CryptoError::CapExceeded("header plaintext"));
    }
    let mut cursor = bytes;
    let filename = read_len_prefixed_string(&mut cursor, MAX_FILENAME_LEN, "filename")?;
    let mime_type = read_len_prefixed_string(&mut cursor, MAX_MIME_LEN, "mime_type")?;
    let created_at_ms = read_i64_be(&mut cursor)?;
    let modified_at_ms = read_i64_be(&mut cursor)?;
    let ws_raw = read_len_prefixed_string(&mut cursor, MAX_ID_LEN, "workspace_id")?;
    let res_raw = read_len_prefixed_string(&mut cursor, MAX_ID_LEN, "resource_id")?;
    let chunk_size = read_u32_be(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(CryptoError::MalformedBlob("trailing bytes in header"));
    }
    let workspace_id = WorkspaceId::new(&ws_raw)?;
    let resource_id = ResourceId::new(&res_raw)?;
    let metadata = DocumentMetadata {
        filename,
        mime_type,
        created_at_ms,
        modified_at_ms,
        workspace_id,
        resource_id,
        chunk_size,
    };
    let _ = metadata.validate()?;
    Ok(metadata)
}

fn aead_encrypt(
    algorithm: AeadAlgorithm,
    key: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    // Derive the AEAD cipher directly from the key slice so no `Array` stack
    // copy of the DEK is materialized.
    let nonce_arr = Array::from(*nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match algorithm {
        AeadAlgorithm::Aes256Gcm => {
            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::AuthenticationFailed)?;
            cipher
                .encrypt(&nonce_arr, payload)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            cipher
                .encrypt(&nonce_arr, payload)
                .map_err(|_| CryptoError::AuthenticationFailed)
        }
    }
}

fn aead_decrypt(
    algorithm: AeadAlgorithm,
    key: &[u8; DEK_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    // Derive the AEAD cipher directly from the key slice so no `Array` stack
    // copy of the DEK is materialized.
    let nonce_arr = Array::from(*nonce);
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    let plain = match algorithm {
        AeadAlgorithm::Aes256Gcm => {
            let cipher =
                Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::AuthenticationFailed)?;
            cipher
                .decrypt(&nonce_arr, payload)
                .map_err(|_| CryptoError::AuthenticationFailed)?
        }
        AeadAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| CryptoError::AuthenticationFailed)?;
            cipher
                .decrypt(&nonce_arr, payload)
                .map_err(|_| CryptoError::AuthenticationFailed)?
        }
    };
    Ok(Zeroizing::new(plain))
}

/// Compute exact expected chunk count for `plaintext_len` and `chunk_size`.
fn expected_chunk_count(plaintext_len: usize, chunk_size: usize) -> Result<u64> {
    let count = if plaintext_len == 0 {
        0usize
    } else {
        plaintext_len.div_ceil(chunk_size)
    };
    let count_u64 = u64::try_from(count).map_err(|_| CryptoError::CapExceeded("chunk count"))?;
    if count_u64 > MAX_TOTAL_CHUNKS {
        return Err(CryptoError::CapExceeded("chunk count"));
    }
    Ok(count_u64)
}

/// Seal a plaintext document stream with encrypted [`DocumentMetadata`] and
/// chunked AEAD authentication bound to `(metadata.workspace_id, metadata.resource_id)`.
///
/// # Errors
///
/// Returns an error if metadata validation fails, OS randomness is unavailable,
/// or a protocol cap is exceeded.
pub fn seal_blob_stream(
    dek: &[u8; DEK_LEN],
    algorithm: AeadAlgorithm,
    metadata: &DocumentMetadata,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let chunk_size = metadata.validate()?;
    let chunk_count = expected_chunk_count(plaintext.len(), chunk_size)?;
    let plaintext_len_u64 =
        u64::try_from(plaintext.len()).map_err(|_| CryptoError::CapExceeded("plaintext length"))?;

    let mut base_nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut base_nonce).map_err(|_| CryptoError::RngFailure)?;

    let binding = metadata.binding();
    let header_plain = encode_metadata(metadata)?;
    let header_aad = build_header_aad(
        algorithm,
        &base_nonce,
        metadata.chunk_size,
        chunk_count,
        plaintext_len_u64,
        &binding,
    )?;
    let header_ct = aead_encrypt(algorithm, dek, &base_nonce, &header_aad, &header_plain)?;
    let header_ct_len = u32::try_from(header_ct.len())
        .map_err(|_| CryptoError::CapExceeded("header ciphertext"))?;

    let chunk_count_usize =
        usize::try_from(chunk_count).map_err(|_| CryptoError::CapExceeded("chunk count"))?;
    let overhead = chunk_count_usize
        .checked_mul(TAG_LEN)
        .and_then(|v| v.checked_add(PREAMBLE_LEN))
        .and_then(|v| v.checked_add(header_ct.len()))
        .and_then(|v| v.checked_add(plaintext.len()))
        .ok_or(CryptoError::CapExceeded("sealed blob size overflow"))?;

    let mut out = Vec::with_capacity(overhead);
    out.extend_from_slice(BLOB_MAGIC);
    out.push(BLOB_VERSION);
    out.push(algorithm.to_wire());
    out.extend_from_slice(&base_nonce);
    out.extend_from_slice(&metadata.chunk_size.to_be_bytes());
    out.extend_from_slice(&chunk_count.to_be_bytes());
    out.extend_from_slice(&plaintext_len_u64.to_be_bytes());
    out.extend_from_slice(&header_ct_len.to_be_bytes());
    out.extend_from_slice(&header_ct);

    if chunk_count_usize > 0 {
        for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
            let chunk_index =
                u64::try_from(idx).map_err(|_| CryptoError::CapExceeded("chunk index"))?;
            let is_final = idx + 1 == chunk_count_usize;
            let nonce = derive_chunk_nonce(&base_nonce, chunk_index)?;
            let aad = build_chunk_aad(
                algorithm,
                &base_nonce,
                metadata.chunk_size,
                chunk_index,
                is_final,
                &binding,
            )?;
            let ct = aead_encrypt(algorithm, dek, &nonce, &aad, chunk)?;
            out.extend_from_slice(&ct);
        }
    }

    Ok(out)
}

/// Open and authenticate a sealed blob stream, verifying the caller-supplied
/// `expected_binding` (`workspace_id`, `resource_id`) against BOTH the
/// encrypted header and every chunk AAD.
///
/// Returns `(DocumentMetadata, Zeroizing<Vec<u8>>)` with no unzeroized
/// intermediate `Vec<Vec<u8>>` plaintext buffers.
///
/// # Errors
///
/// Fails closed if framing is malformed, header/chunk AEAD authentication fails,
/// any binding mismatches, caps are exceeded, or trailing bytes exist.
pub fn open_blob_stream(
    dek: &[u8; DEK_LEN],
    expected_binding: &BlobBinding,
    sealed: &[u8],
) -> Result<(DocumentMetadata, Zeroizing<Vec<u8>>)> {
    if sealed.len() < PREAMBLE_LEN {
        return Err(CryptoError::MalformedBlob("truncated preamble"));
    }
    let mut cursor = sealed;
    let magic = read_bytes(&mut cursor, BLOB_MAGIC.len())?;
    if magic != BLOB_MAGIC {
        return Err(CryptoError::MalformedBlob("invalid magic"));
    }
    let version = read_bytes(&mut cursor, 1)?[0];
    if version != BLOB_VERSION {
        return Err(CryptoError::MalformedBlob("unsupported version"));
    }
    let algorithm = AeadAlgorithm::from_wire(read_bytes(&mut cursor, 1)?[0])?;
    let base_nonce: [u8; NONCE_LEN] = read_bytes(&mut cursor, NONCE_LEN)?
        .try_into()
        .map_err(|_| CryptoError::MalformedBlob("invalid nonce length"))?;
    let chunk_size_u32 = read_u32_be(&mut cursor)?;
    let chunk_size = usize::try_from(chunk_size_u32)
        .map_err(|_| CryptoError::CapExceeded("chunk_size does not fit in usize"))?;
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(CryptoError::MalformedBlob("chunk_size out of bounds"));
    }
    let chunk_count_u64 = read_u64_be(&mut cursor)?;
    if chunk_count_u64 > MAX_TOTAL_CHUNKS {
        return Err(CryptoError::CapExceeded("chunk_count"));
    }
    let plaintext_len_u64 = read_u64_be(&mut cursor)?;
    let header_ct_len_u32 = read_u32_be(&mut cursor)?;
    let header_ct_len = usize::try_from(header_ct_len_u32)
        .map_err(|_| CryptoError::CapExceeded("header ciphertext length"))?;
    let max_header_ct_len = MAX_HEADER_PLAINTEXT_LEN
        .checked_add(TAG_LEN)
        .ok_or(CryptoError::CapExceeded("header cap overflow"))?;
    if header_ct_len < TAG_LEN || header_ct_len > max_header_ct_len {
        return Err(CryptoError::MalformedBlob(
            "header ciphertext length out of bounds",
        ));
    }
    if cursor.len() < header_ct_len {
        return Err(CryptoError::MalformedBlob("truncated header ciphertext"));
    }
    let header_ct = read_bytes(&mut cursor, header_ct_len)?;

    // Authenticate header against caller-supplied expected_binding BEFORE
    // trusting any decrypted metadata fields.
    let header_aad = build_header_aad(
        algorithm,
        &base_nonce,
        chunk_size_u32,
        chunk_count_u64,
        plaintext_len_u64,
        expected_binding,
    )?;
    let header_plain = aead_decrypt(algorithm, dek, &base_nonce, &header_aad, header_ct)?;
    let metadata = decode_metadata(&header_plain)?;

    if metadata.workspace_id != expected_binding.workspace_id
        || metadata.resource_id != expected_binding.resource_id
    {
        return Err(CryptoError::BindingMismatch);
    }
    if metadata.chunk_size != chunk_size_u32 {
        return Err(CryptoError::MalformedBlob("header chunk_size mismatch"));
    }

    // Validate exact expected stream byte length BEFORE allocating plaintext buffer.
    let plaintext_len = usize::try_from(plaintext_len_u64)
        .map_err(|_| CryptoError::CapExceeded("plaintext length does not fit in usize"))?;
    let expected_chunks = expected_chunk_count(plaintext_len, chunk_size)?;
    if chunk_count_u64 != expected_chunks {
        return Err(CryptoError::MalformedBlob("chunk_count mismatch"));
    }
    let chunk_count_usize =
        usize::try_from(chunk_count_u64).map_err(|_| CryptoError::CapExceeded("chunk count"))?;
    let expected_remaining = chunk_count_usize
        .checked_mul(TAG_LEN)
        .and_then(|tags| tags.checked_add(plaintext_len))
        .ok_or(CryptoError::CapExceeded("stream length overflow"))?;
    if cursor.len() != expected_remaining {
        return Err(CryptoError::MalformedBlob(
            "stream length mismatch or trailing bytes",
        ));
    }

    let mut plaintext = Zeroizing::new(Vec::with_capacity(plaintext_len));
    let mut remaining_plain = plaintext_len;
    for idx in 0..chunk_count_usize {
        let is_final = idx + 1 == chunk_count_usize;
        let plain_chunk_len = if is_final {
            remaining_plain
        } else {
            chunk_size
        };
        let ct_chunk_len = plain_chunk_len
            .checked_add(TAG_LEN)
            .ok_or(CryptoError::CapExceeded("chunk length overflow"))?;
        let chunk_ct = read_bytes(&mut cursor, ct_chunk_len)?;
        let chunk_index =
            u64::try_from(idx).map_err(|_| CryptoError::CapExceeded("chunk index"))?;
        let nonce = derive_chunk_nonce(&base_nonce, chunk_index)?;
        let aad = build_chunk_aad(
            algorithm,
            &base_nonce,
            chunk_size_u32,
            chunk_index,
            is_final,
            expected_binding,
        )?;
        let plain_chunk = aead_decrypt(algorithm, dek, &nonce, &aad, chunk_ct)?;
        if plain_chunk.len() != plain_chunk_len {
            return Err(CryptoError::MalformedBlob(
                "decrypted chunk length mismatch",
            ));
        }
        plaintext.extend_from_slice(&plain_chunk);
        remaining_plain -= plain_chunk_len;
    }

    if !cursor.is_empty() || remaining_plain != 0 {
        return Err(CryptoError::MalformedBlob("unexpected trailing bytes"));
    }

    Ok((metadata, plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metadata(ws: &str, res: &str, chunk_size: u32) -> Result<DocumentMetadata> {
        Ok(DocumentMetadata {
            filename: "quarterly-report.docx".to_owned(),
            mime_type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                .to_owned(),
            created_at_ms: 1_700_000_000_000,
            modified_at_ms: 1_700_000_123_456,
            workspace_id: WorkspaceId::new(ws)?,
            resource_id: ResourceId::new(res)?,
            chunk_size,
        })
    }

    #[test]
    fn round_trip_aes_and_chacha_multichunk() -> Result<()> {
        let dek = [0x42u8; DEK_LEN];
        let meta = sample_metadata("ws-alpha", "doc-1", 1024)?;
        let binding = meta.binding();
        let data: Vec<u8> = (0..5000u32)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();

        for alg in [AeadAlgorithm::Aes256Gcm, AeadAlgorithm::ChaCha20Poly1305] {
            let sealed = seal_blob_stream(&dek, alg, &meta, &data)?;
            let (out_meta, out_plain) = open_blob_stream(&dek, &binding, &sealed)?;
            assert_eq!(out_meta, meta);
            assert_eq!(out_plain.as_slice(), data.as_slice());
        }
        Ok(())
    }

    #[test]
    fn round_trip_default_64k_and_empty_payload() -> Result<()> {
        let dek = [0x11u8; DEK_LEN];
        let chunk_size = u32::try_from(DEFAULT_CHUNK_SIZE)
            .map_err(|_| CryptoError::CapExceeded("chunk_size"))?;
        let meta = sample_metadata("ws-empty", "doc-empty", chunk_size)?;
        let binding = meta.binding();

        let sealed_empty = seal_blob_stream(&dek, AeadAlgorithm::default(), &meta, &[])?;
        let (m, p) = open_blob_stream(&dek, &binding, &sealed_empty)?;
        assert_eq!(m, meta);
        assert!(p.is_empty());

        let two_chunks = vec![0xab; DEFAULT_CHUNK_SIZE + 17];
        let sealed = seal_blob_stream(&dek, AeadAlgorithm::default(), &meta, &two_chunks)?;
        let (_, p2) = open_blob_stream(&dek, &binding, &sealed)?;
        assert_eq!(p2.as_slice(), two_chunks.as_slice());
        Ok(())
    }

    #[test]
    fn single_byte_tampering_fails_everywhere() -> Result<()> {
        let dek = [0x7eu8; DEK_LEN];
        let meta = sample_metadata("ws-tamper", "doc-tamper", 64)?;
        let binding = meta.binding();
        let data = b"The quick brown fox jumps over the lazy dog and repeats for multiple chunks!";
        let sealed = seal_blob_stream(&dek, AeadAlgorithm::Aes256Gcm, &meta, data)?;

        for pos in 0..sealed.len() {
            let mut mutated = sealed.clone();
            mutated[pos] ^= 0x01;
            assert!(
                open_blob_stream(&dek, &binding, &mutated).is_err(),
                "tampering at byte {pos} should fail closed"
            );
        }
        Ok(())
    }

    #[test]
    fn cross_resource_and_workspace_binding_swap_fails() -> Result<()> {
        let dek = [0x99u8; DEK_LEN];
        let meta = sample_metadata("ws-1", "res-1", 128)?;
        let sealed = seal_blob_stream(&dek, AeadAlgorithm::Aes256Gcm, &meta, b"secret bytes")?;

        let wrong_res = BlobBinding::new(WorkspaceId::new("ws-1")?, ResourceId::new("res-2")?);
        let wrong_ws = BlobBinding::new(WorkspaceId::new("ws-2")?, ResourceId::new("res-1")?);
        assert!(open_blob_stream(&dek, &wrong_res, &sealed).is_err());
        assert!(open_blob_stream(&dek, &wrong_ws, &sealed).is_err());
        Ok(())
    }

    #[test]
    fn trailing_bytes_and_truncation_rejected() -> Result<()> {
        let dek = [0x33u8; DEK_LEN];
        let meta = sample_metadata("ws-len", "res-len", 32)?;
        let binding = meta.binding();
        let sealed =
            seal_blob_stream(&dek, AeadAlgorithm::ChaCha20Poly1305, &meta, b"hello world")?;

        let mut extended = sealed.clone();
        extended.push(0x00);
        assert!(open_blob_stream(&dek, &binding, &extended).is_err());

        let truncated = &sealed[..sealed.len() - 1];
        assert!(open_blob_stream(&dek, &binding, truncated).is_err());
        Ok(())
    }

    #[test]
    fn opaque_blob_name_random_and_strict_parser() -> Result<()> {
        let generated = OpaqueBlobName::random()?;
        let parsed = OpaqueBlobName::parse(generated.as_str())?;
        assert_eq!(generated, parsed);

        let valid_v4 = "blob_550e8400-e29b-41d4-a716-446655440000.vblob";
        assert!(OpaqueBlobName::parse(valid_v4).is_ok());

        let bad_cases = [
            // Uppercase hex
            "blob_550E8400-e29b-41d4-a716-446655440000.vblob",
            "blob_550e8400-E29B-41D4-A716-446655440000.vblob",
            // Non-v4 UUID (version 1)
            "blob_550e8400-e29b-11d4-a716-446655440000.vblob",
            // Non-RFC4122 variant (variant 0x0)
            "blob_550e8400-e29b-41d4-0716-446655440000.vblob",
            // Path separators
            "blob_550e8400-e29b-41d4-a716-446655440000/.vblob",
            "../blob_550e8400-e29b-41d4-a716-446655440000.vblob",
            "dir\\blob_550e8400-e29b-41d4-a716-446655440000.vblob",
            // NUL and control characters
            "blob_550e8400-e29b-41d4-a716-446655440000.vblob\0",
            "blob_550e8400-e29b-41d4-a716-446655440000\n.vblob",
            "blob_550e8400-e29b-41d4-a716-446655440000\r.vblob",
            // Wrong prefix/suffix
            "BLOB_550e8400-e29b-41d4-a716-446655440000.vblob",
            "blob_550e8400-e29b-41d4-a716-446655440000.bin",
            // Undashed UUID
            "blob_550e8400e29b41d4a716446655440000.vblob",
        ];
        for bad in bad_cases {
            assert!(
                OpaqueBlobName::parse(bad).is_err(),
                "parser accepted invalid blob name: {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn debug_output_redacts_plaintext_filename_and_mime() -> Result<()> {
        let meta = sample_metadata("ws-debug", "res-debug", 64)?;
        let debug = format!("{meta:?}");
        assert!(
            !debug.contains("quarterly-report.docx"),
            "Debug leaked plaintext filename: {debug}"
        );
        assert!(
            !debug.contains("application/vnd.openxmlformats"),
            "Debug leaked plaintext mime_type: {debug}"
        );
        assert!(
            !debug.contains("ws-debug"),
            "Debug leaked workspace identifier value: {debug}"
        );
        assert!(
            !debug.contains("res-debug"),
            "Debug leaked resource identifier value: {debug}"
        );
        // Redacted structural metadata is still present for diagnostics.
        assert!(debug.contains("filename_len"));
        assert!(debug.contains("mime_type_len"));
        Ok(())
    }

    #[test]
    fn parse_rejects_uppercase_hex_blob_name() {
        let bad = "blob_550E8400-e29b-41d4-a716-446655440000.vblob";
        assert!(matches!(
            OpaqueBlobName::parse(bad),
            Err(CryptoError::InvalidBlobName(_))
        ));
    }

    #[test]
    fn parse_rejects_non_v4_uuid_blob_name() {
        let bad = "blob_550e8400-e29b-11d4-a716-446655440000.vblob";
        assert!(matches!(
            OpaqueBlobName::parse(bad),
            Err(CryptoError::InvalidBlobName(_))
        ));
    }

    #[test]
    fn parse_rejects_forward_slash_blob_name() {
        let bad = "blob_550e8400-e29b-41d4-a716-446655440000/.vblob";
        assert!(matches!(
            OpaqueBlobName::parse(bad),
            Err(CryptoError::InvalidBlobName(_))
        ));
    }

    #[test]
    fn parse_rejects_backslash_blob_name() {
        let bad = "blob_550e8400-e29b-41d4-a716-446655440000\\.vblob";
        assert!(matches!(
            OpaqueBlobName::parse(bad),
            Err(CryptoError::InvalidBlobName(_))
        ));
    }

    #[test]
    fn parse_rejects_nul_byte_blob_name() {
        let bad = "blob_550e8400-e29b-41d4-a716-446655440000.vblob\0";
        assert!(matches!(
            OpaqueBlobName::parse(bad),
            Err(CryptoError::InvalidBlobName(_))
        ));
    }

    #[test]
    fn parse_rejects_control_character_blob_name() {
        let bad = "blob_550e8400-e29b-41d4-a716-446655440000\n.vblob";
        assert!(matches!(
            OpaqueBlobName::parse(bad),
            Err(CryptoError::InvalidBlobName(_))
        ));
    }

    #[test]
    fn nonces_are_unique_across_header_and_chunks() -> Result<()> {
        let base = [0xaa; NONCE_LEN];
        let n0 = derive_chunk_nonce(&base, 0)?;
        let n1 = derive_chunk_nonce(&base, 1)?;
        assert_ne!(base, n0);
        assert_ne!(base, n1);
        assert_ne!(n0, n1);
        Ok(())
    }
}
