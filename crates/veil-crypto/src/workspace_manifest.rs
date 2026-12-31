//! Encrypted `WorkspaceManifest` with contextual AAD binding, iterative
//! (stack-overflow-safe) path/graph validation, and bounded deserialization.
//!
//! Security properties (`docs/architecture/02-cryptography-and-key-lifecycle.md` §3.3):
//! - `seal_manifest` / `open_manifest` bind `(workspace_id, wk_version, manifest_revision)`
//!   into the AEAD AAD — never a static constant.
//! - Rejects `/` traversal (`..`, `.`, empty segments, leading/trailing `/`),
//!   Windows `\` separators, NUL, and control characters.
//! - Iteratively (non-recursively) rejects duplicate folder IDs, dangling parent
//!   references, cycles, and excessive folder depth.
//! - Validates all counts and byte lengths against hard caps AND remaining slice
//!   length BEFORE allocating.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use aes_gcm::aead::{array::Array, Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use veil_core::{ResourceId, WorkspaceId, MAX_ID_LEN};
use zeroize::{Zeroize, Zeroizing};

use crate::blob_stream::OpaqueBlobName;
use crate::error::{CryptoError, Result};

/// Wire magic for sealed workspace manifests.
const MANIFEST_MAGIC: &[u8; 8] = b"VEILMANF";
/// Current wire format version.
const MANIFEST_VERSION: u8 = 1;
/// Domain separation prefix for AEAD AAD.
const DOMAIN_MANIFEST_AAD: &[u8] = b"veil-workspace-manifest-v1";
/// Nonce length in bytes (AES-256-GCM 96-bit).
const NONCE_LEN: usize = 12;
/// Tag length in bytes (AES-256-GCM 128-bit).
const TAG_LEN: usize = 16;
/// Fixed preamble length: magic(8) + ver(1) + nonce(12).
const PREAMBLE_LEN: usize = 8 + 1 + NONCE_LEN;

/// Hard cap on folder entries per manifest.
pub const MAX_FOLDERS: usize = 10_000;
/// Hard cap on file entries per manifest.
pub const MAX_FILES: usize = 100_000;
/// Hard cap on custom attributes per file entry.
pub const MAX_ATTRIBUTES_PER_FILE: usize = 64;
/// Hard cap on folder nesting depth (root folder = depth 1).
pub const MAX_FOLDER_DEPTH: usize = 64;
/// Hard cap on virtual path byte length.
pub const MAX_PATH_LEN: usize = 4096;
/// Hard cap on a single path segment byte length.
pub const MAX_SEGMENT_LEN: usize = 255;
/// Hard cap on a folder ID or folder name byte length. Delegates to the shared
/// canonical identifier cap so it can never drift from `veil_core::validate`.
pub const MAX_FOLDER_ID_LEN: usize = MAX_ID_LEN;
/// Hard cap on a folder display name byte length.
pub const MAX_FOLDER_NAME_LEN: usize = 255;
/// Hard cap on attribute key length in bytes.
pub const MAX_ATTR_KEY_LEN: usize = 128;
/// Hard cap on attribute value length in bytes.
pub const MAX_ATTR_VAL_LEN: usize = 1024;
/// Hard cap on encoded manifest plaintext size (32 MiB).
pub const MAX_MANIFEST_PLAINTEXT_LEN: usize = 32 * 1024 * 1024;

/// Contextual binding authenticated into the manifest AEAD AAD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestContext {
    /// Workspace identifier.
    pub workspace_id: WorkspaceId,
    /// Workspace key epoch (`WKEK_v`) version.
    pub wk_version: u64,
    /// Monotonic manifest revision.
    pub manifest_revision: u64,
}

impl ManifestContext {
    /// Construct a new manifest AEAD context.
    #[must_use]
    pub fn new(workspace_id: WorkspaceId, wk_version: u64, manifest_revision: u64) -> Self {
        Self {
            workspace_id,
            wk_version,
            manifest_revision,
        }
    }
}

/// Validated folder identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FolderId(String);

impl FolderId {
    /// Validate and construct a folder identifier by delegating to the shared
    /// canonical identifier validator [`veil_core::validate`], which rejects
    /// empty, overlong, ASCII control characters, whitespace, path separators
    /// (`/` and `\`), degenerate all-dot identifiers (`.`, `..`), and Unicode
    /// Cf/Zl/Zp/Cc characters (zero-width, bidi-override, BOM).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidManifest`] when the shared validator
    /// rejects the raw candidate.
    pub fn new(raw: &str) -> Result<Self> {
        veil_core::validate("FolderId", raw)
            .map_err(|_| CryptoError::InvalidManifest("invalid folder_id"))?;
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the raw folder identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated normalized relative virtual path.
///
/// Rejects leading/trailing `/`, empty segments (`//`), `.`, `..`, Windows `\`
/// separators, NUL, control characters, and Unicode invisible/bidi-override
/// spoofing characters.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtualPath(String);

impl Drop for VirtualPath {
    fn drop(&mut self) {
        // Zeroize the plaintext path backing buffer on drop.
        self.0.zeroize();
    }
}

/// Returns `true` for Unicode code points that are invisible, zero-width,
/// bidi-override, or line/paragraph-direction characters that could enable
/// terminal/log injection or display spoofing in downstream consumers.
///
/// Covers:
/// - `\u{200B}..=\u{200F}` — zero-width space/joiner, ZWNJ/ZWJ, LRM/RLM marks
/// - `\u{202A}..=\u{202E}` — bidi embedding/override controls
/// - `\u{2066}..=\u{2069}` — bidi isolate controls
/// - `\u{FEFF}` — byte-order mark / zero-width no-break space
fn is_invisible_or_bidi(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        | '\u{FEFF}')
}

impl VirtualPath {
    /// Validate and construct a virtual path.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidManifest`] or [`CryptoError::CapExceeded`].
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Err(CryptoError::InvalidManifest("empty virtual path"));
        }
        if raw.len() > MAX_PATH_LEN {
            return Err(CryptoError::CapExceeded("virtual path length"));
        }
        if raw.contains('\\') {
            return Err(CryptoError::InvalidManifest("backslash separator in path"));
        }
        if raw
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
        {
            return Err(CryptoError::InvalidManifest(
                "control or invisible/bidi character in path",
            ));
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(CryptoError::InvalidManifest(
                "path must not start or end with '/'",
            ));
        }
        let mut depth = 0usize;
        for seg in raw.split('/') {
            if seg.is_empty() {
                return Err(CryptoError::InvalidManifest("empty segment in path"));
            }
            if seg == "." || seg == ".." {
                return Err(CryptoError::InvalidManifest("path traversal segment"));
            }
            if seg.len() > MAX_SEGMENT_LEN {
                return Err(CryptoError::CapExceeded("path segment length"));
            }
            depth += 1;
            if depth > MAX_FOLDER_DEPTH + 1 {
                return Err(CryptoError::CapExceeded("virtual path depth"));
            }
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the validated virtual path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VirtualPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Folder node inside a [`WorkspaceManifest`].
///
/// Zero-knowledge debug policy: does NOT derive `Debug`; the hand-written
/// [`fmt::Debug`] impl emits only field names/lengths, never the plaintext
/// folder `name`.
#[derive(Clone, PartialEq, Eq)]
pub struct FolderEntry {
    /// Unique folder ID within the workspace manifest.
    pub id: FolderId,
    /// Optional parent folder ID (`None` for root-level folders).
    pub parent_id: Option<FolderId>,
    /// Client-only folder display name.
    pub name: String,
}

impl Drop for FolderEntry {
    fn drop(&mut self) {
        // Zeroize the plaintext display name on drop (mirrors
        // `DocumentMetadata` in `blob_stream`).
        self.name.zeroize();
    }
}

impl fmt::Debug for FolderEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FolderEntry")
            .field("id", &self.id)
            .field("has_parent", &self.parent_id.is_some())
            .field("name_len", &self.name.len())
            .finish()
    }
}

/// File entry inside a [`WorkspaceManifest`].
///
/// Zero-knowledge debug policy: does NOT derive `Debug`; the hand-written
/// [`fmt::Debug`] impl emits only field names/lengths/counts, never the
/// plaintext virtual `path` or attribute values.
#[derive(Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Opaque document resource identifier.
    pub resource_id: ResourceId,
    /// Canonical opaque blind-storage blob name.
    pub opaque_blob_id: OpaqueBlobName,
    /// Optional parent folder ID.
    pub folder_id: Option<FolderId>,
    /// Relative virtual path inside the workspace.
    pub path: VirtualPath,
    /// Bounded key/value attributes (e.g. direct share refs).
    pub attributes: BTreeMap<String, String>,
}

impl Drop for FileEntry {
    fn drop(&mut self) {
        // Zeroize every plaintext attribute key and value on drop (mirrors
        // `DocumentMetadata` in `blob_stream`). Taking ownership of the map
        // scrubs both keys and values in place before dropping them without
        // re-collecting into a new `BTreeMap`.
        for (mut k, mut v) in std::mem::take(&mut self.attributes) {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl fmt::Debug for FileEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileEntry")
            .field("resource_id", &self.resource_id)
            .field("opaque_blob_id", &self.opaque_blob_id)
            .field("has_folder", &self.folder_id.is_some())
            .field("path_len", &self.path.as_str().len())
            .field("attributes_count", &self.attributes.len())
            .finish()
    }
}

/// Encrypted client-side folder tree and file directory for a workspace.
///
/// Zero-knowledge debug policy: does NOT derive `Debug`; the hand-written
/// [`fmt::Debug`] impl emits only counts, never plaintext folder names,
/// virtual paths, or attribute values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WorkspaceManifest {
    /// Folder nodes.
    pub folders: Vec<FolderEntry>,
    /// File entries.
    pub files: Vec<FileEntry>,
}

impl fmt::Debug for WorkspaceManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceManifest")
            .field("folders_count", &self.folders.len())
            .field("files_count", &self.files.len())
            .finish()
    }
}

impl WorkspaceManifest {
    /// Validate all folder/file invariants iteratively (zero recursion).
    ///
    /// Rejects duplicate folder IDs, dangling parent references, self-cycles,
    /// multi-node cycles, excessive folder depth, invalid folder names,
    /// invalid virtual paths, and oversized attribute maps.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidManifest`] or [`CryptoError::CapExceeded`].
    pub fn validate(&self) -> Result<()> {
        if self.folders.len() > MAX_FOLDERS {
            return Err(CryptoError::CapExceeded("manifest folder count"));
        }
        if self.files.len() > MAX_FILES {
            return Err(CryptoError::CapExceeded("manifest file count"));
        }

        // Index folders and reject duplicates + validate folder IDs/names.
        let mut index_by_id: HashMap<&str, usize> = HashMap::with_capacity(self.folders.len());
        let mut seen_ids: HashSet<&str> = HashSet::with_capacity(self.folders.len());
        for (idx, folder) in self.folders.iter().enumerate() {
            let _ = FolderId::new(folder.id.as_str())?;
            validate_plain_text(
                &folder.name,
                MAX_FOLDER_NAME_LEN,
                "folder name",
                EmptyPolicy::RejectEmpty,
                SeparatorPolicy::RejectPathSeparators,
            )?;
            if folder.name == "." || folder.name == ".." {
                return Err(CryptoError::InvalidManifest("degenerate folder name"));
            }
            if !seen_ids.insert(folder.id.as_str()) {
                return Err(CryptoError::InvalidManifest("duplicate folder id"));
            }
            index_by_id.insert(folder.id.as_str(), idx);
        }

        // Resolve parent indices and reject dangling parents and self-cycles.
        let mut parent_idx: Vec<Option<usize>> = Vec::with_capacity(self.folders.len());
        for (idx, folder) in self.folders.iter().enumerate() {
            match &folder.parent_id {
                None => parent_idx.push(None),
                Some(pid) => {
                    let Some(&p) = index_by_id.get(pid.as_str()) else {
                        return Err(CryptoError::InvalidManifest("dangling parent folder id"));
                    };
                    if p == idx {
                        return Err(CryptoError::InvalidManifest("folder cycle detected"));
                    }
                    parent_idx.push(Some(p));
                }
            }
        }

        // Iterative DFS cycle and depth check:
        // state: 0 = unvisited, 1 = visiting (on active chain), 2 = visited.
        let mut state: Vec<u8> = vec![0u8; self.folders.len()];
        let mut depths: Vec<usize> = vec![0usize; self.folders.len()];
        let mut chain: Vec<usize> = Vec::new();

        for start in 0..self.folders.len() {
            if state[start] == 2 {
                continue;
            }
            chain.clear();
            let mut cur = Some(start);
            let mut base_depth = 0usize;

            while let Some(node) = cur {
                match state[node] {
                    1 => return Err(CryptoError::InvalidManifest("folder cycle detected")),
                    2 => {
                        base_depth = depths[node];
                        break;
                    }
                    _ => {
                        state[node] = 1;
                        chain.push(node);
                        if chain.len() > MAX_FOLDER_DEPTH {
                            return Err(CryptoError::CapExceeded("folder depth"));
                        }
                        cur = parent_idx[node];
                    }
                }
            }

            let mut d = base_depth;
            while let Some(node) = chain.pop() {
                d = d
                    .checked_add(1)
                    .ok_or(CryptoError::CapExceeded("folder depth"))?;
                if d > MAX_FOLDER_DEPTH {
                    return Err(CryptoError::CapExceeded("folder depth"));
                }
                depths[node] = d;
                state[node] = 2;
            }
        }

        // Validate file entries.
        for file in &self.files {
            let _ = VirtualPath::parse(file.path.as_str())?;
            let _ = OpaqueBlobName::parse(file.opaque_blob_id.as_str())?;
            if let Some(fid) = &file.folder_id {
                if !index_by_id.contains_key(fid.as_str()) {
                    return Err(CryptoError::InvalidManifest("dangling file folder_id"));
                }
            }
            if file.attributes.len() > MAX_ATTRIBUTES_PER_FILE {
                return Err(CryptoError::CapExceeded("file attributes count"));
            }
            for (k, v) in &file.attributes {
                // Attribute keys must reject path separators; attribute values
                // legitimately carry `/` (e.g. share refs) and must not.
                validate_plain_text(
                    k,
                    MAX_ATTR_KEY_LEN,
                    "attribute key",
                    EmptyPolicy::RejectEmpty,
                    SeparatorPolicy::RejectPathSeparators,
                )?;
                validate_plain_text(
                    v,
                    MAX_ATTR_VAL_LEN,
                    "attribute value",
                    EmptyPolicy::AllowEmpty,
                    SeparatorPolicy::AllowPathSeparators,
                )?;
            }
        }

        Ok(())
    }
}

/// Policy controlling whether an empty string is accepted by [`validate_plain_text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyPolicy {
    RejectEmpty,
    AllowEmpty,
}

/// Policy controlling whether `/` and `\` path separators are rejected by [`validate_plain_text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeparatorPolicy {
    RejectPathSeparators,
    AllowPathSeparators,
}

fn validate_plain_text(
    value: &str,
    max_len: usize,
    field: &'static str,
    empty_policy: EmptyPolicy,
    separator_policy: SeparatorPolicy,
) -> Result<()> {
    if empty_policy == EmptyPolicy::RejectEmpty && value.is_empty() {
        return Err(CryptoError::InvalidManifest(field));
    }
    if value.len() > max_len {
        return Err(CryptoError::CapExceeded(field));
    }
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(CryptoError::InvalidManifest(
            "control or invisible/bidi character in manifest field",
        ));
    }
    if separator_policy == SeparatorPolicy::RejectPathSeparators
        && (value.contains('/') || value.contains('\\'))
    {
        return Err(CryptoError::InvalidManifest(
            "path separator in manifest field",
        ));
    }
    Ok(())
}

fn build_manifest_aad(nonce: &[u8; NONCE_LEN], ctx: &ManifestContext) -> Result<Vec<u8>> {
    let ws_bytes = ctx.workspace_id.as_str().as_bytes();
    let ws_len = u32::try_from(ws_bytes.len())
        .map_err(|_| CryptoError::CapExceeded("workspace_id length"))?;
    let mut aad =
        Vec::with_capacity(DOMAIN_MANIFEST_AAD.len() + 1 + NONCE_LEN + 8 + 8 + 4 + ws_bytes.len());
    aad.extend_from_slice(DOMAIN_MANIFEST_AAD);
    aad.push(MANIFEST_VERSION);
    aad.extend_from_slice(nonce);
    aad.extend_from_slice(&ctx.wk_version.to_be_bytes());
    aad.extend_from_slice(&ctx.manifest_revision.to_be_bytes());
    aad.extend_from_slice(&ws_len.to_be_bytes());
    aad.extend_from_slice(ws_bytes);
    Ok(aad)
}

fn write_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| CryptoError::CapExceeded("field length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Compute the exact encoded plaintext length of a validated manifest WITHOUT
/// allocating, so [`encode_manifest`] can pre-size its `Zeroizing` buffer to
/// the final length and never leave unzeroized reallocation copies of the
/// plaintext on the heap.
///
/// # Errors
///
/// Returns [`CryptoError::CapExceeded`] on any arithmetic overflow or when the
/// exact length exceeds [`MAX_MANIFEST_PLAINTEXT_LEN`].
fn encoded_manifest_len(manifest: &WorkspaceManifest) -> Result<usize> {
    // Fail closed if either collection cannot be represented as a u32 count.
    if manifest.folders.len() > u32::MAX as usize || manifest.files.len() > u32::MAX as usize {
        return Err(CryptoError::CapExceeded("manifest count"));
    }

    let mut total: usize = 4 + 4; // folder_count + file_count (u32 each)
    for folder in &manifest.folders {
        // len(4) + id bytes + parent_flag(1) + optional len(4) + parent bytes
        // + len(4) + name bytes
        let parent_bytes = folder
            .parent_id
            .as_ref()
            .map_or(0, |pid| 4 + pid.as_str().len());
        let folder_len = 4usize
            .checked_add(folder.id.as_str().len())
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_add(parent_bytes))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(folder.name.len()))
            .ok_or(CryptoError::CapExceeded("manifest plaintext size"))?;
        total = total
            .checked_add(folder_len)
            .ok_or(CryptoError::CapExceeded("manifest plaintext size"))?;
    }
    for file in &manifest.files {
        // len(4)+res + len(4)+blob + folder_flag(1) + optional len(4)+folder
        // + len(4)+path + attr_count(4) + per-attr len(4)+key + len(4)+val
        let folder_bytes = file
            .folder_id
            .as_ref()
            .map_or(0, |fid| 4 + fid.as_str().len());
        let mut file_len: usize = 4usize
            .checked_add(file.resource_id.as_str().len())
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(file.opaque_blob_id.as_str().len()))
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_add(folder_bytes))
            .and_then(|v| v.checked_add(4))
            .and_then(|v| v.checked_add(file.path.as_str().len()))
            .and_then(|v| v.checked_add(4))
            .ok_or(CryptoError::CapExceeded("manifest plaintext size"))?;
        for (k, v) in &file.attributes {
            file_len = file_len
                .checked_add(8 + k.len() + v.len())
                .ok_or(CryptoError::CapExceeded("manifest plaintext size"))?;
        }
        total = total
            .checked_add(file_len)
            .ok_or(CryptoError::CapExceeded("manifest plaintext size"))?;
    }
    if total > MAX_MANIFEST_PLAINTEXT_LEN {
        return Err(CryptoError::CapExceeded("manifest plaintext size"));
    }
    Ok(total)
}

fn encode_manifest(manifest: &WorkspaceManifest) -> Result<Zeroizing<Vec<u8>>> {
    manifest.validate()?;
    // Pre-size the buffer to the exact final length so no reallocation ever
    // abandons an unzeroized copy of the plaintext on the heap.
    let exact_len = encoded_manifest_len(manifest)?;
    let mut out = Zeroizing::new(Vec::with_capacity(exact_len));
    let folder_count = u32::try_from(manifest.folders.len())
        .map_err(|_| CryptoError::CapExceeded("folder count"))?;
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

    let file_count =
        u32::try_from(manifest.files.len()).map_err(|_| CryptoError::CapExceeded("file count"))?;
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
            .map_err(|_| CryptoError::CapExceeded("attributes count"))?;
        out.extend_from_slice(&attr_count.to_be_bytes());
        for (k, v) in &file.attributes {
            write_len_prefixed(&mut out, k.as_bytes())?;
            write_len_prefixed(&mut out, v.as_bytes())?;
        }
    }

    if out.len() != exact_len || out.len() > MAX_MANIFEST_PLAINTEXT_LEN {
        return Err(CryptoError::CapExceeded("manifest plaintext size"));
    }
    Ok(out)
}

fn read_slice<'a>(cursor: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    if cursor.len() < len {
        return Err(CryptoError::InvalidManifest("truncated manifest payload"));
    }
    let (head, tail) = cursor.split_at(len);
    *cursor = tail;
    Ok(head)
}

fn read_u32_be(cursor: &mut &[u8]) -> Result<u32> {
    let raw = read_slice(cursor, 4)?;
    let arr: [u8; 4] = raw
        .try_into()
        .map_err(|_| CryptoError::InvalidManifest("u32 width mismatch"))?;
    Ok(u32::from_be_bytes(arr))
}

fn read_string_bounded(cursor: &mut &[u8], max_len: usize, field: &'static str) -> Result<String> {
    let raw_len = read_u32_be(cursor)?;
    let len = usize::try_from(raw_len).map_err(|_| CryptoError::CapExceeded(field))?;
    if len > max_len {
        return Err(CryptoError::CapExceeded(field));
    }
    if len > cursor.len() {
        return Err(CryptoError::InvalidManifest(
            "length exceeds remaining slice",
        ));
    }
    let slice = read_slice(cursor, len)?;
    let s =
        std::str::from_utf8(slice).map_err(|_| CryptoError::InvalidManifest("non-UTF-8 string"))?;
    Ok(s.to_owned())
}

/// Strictly deserialize a manifest plaintext slice, checking every count and
/// byte length against hard caps AND remaining slice length BEFORE allocation.
///
/// # Errors
///
/// Returns [`CryptoError::CapExceeded`] or [`CryptoError::InvalidManifest`].
pub fn decode_manifest_bounded(bytes: &[u8]) -> Result<WorkspaceManifest> {
    if bytes.len() > MAX_MANIFEST_PLAINTEXT_LEN {
        return Err(CryptoError::CapExceeded("manifest plaintext size"));
    }
    let mut cursor = bytes;
    let folder_count = usize::try_from(read_u32_be(&mut cursor)?)
        .map_err(|_| CryptoError::CapExceeded("folder count"))?;
    if folder_count > MAX_FOLDERS {
        return Err(CryptoError::CapExceeded("manifest folder count"));
    }
    // Minimum encoded bytes per folder: id_len(4) + parent_flag(1) + name_len(4) = 9.
    if folder_count.saturating_mul(9) > cursor.len() {
        return Err(CryptoError::InvalidManifest(
            "folder count exceeds remaining bytes",
        ));
    }
    let mut folders = Vec::with_capacity(folder_count);
    for _ in 0..folder_count {
        let id_raw = read_string_bounded(&mut cursor, MAX_FOLDER_ID_LEN, "folder_id")?;
        let has_parent = read_slice(&mut cursor, 1)?[0];
        let parent_id = match has_parent {
            0 => None,
            1 => Some(FolderId::new(&read_string_bounded(
                &mut cursor,
                MAX_FOLDER_ID_LEN,
                "parent_id",
            )?)?),
            _ => return Err(CryptoError::InvalidManifest("invalid parent flag")),
        };
        let name = read_string_bounded(&mut cursor, MAX_FOLDER_NAME_LEN, "folder name")?;
        folders.push(FolderEntry {
            id: FolderId::new(&id_raw)?,
            parent_id,
            name,
        });
    }

    let file_count = usize::try_from(read_u32_be(&mut cursor)?)
        .map_err(|_| CryptoError::CapExceeded("file count"))?;
    if file_count > MAX_FILES {
        return Err(CryptoError::CapExceeded("manifest file count"));
    }
    // Minimum encoded bytes per file: res(4)+blob(4)+folder_flag(1)+path(4)+attr_count(4)=17.
    if file_count.saturating_mul(17) > cursor.len() {
        return Err(CryptoError::InvalidManifest(
            "file count exceeds remaining bytes",
        ));
    }
    let mut files = Vec::with_capacity(file_count);
    for _ in 0..file_count {
        let res_raw = read_string_bounded(&mut cursor, MAX_ID_LEN, "resource_id")?;
        let blob_raw = read_string_bounded(
            &mut cursor,
            crate::blob_stream::BLOB_NAME_LEN,
            "opaque_blob_id",
        )?;
        let has_folder = read_slice(&mut cursor, 1)?[0];
        let folder_id = match has_folder {
            0 => None,
            1 => Some(FolderId::new(&read_string_bounded(
                &mut cursor,
                MAX_FOLDER_ID_LEN,
                "file folder_id",
            )?)?),
            _ => return Err(CryptoError::InvalidManifest("invalid folder flag")),
        };
        let path_raw = read_string_bounded(&mut cursor, MAX_PATH_LEN, "virtual path")?;
        let attr_count = usize::try_from(read_u32_be(&mut cursor)?)
            .map_err(|_| CryptoError::CapExceeded("attributes count"))?;
        if attr_count > MAX_ATTRIBUTES_PER_FILE {
            return Err(CryptoError::CapExceeded("file attributes count"));
        }
        // Minimum encoded bytes per attribute: key_len(4) + val_len(4) = 8.
        if attr_count.saturating_mul(8) > cursor.len() {
            return Err(CryptoError::InvalidManifest(
                "attribute count exceeds remaining bytes",
            ));
        }
        let mut attributes = BTreeMap::new();
        for _ in 0..attr_count {
            let k = read_string_bounded(&mut cursor, MAX_ATTR_KEY_LEN, "attribute key")?;
            let v = read_string_bounded(&mut cursor, MAX_ATTR_VAL_LEN, "attribute value")?;
            if attributes.insert(k, v).is_some() {
                return Err(CryptoError::InvalidManifest("duplicate attribute key"));
            }
        }
        files.push(FileEntry {
            resource_id: ResourceId::new(&res_raw)?,
            opaque_blob_id: OpaqueBlobName::parse(&blob_raw)?,
            folder_id,
            path: VirtualPath::parse(&path_raw)?,
            attributes,
        });
    }

    if !cursor.is_empty() {
        return Err(CryptoError::InvalidManifest(
            "trailing bytes in manifest plaintext",
        ));
    }

    let manifest = WorkspaceManifest { folders, files };
    manifest.validate()?;
    Ok(manifest)
}

/// Seal a validated [`WorkspaceManifest`] with AES-256-GCM binding
/// `(workspace_id, wk_version, manifest_revision)` into the AEAD AAD.
///
/// # Errors
///
/// Returns an error if validation fails or OS randomness is unavailable.
pub fn seal_manifest(
    wkek: &[u8; 32],
    ctx: &ManifestContext,
    manifest: &WorkspaceManifest,
) -> Result<Vec<u8>> {
    let plaintext = encode_manifest(manifest)?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::RngFailure)?;
    let aad = build_manifest_aad(&nonce, ctx)?;
    // Derive the AEAD cipher directly from the key slice (no `Array` stack
    // copy of the WKEK).
    let cipher = Aes256Gcm::new_from_slice(wkek).map_err(|_| CryptoError::KeyDerivationFailed)?;
    let ct = cipher
        .encrypt(
            &Array::from(nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let mut out = Vec::with_capacity(PREAMBLE_LEN + ct.len());
    out.extend_from_slice(MANIFEST_MAGIC);
    out.push(MANIFEST_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open, authenticate, deserialize with hard caps, and iteratively validate a
/// sealed [`WorkspaceManifest`] against the caller-supplied `expected_ctx`.
///
/// # Errors
///
/// Fails closed on bad framing, AAD swap/tampering, oversized caps, invalid
/// paths, duplicate folder IDs, dangling parents, cycles, or excessive depth.
pub fn open_manifest(
    wkek: &[u8; 32],
    expected_ctx: &ManifestContext,
    sealed: &[u8],
) -> Result<WorkspaceManifest> {
    if sealed.len() < PREAMBLE_LEN + TAG_LEN {
        return Err(CryptoError::InvalidManifest("truncated sealed manifest"));
    }
    let max_sealed = PREAMBLE_LEN
        .checked_add(MAX_MANIFEST_PLAINTEXT_LEN)
        .and_then(|v| v.checked_add(TAG_LEN))
        .ok_or(CryptoError::CapExceeded("sealed manifest size overflow"))?;
    if sealed.len() > max_sealed {
        return Err(CryptoError::CapExceeded("sealed manifest size"));
    }
    if &sealed[..MANIFEST_MAGIC.len()] != MANIFEST_MAGIC {
        return Err(CryptoError::InvalidManifest("invalid manifest magic"));
    }
    if sealed[MANIFEST_MAGIC.len()] != MANIFEST_VERSION {
        return Err(CryptoError::InvalidManifest("unsupported manifest version"));
    }
    let nonce: [u8; NONCE_LEN] = sealed[MANIFEST_MAGIC.len() + 1..PREAMBLE_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidManifest("invalid nonce length"))?;
    let ct = &sealed[PREAMBLE_LEN..];
    let aad = build_manifest_aad(&nonce, expected_ctx)?;
    // Derive the AEAD cipher directly from the key slice (no `Array` stack
    // copy of the WKEK).
    let cipher = Aes256Gcm::new_from_slice(wkek).map_err(|_| CryptoError::KeyDerivationFailed)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(&Array::from(nonce), Payload { msg: ct, aad: &aad })
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    decode_manifest_bounded(&plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> Result<WorkspaceManifest> {
        let root_id = FolderId::new("fld-root")?;
        let child_id = FolderId::new("fld-sub")?;
        let mut attrs = BTreeMap::new();
        attrs.insert("share".to_owned(), "team".to_owned());
        Ok(WorkspaceManifest {
            folders: vec![
                FolderEntry {
                    id: root_id.clone(),
                    parent_id: None,
                    name: "Finance".to_owned(),
                },
                FolderEntry {
                    id: child_id.clone(),
                    parent_id: Some(root_id),
                    name: "2026".to_owned(),
                },
            ],
            files: vec![FileEntry {
                resource_id: ResourceId::new("res-1")?,
                opaque_blob_id: OpaqueBlobName::random()?,
                folder_id: Some(child_id),
                path: VirtualPath::parse("Finance/2026/budget.xlsx")?,
                attributes: attrs,
            }],
        })
    }

    #[test]
    fn seal_open_round_trip_and_context_swap_fails() -> Result<()> {
        let wkek = [0x24u8; 32];
        let ctx = ManifestContext::new(WorkspaceId::new("ws-1")?, 3, 12);
        let manifest = sample_manifest()?;
        let sealed = seal_manifest(&wkek, &ctx, &manifest)?;

        let opened = open_manifest(&wkek, &ctx, &sealed)?;
        assert_eq!(opened, manifest);

        // Swap workspace_id, wk_version, manifest_revision — all must fail.
        let wrong_ws = ManifestContext::new(WorkspaceId::new("ws-2")?, 3, 12);
        let wrong_wk = ManifestContext::new(WorkspaceId::new("ws-1")?, 4, 12);
        let wrong_rev = ManifestContext::new(WorkspaceId::new("ws-1")?, 3, 13);
        assert!(open_manifest(&wkek, &wrong_ws, &sealed).is_err());
        assert!(open_manifest(&wkek, &wrong_wk, &sealed).is_err());
        assert!(open_manifest(&wkek, &wrong_rev, &sealed).is_err());

        // Single-byte tamper must fail.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        assert!(open_manifest(&wkek, &ctx, &tampered).is_err());
        Ok(())
    }

    #[test]
    fn debug_output_redacts_folder_names_paths_and_attributes() -> Result<()> {
        let manifest = sample_manifest()?;
        let debug = format!("{manifest:?}");
        assert!(
            !debug.contains("Finance"),
            "Debug leaked plaintext folder name: {debug}"
        );
        assert!(
            !debug.contains("budget.xlsx"),
            "Debug leaked plaintext virtual path: {debug}"
        );
        assert!(
            !debug.contains("share"),
            "Debug leaked plaintext attribute key/value: {debug}"
        );
        assert!(
            !debug.contains("team"),
            "Debug leaked plaintext attribute value: {debug}"
        );

        let folder_debug = format!("{:?}", manifest.folders[0]);
        assert!(
            !folder_debug.contains("Finance"),
            "FolderEntry Debug leaked plaintext name: {folder_debug}"
        );
        assert!(folder_debug.contains("name_len"));

        let file_debug = format!("{:?}", manifest.files[0]);
        assert!(
            !file_debug.contains("budget.xlsx"),
            "FileEntry Debug leaked plaintext path: {file_debug}"
        );
        assert!(file_debug.contains("path_len"));
        assert!(file_debug.contains("attributes_count"));
        Ok(())
    }

    #[test]
    fn cross_manifest_aad_swap_fails_closed() -> Result<()> {
        let wkek = [0x5cu8; 32];
        let ctx_a = ManifestContext::new(WorkspaceId::new("ws-a")?, 1, 10);
        let ctx_b = ManifestContext::new(WorkspaceId::new("ws-b")?, 2, 20);
        let manifest_a = sample_manifest()?;
        let manifest_b = sample_manifest()?;

        let sealed_a = seal_manifest(&wkek, &ctx_a, &manifest_a)?;
        let sealed_b = seal_manifest(&wkek, &ctx_b, &manifest_b)?;

        // Swapping the workspace_id AAD component must fail.
        let swapped_ws = ManifestContext::new(WorkspaceId::new("ws-b")?, 1, 10);
        assert!(matches!(
            open_manifest(&wkek, &swapped_ws, &sealed_a),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Swapping the wk_version AAD component must fail.
        let swapped_wk = ManifestContext::new(WorkspaceId::new("ws-a")?, 2, 10);
        assert!(matches!(
            open_manifest(&wkek, &swapped_wk, &sealed_a),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Swapping the manifest_revision AAD component must fail.
        let swapped_rev = ManifestContext::new(WorkspaceId::new("ws-a")?, 1, 11);
        assert!(matches!(
            open_manifest(&wkek, &swapped_rev, &sealed_a),
            Err(CryptoError::AuthenticationFailed)
        ));

        // Splicing manifest B's ciphertext onto manifest A's framing must fail
        // (its AAD binds B's nonce, so B's payload cannot authenticate under A).
        let spliced: Vec<u8> = sealed_a[..PREAMBLE_LEN]
            .iter()
            .copied()
            .chain(sealed_b[PREAMBLE_LEN..].iter().copied())
            .collect();
        assert!(matches!(
            open_manifest(&wkek, &ctx_a, &spliced),
            Err(CryptoError::AuthenticationFailed)
        ));

        // A fully valid sealed manifest still opens under its own context.
        let opened = open_manifest(&wkek, &ctx_a, &sealed_a)?;
        assert_eq!(opened, manifest_a);
        Ok(())
    }

    #[test]
    fn rejects_bad_paths_and_windows_separators() {
        for bad in [
            "",
            "/leading",
            "trailing/",
            "a//b",
            "../escape",
            "a/../b",
            "a/./b",
            "a\\b",
            "dir\\file.txt",
            "bad\0name",
            "bad\nname",
        ] {
            assert!(
                VirtualPath::parse(bad).is_err(),
                "accepted invalid virtual path: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_folders_dangling_parents_cycles_and_depth() -> Result<()> {
        // Duplicate IDs.
        let dup = WorkspaceManifest {
            folders: vec![
                FolderEntry {
                    id: FolderId::new("f1")?,
                    parent_id: None,
                    name: "A".to_owned(),
                },
                FolderEntry {
                    id: FolderId::new("f1")?,
                    parent_id: None,
                    name: "B".to_owned(),
                },
            ],
            files: vec![],
        };
        assert!(dup.validate().is_err());

        // Dangling parent.
        let dangling = WorkspaceManifest {
            folders: vec![FolderEntry {
                id: FolderId::new("f1")?,
                parent_id: Some(FolderId::new("missing")?),
                name: "A".to_owned(),
            }],
            files: vec![],
        };
        assert!(dangling.validate().is_err());

        // Two-node cycle.
        let cycle = WorkspaceManifest {
            folders: vec![
                FolderEntry {
                    id: FolderId::new("f1")?,
                    parent_id: Some(FolderId::new("f2")?),
                    name: "A".to_owned(),
                },
                FolderEntry {
                    id: FolderId::new("f2")?,
                    parent_id: Some(FolderId::new("f1")?),
                    name: "B".to_owned(),
                },
            ],
            files: vec![],
        };
        assert!(cycle.validate().is_err());

        // Excessive depth (MAX_FOLDER_DEPTH + 1).
        let mut deep_folders = Vec::new();
        for i in 0..=MAX_FOLDER_DEPTH {
            let id = FolderId::new(&format!("d-{i}"))?;
            let parent_id = if i == 0 {
                None
            } else {
                Some(FolderId::new(&format!("d-{}", i - 1))?)
            };
            deep_folders.push(FolderEntry {
                id,
                parent_id,
                name: format!("L{i}"),
            });
        }
        let deep = WorkspaceManifest {
            folders: deep_folders,
            files: vec![],
        };
        assert!(matches!(
            deep.validate(),
            Err(CryptoError::CapExceeded("folder depth"))
        ));
        Ok(())
    }

    #[test]
    fn rejects_bidi_zero_width_and_bom_in_paths_and_plain_text() -> Result<()> {
        // Each range: zero-width/bidi marks, bidi embedding/override, bidi
        // isolates, and the BOM must be rejected in virtual paths.
        let spoofed = [
            "a\u{200B}b/c.txt", // zero-width space
            "a\u{200E}b/c.txt", // left-to-right mark
            "a\u{202E}b/c.txt", // bidi override
            "a\u{2067}b/c.txt", // bidi isolate
            "a\u{FEFF}b/c.txt", // BOM
        ];
        for raw in spoofed {
            assert!(
                VirtualPath::parse(raw).is_err(),
                "accepted invisible/bidi path: {raw:?}"
            );
        }

        // Folder IDs are ASCII-only via veil_core::validate, so the same
        // spoofing characters must be rejected there too.
        for bad_id in [
            "f\u{200B}1",
            "f\u{202E}1",
            "f\u{2066}1",
            "f\u{FEFF}1",
            ".",
            "..",
        ] {
            assert!(
                FolderId::new(bad_id).is_err(),
                "accepted invalid folder id: {bad_id:?}"
            );
        }

        // validate_plain_text enforces the same invisible/bidi rejection.
        assert!(validate_plain_text(
            "a\u{200B}b",
            64,
            "field",
            EmptyPolicy::AllowEmpty,
            SeparatorPolicy::AllowPathSeparators,
        )
        .is_err());
        assert!(validate_plain_text(
            "a\u{202E}b",
            64,
            "field",
            EmptyPolicy::AllowEmpty,
            SeparatorPolicy::AllowPathSeparators,
        )
        .is_err());
        assert!(validate_plain_text(
            "a\u{2066}b",
            64,
            "field",
            EmptyPolicy::AllowEmpty,
            SeparatorPolicy::AllowPathSeparators,
        )
        .is_err());
        assert!(validate_plain_text(
            "a\u{FEFF}b",
            64,
            "field",
            EmptyPolicy::AllowEmpty,
            SeparatorPolicy::AllowPathSeparators,
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn rejects_degenerate_folder_names_and_enforces_attribute_separator_policy() -> Result<()> {
        // "." and ".." are rejected as folder names (path-traversal hazards).
        for name in [".", ".."] {
            let manifest = WorkspaceManifest {
                folders: vec![FolderEntry {
                    id: FolderId::new("f1")?,
                    parent_id: None,
                    name: name.to_owned(),
                }],
                files: vec![],
            };
            assert!(
                matches!(
                    manifest.validate(),
                    Err(CryptoError::InvalidManifest("degenerate folder name"))
                ),
                "accepted degenerate folder name: {name:?}"
            );
        }

        // Path separators (`/` and `\`) and traversal names in `FolderEntry::name`
        // must be rejected so folder display names cannot smuggle paths.
        for name in ["../escape", "a/b", "dir\\sub"] {
            let manifest = WorkspaceManifest {
                folders: vec![FolderEntry {
                    id: FolderId::new("f1")?,
                    parent_id: None,
                    name: name.to_owned(),
                }],
                files: vec![],
            };
            assert!(
                matches!(
                    manifest.validate(),
                    Err(CryptoError::InvalidManifest(
                        "path separator in manifest field"
                    ))
                ),
                "accepted folder name with path separator: {name:?}"
            );
        }

        // Attribute keys reject path separators; attribute values legitimately
        // carry them (e.g. share refs like "team/finance").
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("share/path".to_owned(), "team/finance".to_owned());
        let manifest = WorkspaceManifest {
            folders: vec![],
            files: vec![FileEntry {
                resource_id: ResourceId::new("res-1")?,
                opaque_blob_id: OpaqueBlobName::random()?,
                folder_id: None,
                path: VirtualPath::parse("file.txt")?,
                attributes: attrs,
            }],
        };
        assert!(
            manifest.validate().is_err(),
            "accepted `/` in attribute key"
        );

        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("share-ref".to_owned(), "team/finance/2026".to_owned());
        let manifest = WorkspaceManifest {
            folders: vec![],
            files: vec![FileEntry {
                resource_id: ResourceId::new("res-1")?,
                opaque_blob_id: OpaqueBlobName::random()?,
                folder_id: None,
                path: VirtualPath::parse("file.txt")?,
                attributes: attrs,
            }],
        };
        manifest.validate()?;

        // Attribute keys also reject Windows separators.
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("share\\path".to_owned(), "value".to_owned());
        let manifest = WorkspaceManifest {
            folders: vec![],
            files: vec![FileEntry {
                resource_id: ResourceId::new("res-1")?,
                opaque_blob_id: OpaqueBlobName::random()?,
                folder_id: None,
                path: VirtualPath::parse("file.txt")?,
                attributes: attrs,
            }],
        };
        assert!(
            manifest.validate().is_err(),
            "accepted `\\` in attribute key"
        );
        Ok(())
    }

    #[test]
    fn rejects_oversized_counts_before_allocation() -> Result<()> {
        // Craft header claiming exactly MAX_FOLDERS + 1 folders in just 4
        // bytes. Checked arithmetic makes any setup failure fail loudly
        // instead of silently changing the input under test.
        let huge_folders = u32::try_from(MAX_FOLDERS)
            .map_err(|_| CryptoError::CapExceeded("test setup: folder count"))
            .and_then(|v| {
                v.checked_add(1)
                    .ok_or(CryptoError::CapExceeded("test setup: folder count"))
            })?;
        assert!(matches!(
            decode_manifest_bounded(&huge_folders.to_be_bytes()),
            Err(CryptoError::CapExceeded("manifest folder count"))
        ));

        // The exact boundary case MAX_FOLDERS is accepted (the decoder then
        // fails only on the truncated payload, never on the count cap).
        let ok_folders = u32::try_from(MAX_FOLDERS)
            .map_err(|_| CryptoError::CapExceeded("test setup: folder count"))?;
        match decode_manifest_bounded(&ok_folders.to_be_bytes()) {
            Err(CryptoError::CapExceeded("manifest folder count")) => {
                return Err(CryptoError::InvalidManifest(
                    "boundary MAX_FOLDERS count was wrongly rejected",
                ))
            }
            Err(_) => {}
            Ok(_) => {
                return Err(CryptoError::InvalidManifest(
                    "empty-payload manifest unexpectedly decoded",
                ))
            }
        }

        // Craft header claiming 100 folders with zero payload bytes remaining.
        assert!(decode_manifest_bounded(&100u32.to_be_bytes()).is_err());

        // Craft folder count 0, file count MAX_FILES + 1.
        let huge_files = u32::try_from(MAX_FILES)
            .map_err(|_| CryptoError::CapExceeded("test setup: file count"))
            .and_then(|v| {
                v.checked_add(1)
                    .ok_or(CryptoError::CapExceeded("test setup: file count"))
            })?;
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&huge_files.to_be_bytes());
        assert!(matches!(
            decode_manifest_bounded(&buf),
            Err(CryptoError::CapExceeded("manifest file count"))
        ));

        // The exact boundary case MAX_FILES is accepted (fails only on the
        // truncated payload, never on the count cap).
        let ok_files = u32::try_from(MAX_FILES)
            .map_err(|_| CryptoError::CapExceeded("test setup: file count"))?;
        let mut buf = Vec::new();
        buf.extend_from_slice(&0u32.to_be_bytes());
        buf.extend_from_slice(&ok_files.to_be_bytes());
        match decode_manifest_bounded(&buf) {
            Err(CryptoError::CapExceeded("manifest file count")) => {
                return Err(CryptoError::InvalidManifest(
                    "boundary MAX_FILES count was wrongly rejected",
                ))
            }
            Err(_) => {}
            Ok(_) => {
                return Err(CryptoError::InvalidManifest(
                    "empty-payload manifest unexpectedly decoded",
                ))
            }
        }
        Ok(())
    }
}
