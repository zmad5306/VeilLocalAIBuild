use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use veil_core::WorkspaceId;
use veil_crypto::blob_stream::OpaqueBlobName;

use crate::backend::{StorageBackend, WriteCondition};
use crate::bounds::ResponseBounds;
use crate::error::{Result, StorageError};

use crate::address::BlobAddress;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

/// Atomic permission mode for workspace partition directories (umask-race free:
/// the mode is applied at `mkdirat` time via `DirBuilderExt::mode`).
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;

/// Permission mode for staged/published blob files.
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// Directory mode applied atomically at create time. Unix applies the exact
/// `0o700` mode via `DirBuilderExt::mode`; other platforms fall back to the
/// default secure mode.
fn dir_mode() -> u32 {
    #[cfg(unix)]
    {
        DIR_MODE
    }
    #[cfg(not(unix))]
    {
        0o700
    }
}

/// Raw `EEXIST` errno (kept here so the crate needs no extra libc surface).
#[cfg(unix)]
fn eexist_errno() -> i32 {
    libc::EEXIST
}

/// Raw `ELOOP` errno.
#[cfg(unix)]
fn eloop_errno() -> i32 {
    libc::ELOOP
}

/// Raw `ENOTDIR` errno.
#[cfg(unix)]
fn enotdir_errno() -> i32 {
    libc::ENOTDIR
}

/// Raw `EISDIR` errno.
#[cfg(unix)]
fn eisdir_errno() -> i32 {
    libc::EISDIR
}

/// Whether an I/O error carries one of the errno codes that deterministically
/// signals a path-traversal hazard (`ELOOP`/`ENOTDIR`/`EISDIR`).
fn is_path_traversal_errno(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(code) if code == eloop_errno() || code == enotdir_errno() || code == eisdir_errno()
        )
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// `O_NOFOLLOW` open flag: fail the open if the final component is a symlink.
#[cfg(unix)]
const NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// `O_NONBLOCK` open flag: never block on opening FIFOs/devices.
#[cfg(unix)]
const NONBLOCK: i32 = libc::O_NONBLOCK;

/// A blind local-filesystem storage backend.
///
/// On-disk layout is strictly opaque: `<root>/<opaque-workspace-partition>/
/// <blob_<uuid-v4>.vblob>`. No plaintext filename, folder path, or MIME hint
/// ever appears in a storage path or error string.
///
/// Writes are atomic: `WriteCondition::IfNotExists` stages to a `0o600`
/// `create_new` + `O_NOFOLLOW` temp file, `sync_all()`s it, publishes via
/// `hard_link` (mapping `EEXIST` to [`StorageError::AlreadyExists`]), and
/// unlinks the temp file on every path. Reads open with
/// `O_NOFOLLOW | O_NONBLOCK` and verify the target is a regular file, so
/// symlinks/FIFOs map deterministically to [`StorageError::PathTraversal`].
#[derive(Debug, Clone)]
pub struct LocalStorageBackend {
    root: PathBuf,
    bounds: ResponseBounds,
}

impl LocalStorageBackend {
    /// Create a backend rooted at `root` with default response bounds.
    ///
    /// The root directory is created lazily on the first write, atomically with
    /// `0o700` mode. Read paths never create the tree.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidRoot`] when `root` is empty.
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        if root.as_os_str().is_empty() {
            return Err(StorageError::invalid_root("empty root"));
        }
        Ok(Self {
            // Normalizing through `components()` strips trailing separators so a
            // symlinked root can never be dereferenced by POSIX lstat checks.
            root: root.components().collect::<PathBuf>(),
            bounds: ResponseBounds::default_bounds(),
        })
    }

    /// Create a backend rooted at `root` with explicit response bounds.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidRoot`] when `root` is empty.
    pub fn with_bounds(root: impl AsRef<Path>, bounds: ResponseBounds) -> Result<Self> {
        let root = root.as_ref();
        if root.as_os_str().is_empty() {
            return Err(StorageError::invalid_root("empty root"));
        }
        Ok(Self {
            // Normalizing through `components()` strips trailing separators so a
            // symlinked root can never be dereferenced by POSIX lstat checks.
            root: root.components().collect::<PathBuf>(),
            bounds,
        })
    }

    /// The response bounds enforced by this backend.
    #[must_use]
    pub fn bounds(&self) -> ResponseBounds {
        self.bounds
    }

    /// Full on-disk path of a blob. Never exposed in errors or logs.
    fn blob_path(&self, addr: &BlobAddress) -> PathBuf {
        self.partition_path(addr.workspace_id())
            .join(addr.blob_id().as_str())
    }

    /// On-disk partition directory for a workspace. The partition name is the
    /// opaque canonical form of the workspace id, never a plaintext folder name.
    fn partition_path(&self, workspace_id: &WorkspaceId) -> PathBuf {
        self.root.join(opaque_partition_name(workspace_id))
    }

    /// Non-mutating ancestor check for read paths: verify the backend root and
    /// the workspace partition are real directories, rejecting symlinked roots
    /// and partitions deterministically without ever creating anything.
    ///
    /// # Errors
    ///
    /// - [`StorageError::PathTraversal`] when the root or partition exists but
    ///   is a symlink or non-directory.
    ///
    /// A missing root (or partition) is not an error: the whole tree is treated
    /// as an empty workspace and `Ok(())` is returned without mutating anything.
    fn verify_existing_root_and_partition(&self, workspace_id: &WorkspaceId) -> Result<()> {
        // `symlink_metadata` never follows the final component, so a symlinked
        // root is classified as PathTraversal here regardless of the target.
        let root_missing = match std::fs::symlink_metadata(&self.root) {
            Ok(meta) if meta.is_dir() => false,
            Ok(_) => return Err(StorageError::PathTraversal),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(err) => return Err(map_partition_error(err)),
        };
        if root_missing {
            // A missing root means the whole tree is absent: read/exists/list
            // paths treat this as an empty workspace and never create anything.
            return Ok(());
        }

        // A symlinked or non-directory partition is rejected deterministically
        // without following it; a missing partition is an empty workspace.
        let dir = self.partition_path(workspace_id);
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(StorageError::PathTraversal),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// Ensure the workspace partition directory exists with atomic 0o700 mode.
    ///
    /// Concurrent creators are idempotent: a racing `EEXIST` (or an
    /// `ErrorKind::AlreadyExists` mapping) is treated as success after
    /// re-verifying the path is a real directory. Returns the verified
    /// partition directory so callers never re-resolve it (closing the
    /// resolve/create TOCTOU window).
    ///
    /// # Errors
    ///
    /// - [`StorageError::PathTraversal`] when the root or partition path
    ///   exists but is a symlink or non-directory (deterministic rejection).
    /// - [`StorageError::Io`] on other filesystem failures.
    fn ensure_partition(&self, workspace_id: &WorkspaceId) -> Result<PathBuf> {
        // Verify the root first: a symlinked or non-directory root must be
        // rejected before any partition path is touched.
        ensure_root_dir(&self.root)?;
        let dir = resolve_partition_dir(&self.root, workspace_id)?;
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if !meta.is_dir() {
                    // Symlink or non-directory at the partition path: reject
                    // deterministically rather than following it.
                    return Err(StorageError::PathTraversal);
                }
                Ok(dir)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match create_root(&dir, dir_mode()) {
                    Ok(()) => Ok(dir),
                    Err(err) if is_eexist(&err) => {
                        // A concurrent writer created the partition first:
                        // idempotent success. Re-verify it is a real directory
                        // (never a symlink) before accepting.
                        self.verify_partition_dir(&dir)?;
                        Ok(dir)
                    }
                    Err(err) => Err(map_partition_error(err)),
                }
            }
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// Re-verify a partition path after a racing create: it must exist and be a
    /// real directory (not a symlink), otherwise reject deterministically.
    fn verify_partition_dir(&self, dir: &Path) -> Result<()> {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(StorageError::PathTraversal),
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// Stage `data` to a fresh `0o600` temp file, sync, then publish.
    ///
    /// # Errors
    ///
    /// - [`StorageError::AlreadyExists`] on `WriteCondition::IfNotExists`
    ///   duplicates (exactly one winner under concurrency).
    /// - [`StorageError::PathTraversal`] when the partition or blob path is a
    ///   symlink/non-directory.
    fn put_blob_impl(
        &self,
        addr: &BlobAddress,
        condition: WriteCondition,
        data: &[u8],
    ) -> Result<()> {
        // Reject oversized payloads BEFORE any heap copy: the bounds check runs
        // on the borrowed length, so an oversized buffer never triggers an
        // unbounded allocation.
        self.bounds.check_total(data.len())?;
        // Reuse the verified partition directory from the (root-verifying)
        // create path instead of resolving it a second time.
        let dir = self.ensure_partition(addr.workspace_id())?;
        let final_path = dir.join(addr.blob_id().as_str());

        // Stage to a unique, CSPRNG-named temp file, then publish. The temp
        // name is always random (fail closed on CSPRNG failure) so staging
        // names are never predictable or collidable.
        let temp_path = temp_path_for(&dir)?;
        let outcome = match condition {
            WriteCondition::IfNotExists => self.stage_and_publish(&temp_path, &final_path, data),
            WriteCondition::Overwrite => self.stage_and_overwrite(&temp_path, &final_path, data),
        };
        // Unconditional temp cleanup on every path.
        let _ = std::fs::remove_file(&temp_path);
        outcome
    }

    /// Publish a staged temp file under `WriteCondition::IfNotExists`: the
    /// hard-link publish fails with `EEXIST` if the target already exists.
    fn stage_and_publish(&self, temp_path: &Path, final_path: &Path, data: &[u8]) -> Result<()> {
        write_temp_file(temp_path, data)?;
        match std::fs::hard_link(temp_path, final_path) {
            Ok(()) => Ok(()),
            Err(err) if is_eexist(&err) => Err(StorageError::AlreadyExists),
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// Publish a staged temp file under `WriteCondition::Overwrite`: an atomic
    /// rename replaces the target without ever exposing a partial write.
    fn stage_and_overwrite(&self, temp_path: &Path, final_path: &Path, data: &[u8]) -> Result<()> {
        write_temp_file(temp_path, data)?;
        match std::fs::rename(temp_path, final_path) {
            Ok(()) => Ok(()),
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// Read a blob as a bounded, regular-file-only stream.
    ///
    /// The non-mutating ancestor check runs first (rejecting symlinked roots
    /// and partitions), then the file is opened with `O_NOFOLLOW | O_NONBLOCK`
    /// and the declared size is pre-checked against the body cap before any
    /// allocation.
    fn get_blob_impl(&self, addr: &BlobAddress) -> Result<Vec<u8>> {
        self.verify_existing_root_and_partition(addr.workspace_id())?;
        let path = self.blob_path(addr);
        let mut file = open_blob_read(&path)?;
        // Pre-check the on-disk size before allocating, so an oversized file
        // fails closed without buffering. The bounded reader still catches
        // concurrent growth past the cap.
        let meta = file.metadata()?;
        self.bounds.check_content_length(meta.len())?;
        let mut buf = Vec::new();
        let mut reader = self.bounds.take_body(&mut file);
        match reader.read_to_end(&mut buf) {
            Ok(_) => Ok(buf),
            Err(err) => reader.map_io_error(err, self.bounds.max_body_bytes()),
        }
    }

    /// Check blob existence without ever mutating the tree.
    fn blob_exists_impl(&self, addr: &BlobAddress) -> Result<bool> {
        self.verify_existing_root_and_partition(addr.workspace_id())?;
        let path = self.blob_path(addr);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() {
                    // Symlink/FIFO/device: deterministic rejection.
                    return Err(StorageError::PathTraversal);
                }
                Ok(true)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// Delete a blob without ever creating directories.
    fn delete_blob_impl(&self, addr: &BlobAddress) -> Result<()> {
        self.verify_existing_root_and_partition(addr.workspace_id())?;
        let path = self.blob_path(addr);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(StorageError::PathTraversal);
                }
                std::fs::remove_file(&path).map_err(map_delete_error)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(StorageError::NotFound),
            Err(err) => Err(map_partition_error(err)),
        }
    }

    /// List the opaque blob names of a workspace partition. Never creates the
    /// partition directory.
    fn list_blobs_impl(&self, workspace_id: &WorkspaceId) -> Result<Vec<OpaqueBlobName>> {
        self.verify_existing_root_and_partition(workspace_id)?;
        let dir = resolve_partition_dir(&self.root, workspace_id)?;
        let read_dir = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(map_partition_error(err)),
        };
        let mut names: Vec<String> = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(map_partition_error)?;
            // Only regular files are ever surfaced: symlinks, FIFOs, devices,
            // and directories are deterministically excluded.
            if !entry.file_type().map_err(map_partition_error)?.is_file() {
                continue;
            }
            let name = entry.file_name();
            // Only canonical opaque blob names are ever surfaced; anything else
            // (temp staging files, foreign entries) is ignored.
            if let Some(raw) = name.to_str() {
                if OpaqueBlobName::parse(raw).is_ok() {
                    names.push(raw.to_owned());
                }
            }
        }
        names.sort();
        Ok(names
            .iter()
            .filter_map(|raw| OpaqueBlobName::parse(raw).ok())
            .collect())
    }
}

impl StorageBackend for LocalStorageBackend {
    /// Store a blob honoring `condition`, enforcing the shared bounds.
    fn put_blob(
        &self,
        addr: &BlobAddress,
        condition: WriteCondition,
        data: &[u8],
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let backend = self.clone();
        let addr = addr.clone();
        // Enforce response bounds on the borrowed length BEFORE the heap copy:
        // an oversized buffer must never trigger an unbounded allocation.
        let staged = self.bounds.check_total(data.len()).map(|()| data.to_vec());
        async move {
            let data = staged?;
            backend.put_blob_impl(&addr, condition, &data)
        }
    }

    /// Fetch a blob as a bounded, regular-file-only read.
    fn get_blob(
        &self,
        addr: &BlobAddress,
    ) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send {
        let backend = self.clone();
        let addr = addr.clone();
        async move { backend.get_blob_impl(&addr) }
    }

    /// Existence check that never mutates the tree.
    fn blob_exists(
        &self,
        addr: &BlobAddress,
    ) -> impl std::future::Future<Output = Result<bool>> + Send {
        let backend = self.clone();
        let addr = addr.clone();
        async move { backend.blob_exists_impl(&addr) }
    }

    /// Delete a blob without ever creating directories.
    fn delete_blob(
        &self,
        addr: &BlobAddress,
    ) -> impl std::future::Future<Output = Result<()>> + Send {
        let backend = self.clone();
        let addr = addr.clone();
        async move { backend.delete_blob_impl(&addr) }
    }

    /// List canonical opaque blob names of a workspace partition.
    fn list_blobs(
        &self,
        workspace_id: &WorkspaceId,
    ) -> impl std::future::Future<Output = Result<Vec<OpaqueBlobName>>> + Send {
        let backend = self.clone();
        let workspace_id = workspace_id.clone();
        async move { backend.list_blobs_impl(&workspace_id) }
    }
}

/// Opaque on-disk partition name for a workspace id: a fixed `ws_` prefix plus
/// the lowercase hex SHA-256 of the canonical id (67 bytes total).
///
/// Hashing (instead of embedding the raw id) guarantees:
/// - Case-insensitive filesystems (APFS/NTFS) cannot collapse `ws-Case` and
///   `ws-case` into one partition;
/// - Windows NTFS cannot reinterpret a `:`-bearing id as an alternate data
///   stream;
/// - Trailing dots (silently stripped on some filesystems) cannot collide.
///
/// The output is strictly `[0-9a-f]` after the prefix, so the partition name is
/// always a safe, opaque filesystem component. This is the single source of
/// truth shared with the conformance suite.
pub fn opaque_partition_name(workspace_id: &WorkspaceId) -> String {
    let digest = Sha256::digest(workspace_id.as_str().as_bytes());
    let mut hex = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        hex.push(HEX[usize::from(byte >> 4)] as char);
        hex.push(HEX[usize::from(byte & 0x0F)] as char);
    }
    format!("ws_{hex}")
}

/// Resolve the on-disk partition directory for a workspace id, rejecting
/// symlinked partitions deterministically. Write paths create the partition
/// (via [`LocalStorageBackend::ensure_partition`] first); read paths only
/// resolve pre-existing partitions and never mutate the tree.
fn resolve_partition_dir(root: &Path, workspace_id: &WorkspaceId) -> Result<PathBuf> {
    let dir = root.join(opaque_partition_name(workspace_id));
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => Ok(dir),
        Ok(_) => Err(StorageError::PathTraversal),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(dir),
        Err(err) => Err(map_partition_error(err)),
    }
}

/// Write `data` to a fresh temp file and `sync_all()` it.
#[cfg(unix)]
fn write_temp_file(temp_path: &Path, data: &[u8]) -> Result<()> {
    use std::fs::OpenOptions;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .custom_flags(NOFOLLOW)
        .open(temp_path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_temp_file(temp_path: &Path, data: &[u8]) -> Result<()> {
    use std::fs::OpenOptions;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temp_path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// Open a blob for reading, verifying the target is a regular file.
///
/// On Unix the open itself is the only check: `O_NOFOLLOW | O_NONBLOCK` makes
/// symlinks/FIFOs/devices fail deterministically at open time (no TOCTOU
/// pre-open `symlink_metadata` race), and the post-open `fstat` confirms a
/// regular file. `ELOOP`/`ENOTDIR`/`EISDIR` map to `PathTraversal`; a missing
/// file maps to `NotFound`.
#[cfg(unix)]
fn open_blob_read(path: &Path) -> Result<std::fs::File> {
    use std::fs::OpenOptions;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) => return Err(map_open_error(err)),
    };
    // Verify post-open that the descriptor refers to a regular file (guards
    // against a swap between the open and the fstat).
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(StorageError::PathTraversal);
    }
    Ok(file)
}

/// Windows NTFS `FILE_FLAG_OPEN_REPARSE_POINT`: open the reparse point itself
/// instead of following it, so a symlink/junction is rejected deterministically
/// rather than transparently dereferenced.
#[cfg(windows)]
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`: the post-open metadata bit that
/// marks a symlink/junction so it can be rejected deterministically.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Open a blob for reading on non-Unix targets, rejecting symlinks/reparse
/// points and non-regular files deterministically.
///
/// Windows opens with `FILE_FLAG_OPEN_REPARSE_POINT` and rejects any target
/// whose post-open metadata reports a symlink or a non-file. Generic targets
/// pre-check with `symlink_metadata` (never following the final component) and
/// verify the post-open metadata is a regular file.
#[cfg(not(unix))]
fn open_blob_read(path: &Path) -> Result<std::fs::File> {
    use std::fs::OpenOptions;
    // Reject a symlink/non-regular file before opening: `symlink_metadata` never
    // follows the final component, so a link is classified without
    // dereferencing. A directory at a blob path is also a traversal hazard.
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() || !meta.is_file() => {
            return Err(StorageError::PathTraversal);
        }
        Ok(_) => {}
        Err(err) => return Err(map_open_error(err)),
    }
    // Bind the owned `OpenOptions` value first, then mutate it: chaining
    // `.read(true)` onto the constructor would borrow a temporary that is
    // dropped at the end of the statement (E0716 on non-Unix targets).
    let mut open = OpenOptions::new();
    open.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open = open.custom_flags(OPEN_REPARSE_POINT);
    }
    let file = match open.open(path) {
        Ok(file) => file,
        Err(err) => return Err(map_open_error(err)),
    };
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || meta.is_symlink()
            || !meta.is_file()
        {
            return Err(StorageError::PathTraversal);
        }
    }
    #[cfg(not(windows))]
    {
        // Close the residual TOCTOU window between the pre-open
        // `symlink_metadata` check and the open: re-verify the final
        // component with `symlink_metadata` (never following it) after the
        // open, so a link swapped in mid-flight is still rejected
        // deterministically, matching the Unix `O_NOFOLLOW` contract.
        if !meta.is_file() || std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
            return Err(StorageError::PathTraversal);
        }
    }
    Ok(file)
}

#[cfg(unix)]
fn create_root(root: &Path, mode: u32) -> std::io::Result<()> {
    use std::fs::DirBuilder;
    DirBuilder::new().mode(mode).create(root)
}

#[cfg(not(unix))]
fn create_root(root: &Path, _mode: u32) -> std::io::Result<()> {
    std::fs::create_dir(root)
}

/// Create the backend root directory atomically with 0o700 mode.
///
/// Called only from write paths; a pre-existing root (including a racing
/// creator's `EEXIST`) is an idempotent success after re-verifying the path is
/// a real directory.
///
/// # Errors
///
/// - [`StorageError::PathTraversal`] when the root path exists but is a
///   symlink or non-directory.
/// - [`StorageError::Io`] on other filesystem failures.
fn ensure_root_dir(root: &Path) -> Result<()> {
    let root_mode = dir_mode();
    match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(StorageError::PathTraversal);
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match create_root(root, root_mode) {
                Ok(()) => Ok(()),
                Err(err) if is_eexist(&err) => verify_root_dir(root),
                Err(err) => Err(map_partition_error(err)),
            }
        }
        Err(err) => Err(map_partition_error(err)),
    }
}

/// Re-verify the backend root after a racing create: it must exist and be a
/// real directory (not a symlink), otherwise reject deterministically.
fn verify_root_dir(root: &Path) -> Result<()> {
    match std::fs::symlink_metadata(root) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(StorageError::PathTraversal),
        Err(err) => Err(map_partition_error(err)),
    }
}

/// Map a partition-directory error: `ELOOP`/`ENOTDIR`/`EISDIR` -> `PathTraversal`.
/// Cross-platform: on non-Unix targets the errno classifier reports no traversal
/// hazards, so every error maps to `StorageError::Io`.
fn map_partition_error(err: std::io::Error) -> StorageError {
    if is_path_traversal_errno(&err) {
        StorageError::PathTraversal
    } else {
        StorageError::Io(err)
    }
}

/// Map a blob-file open/delete error: a missing file is `NotFound`;
/// `ELOOP`/`ENOTDIR`/`EISDIR` are deterministic `PathTraversal` hazards.
fn map_open_error(err: std::io::Error) -> StorageError {
    match err.kind() {
        std::io::ErrorKind::NotFound => StorageError::NotFound,
        _ if is_path_traversal_errno(&err) => StorageError::PathTraversal,
        _ => StorageError::Io(err),
    }
}

/// Map a blob-file delete error with the same classification as [`map_open_error`].
fn map_delete_error(err: std::io::Error) -> StorageError {
    map_open_error(err)
}

/// Whether an I/O error represents a raw `EEXIST` collision (a racing creator
/// already produced the path). Cross-platform: the portable `AlreadyExists`
/// kind is checked first, with the raw errno as a Unix refinement.
fn is_eexist(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::AlreadyExists {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(eexist_errno())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Unique, CSPRNG-named staging path inside the target partition directory.
///
/// The name is always a fresh random opaque blob name prefixed with `tmp_`
/// (so it never collides with a published blob and never appears in
/// listings). CSPRNG failure fails closed: blind-storage staging never
/// degrades to a predictable name.
///
/// # Errors
///
/// Returns [`StorageError::Io`] when the OS CSPRNG is unavailable.
fn temp_path_for(dir: &Path) -> Result<PathBuf> {
    let random = OpaqueBlobName::random()?;
    Ok(dir.join(format!("tmp_{}.tmp", random.as_str())))
}
