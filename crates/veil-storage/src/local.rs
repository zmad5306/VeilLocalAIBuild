use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use veil_core::WorkspaceId;
use veil_crypto::blob_stream::OpaqueBlobName;

use crate::backend::{StorageBackend, WriteCondition};
use crate::bounds::{map_bound_exceeded, ResponseBounds};
use crate::error::{Result, StorageError};

use crate::address::BlobAddress;

#[cfg(unix)]
use std::fs::{DirBuilder, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

/// Atomic permission mode for workspace partition directories (umask-race free:
/// the mode is applied at `mkdirat` time via `DirBuilderExt::mode`).
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;

/// Permission mode for staged/published blob files.
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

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

/// `O_NOFOLLOW` open flag: fail the open if the final component is a symlink.
#[cfg(unix)]
const NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// `O_NONBLOCK` open flag: never block on opening FIFOs/devices.
#[cfg(unix)]
const NONBLOCK: i32 = libc::O_NONBLOCK;

/// A blind local-filesystem storage backend.
///
/// On-disk layout is strictly opaque: `<root>/<opaque-workspace-partition>/
/// <blob_<uuid-v4>.vlblob>`. No plaintext filename, folder path, or MIME hint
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
            root: root.to_path_buf(),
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
            root: root.to_path_buf(),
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

    /// Ensure the workspace partition directory exists with atomic 0o700 mode.
    ///
    /// Concurrent creators are idempotent: a racing `EEXIST` (or an
    /// `ErrorKind::AlreadyExists` mapping) is treated as success after
    /// re-verifying the path is a real directory.
    ///
    /// # Errors
    ///
    /// - [`StorageError::PathTraversal`] when the partition path exists but is
    ///   a symlink or non-directory (deterministic rejection).
    /// - [`StorageError::Io`] on other filesystem failures.
    fn ensure_partition(&self, workspace_id: &WorkspaceId) -> Result<()> {
        let dir = resolve_partition_dir(&self.root, workspace_id)?;
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) => {
                if !meta.is_dir() {
                    // Symlink or non-directory at the partition path: reject
                    // deterministically rather than following it.
                    return Err(StorageError::PathTraversal);
                }
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Create the root first (0o700, atomic) so the partition create
                // never races on a missing ancestor. `create_dir_all` on a
                // pre-existing root is a no-op success.
                ensure_root_dir(&self.root)?;
                match DirBuilder::new().mode(DIR_MODE).create(&dir) {
                    Ok(()) => Ok(()),
                    Err(err) if is_eexist(&err) => {
                        // A concurrent writer created the partition first:
                        // idempotent success. Re-verify it is a real directory
                        // (never a symlink) before accepting.
                        self.verify_partition_dir(&dir)
                    }
                    Err(err) => Err(map_partition_error(err)),
                }
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Re-verify a partition path after a racing create: it must exist and be a
    /// real directory (not a symlink), otherwise reject deterministically.
    fn verify_partition_dir(&self, dir: &Path) -> Result<()> {
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_dir() => Ok(()),
            Ok(_) => Err(StorageError::PathTraversal),
            Err(err) => Err(err.into()),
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
        self.bounds.check_total(data.len())?;
        self.ensure_partition(addr.workspace_id())?;
        let dir = resolve_partition_dir(&self.root, addr.workspace_id())?;
        let final_path = self.blob_path(addr);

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
    fn get_blob_impl(&self, addr: &BlobAddress) -> Result<Vec<u8>> {
        let path = self.blob_path(addr);
        let mut file = open_blob_read(&path)?;
        let mut buf = Vec::new();
        let mut reader = self.bounds.take_body(&mut file);
        match reader.read_to_end(&mut buf) {
            Ok(_) => Ok(buf),
            Err(err) => map_bound_exceeded(err, self.bounds.max_body_bytes()),
        }
    }

    /// Check blob existence without ever mutating the tree.
    fn blob_exists_impl(&self, addr: &BlobAddress) -> Result<bool> {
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
            Err(err) => Err(err.into()),
        }
    }

    /// Delete a blob without ever creating directories.
    fn delete_blob_impl(&self, addr: &BlobAddress) -> Result<()> {
        let path = self.blob_path(addr);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.is_file() {
                    return Err(StorageError::PathTraversal);
                }
                std::fs::remove_file(&path).map_err(|err| err.into())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(StorageError::NotFound),
            Err(err) => Err(err.into()),
        }
    }

    /// List the opaque blob names of a workspace partition. Never creates the
    /// partition directory.
    fn list_blobs_impl(&self, workspace_id: &WorkspaceId) -> Result<Vec<OpaqueBlobName>> {
        let dir = resolve_partition_dir(&self.root, workspace_id)?;
        let read_dir = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err.into()),
        };
        let mut names: Vec<String> = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(StorageError::Io)?;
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
        let data = data.to_vec();
        async move { backend.put_blob_impl(&addr, condition, &data) }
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

/// Opaque on-disk partition name for a workspace id: the canonical hex of the
/// id, never a plaintext folder name.
fn opaque_partition_name(workspace_id: &WorkspaceId) -> String {
    format!("ws_{}", workspace_id.as_str())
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
        Err(err) => Err(err.into()),
    }
}

/// Write `data` to a fresh `0o600` temp file and `sync_all()` it.
#[cfg(unix)]
fn write_temp_file(temp_path: &Path, data: &[u8]) -> Result<()> {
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
    std::fs::write(temp_path, data)?;
    Ok(())
}

/// Open a blob for reading with `O_NOFOLLOW | O_NONBLOCK`, verifying the target
/// is a regular file. Symlinks/FIFOs/devices map to `PathTraversal`.
#[cfg(unix)]
fn open_blob_read(path: &Path) -> Result<std::fs::File> {
    // `symlink_metadata` first so a symlink/FIFO at the path is rejected
    // deterministically even before the open flags are applied.
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(StorageError::PathTraversal);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(StorageError::NotFound);
        }
        Err(err) => return Err(err.into()),
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(NOFOLLOW | NONBLOCK)
        .open(path)?;
    // Re-verify post-open that the descriptor refers to a regular file (guards
    // against a swap between the metadata check and the open).
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(StorageError::PathTraversal);
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_blob_read(path: &Path) -> Result<std::fs::File> {
    std::fs::File::open(path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => StorageError::NotFound,
        _ => StorageError::Io(err),
    })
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
    match std::fs::symlink_metadata(root) {
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(StorageError::PathTraversal);
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            match DirBuilder::new().mode(DIR_MODE).create(root) {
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
        Err(err) => Err(err.into()),
    }
}

/// Map a partition-directory error: `ELOOP`/`ENOTDIR` -> `PathTraversal`.
fn map_partition_error(err: std::io::Error) -> StorageError {
    match err.raw_os_error() {
        Some(code) if code == eloop_errno() || code == enotdir_errno() => {
            StorageError::PathTraversal
        }
        _ => StorageError::Io(err),
    }
}

/// Whether an I/O error represents a raw `EEXIST` collision (a racing creator
/// already produced the path).
fn is_eexist(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(eexist_errno())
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
/// Returns [`StorageError::InvalidBlobName`] when the OS CSPRNG is unavailable.
fn temp_path_for(dir: &Path) -> Result<PathBuf> {
    let random = OpaqueBlobName::random()?;
    Ok(dir.join(format!("tmp_{}.tmp", random.as_str())))
}
