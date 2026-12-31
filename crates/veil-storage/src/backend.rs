//! Async [`StorageBackend`] contract: every driver partitions blobs strictly
//! by [`BlobAddress { workspace_id, blob_id }`], honors
//! [`WriteCondition::IfNotExists`] (never silently overwriting), enforces the
//! shared [`ResponseBounds`](crate::ResponseBounds), and maps failures to the
//! typed [`StorageError`](crate::StorageError) surface (which never leaks
//! plaintext filenames, folder paths, or raw filesystem paths).

use veil_core::WorkspaceId;
use veil_crypto::blob_stream::OpaqueBlobName;

use crate::address::BlobAddress;
use crate::error::Result;

/// Write condition governing how [`StorageBackend::put_blob`] publishes a blob.
///
/// The immutable-write invariant of the workspace requires every save to create
/// a NEW canonical `blob_<uuid-v4>.vblob`; drivers must therefore never
/// overwrite an existing blob when [`WriteCondition::IfNotExists`] is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteCondition {
    /// Publish only if no blob with the addressed name exists yet; a duplicate
    /// yields [`StorageError::AlreadyExists`](crate::StorageError::AlreadyExists)
    /// and never a partially published or zero-length blob.
    IfNotExists,
    /// Atomically replace any existing blob with the same addressed name.
    Overwrite,
}

/// Driver-agnostic blind storage backend contract.
///
/// Every method addresses blobs exclusively through
/// [`BlobAddress`](crate::BlobAddress); on-disk/remote naming uses only the
/// canonical opaque [`OpaqueBlobName`], so plaintext filenames, folder trees,
/// and MIME hints never reach a driver. Read/exists/delete/list paths never
/// mutate the storage tree or create directories.
pub trait StorageBackend: Send + Sync {
    /// Store `data` under `addr`, honoring `condition`.
    ///
    /// # Errors
    ///
    /// - [`StorageError::BoundsExceeded`](crate::StorageError::BoundsExceeded)
    ///   when `data` exceeds the backend's configured body bound.
    /// - [`StorageError::AlreadyExists`] on `WriteCondition::IfNotExists`
    ///   duplicates.
    /// - [`StorageError::PathTraversal`] when the addressed workspace
    ///   partition is a symlink or non-directory.
    /// - [`StorageError::NotFound`] / [`StorageError::Io`] for I/O failures.
    fn put_blob(
        &self,
        addr: &BlobAddress,
        condition: WriteCondition,
        data: &[u8],
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// Fetch the blob addressed by `addr`, enforcing the shared response
    /// bounds (streaming `take(limit + 1)` body cap).
    ///
    /// # Errors
    ///
    /// - [`StorageError::NotFound`] when the blob is absent.
    /// - [`StorageError::PathTraversal`] when the blob path is a symlink,
    ///   FIFO, or other non-regular file.
    /// - [`StorageError::BoundsExceeded`] when the blob exceeds the body cap.
    fn get_blob(
        &self,
        addr: &BlobAddress,
    ) -> impl std::future::Future<Output = Result<Vec<u8>>> + Send;

    /// Whether the blob addressed by `addr` exists.
    ///
    /// # Errors
    ///
    /// - [`StorageError::PathTraversal`] when the blob path is a symlink or
    ///   non-regular file (deterministic rejection, never `Ok(false)`).
    fn blob_exists(
        &self,
        addr: &BlobAddress,
    ) -> impl std::future::Future<Output = Result<bool>> + Send;

    /// Delete the blob addressed by `addr`.
    ///
    /// # Errors
    ///
    /// - [`StorageError::NotFound`] when the blob is absent.
    /// - [`StorageError::PathTraversal`] when the blob path is a symlink or
    ///   non-regular file.
    fn delete_blob(
        &self,
        addr: &BlobAddress,
    ) -> impl std::future::Future<Output = Result<()>> + Send;

    /// List the canonical opaque blob names stored under `workspace_id`,
    /// sorted ascending. Never creates the workspace partition.
    ///
    /// # Errors
    ///
    /// - [`StorageError::PathTraversal`] when the workspace partition is a
    ///   symlink or non-directory.
    fn list_blobs(
        &self,
        workspace_id: &WorkspaceId,
    ) -> impl std::future::Future<Output = Result<Vec<OpaqueBlobName>>> + Send;
}
