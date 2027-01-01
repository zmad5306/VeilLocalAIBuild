//! Typed error surface for `veil-storage`.
//!
//! Zero-leak policy: every variant carries only structural metadata (kinds,
//! lengths, reason codes) — never plaintext filenames, folder paths, raw
//! filesystem paths, or MIME hints — so errors are safe to surface in logs,
//! UI copy, and remote API responses.

use std::fmt;

/// Result alias used throughout `veil-storage`.
pub type Result<T> = std::result::Result<T, StorageError>;

/// Typed error category for every failure mode in `veil-storage`.
///
/// `Debug`/`Clone`/`PartialEq`/`Eq` are hand-written so the `Io` variant
/// compares/clones by `io::ErrorKind` only (never raw payloads), keeping
/// equality cheap and leak-free.
pub enum StorageError {
    /// A conditional write (`WriteCondition::IfNotExists`) found the blob
    /// already present; existing blobs are never silently overwritten.
    AlreadyExists,
    /// The addressed blob does not exist (or the addressed workspace root is
    /// absent on a read/exists/delete/list path — those paths never mutate
    /// the tree).
    NotFound,
    /// The operation was rejected as a path-traversal hazard: a symlink,
    /// FIFO, non-regular file, or any condition that could redirect I/O
    /// outside the workspace partition.
    PathTraversal,
    /// A response exceeded a [`ResponseBounds`](crate::ResponseBounds)
    /// cap (header count, header size, `Content-Length`, or body length).
    /// Fails closed without buffering oversized payloads into memory.
    BoundsExceeded {
        /// Which bound was violated.
        kind: BoundsKind,
        /// The configured limit (bytes for body/total-size bounds, count for
        /// header bounds).
        limit: usize,
    },
    /// A blob name failed canonical opaque parsing (uppercase hex, non-v4
    /// UUID, non-RFC4122 variant, path separator, NUL, or control
    /// character). The offending value is NEVER included.
    InvalidBlobName(&'static str),
    /// A domain identifier (e.g. `WorkspaceId`) failed validation.
    InvalidId(veil_core::InvalidIdError),
    /// Backend construction failed because the storage root is invalid (e.g.
    /// an empty path). Carries only a static reason code — never a raw path.
    InvalidRoot(&'static str),
    /// The underlying I/O operation failed. The source `std::io::Error` is
    /// preserved for programmatic inspection but its raw payload is never
    /// rendered by this error's own `Display`/`Debug` output.
    Io(std::io::Error),
}

/// Which [`ResponseBounds`](crate::ResponseBounds) cap was violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundsKind {
    /// More headers than allowed were received.
    HeaderCount,
    /// A single header exceeded the allowed size.
    HeaderSize,
    /// The declared `Content-Length` exceeded the allowed body limit.
    ContentLength,
    /// The streamed body exceeded the allowed total length.
    BodyLength,
}

impl StorageError {
    /// Construct a [`StorageError::BoundsExceeded`] variant.
    #[must_use]
    pub fn bounds_exceeded(kind: BoundsKind, limit: usize) -> Self {
        Self::BoundsExceeded { kind, limit }
    }

    /// Construct a [`StorageError::InvalidRoot`] variant with a static
    /// machine-readable reason code (never echoes a raw path).
    #[must_use]
    pub fn invalid_root(reason: &'static str) -> Self {
        Self::InvalidRoot(reason)
    }
}

impl Clone for StorageError {
    fn clone(&self) -> Self {
        match self {
            Self::AlreadyExists => Self::AlreadyExists,
            Self::NotFound => Self::NotFound,
            Self::PathTraversal => Self::PathTraversal,
            Self::BoundsExceeded { kind, limit } => Self::BoundsExceeded {
                kind: *kind,
                limit: *limit,
            },
            Self::InvalidBlobName(reason) => Self::InvalidBlobName(reason),
            Self::InvalidId(err) => Self::InvalidId(err.clone()),
            Self::InvalidRoot(reason) => Self::InvalidRoot(reason),
            Self::Io(err) => Self::Io(io_error_from_kind(err.kind())),
        }
    }
}

fn io_error_from_kind(kind: std::io::ErrorKind) -> std::io::Error {
    std::io::Error::from(kind)
}

impl PartialEq for StorageError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::BoundsExceeded { kind: a, limit: x },
                Self::BoundsExceeded { kind: b, limit: y },
            ) => a == b && x == y,
            (Self::InvalidBlobName(a), Self::InvalidBlobName(b)) => a == b,
            (Self::InvalidId(a), Self::InvalidId(b)) => {
                a.kind() == b.kind() && a.reason() == b.reason()
            }
            (Self::InvalidRoot(a), Self::InvalidRoot(b)) => a == b,
            (Self::Io(a), Self::Io(b)) => a.kind() == b.kind(),
            (Self::AlreadyExists, Self::AlreadyExists) => true,
            (Self::NotFound, Self::NotFound) => true,
            (Self::PathTraversal, Self::PathTraversal) => true,
            _ => false,
        }
    }
}

impl Eq for StorageError {}

impl fmt::Debug for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("StorageError::AlreadyExists"),
            Self::NotFound => f.write_str("StorageError::NotFound"),
            Self::PathTraversal => f.write_str("StorageError::PathTraversal"),
            Self::BoundsExceeded { kind, limit } => {
                write!(
                    f,
                    "StorageError::BoundsExceeded {{ kind: {kind:?}, limit: {limit} }}"
                )
            }
            Self::InvalidBlobName(reason) => {
                write!(f, "StorageError::InvalidBlobName({reason:?})")
            }
            Self::InvalidId(_) => f.write_str("StorageError::InvalidId(..)"),
            Self::InvalidRoot(reason) => write!(f, "StorageError::InvalidRoot({reason:?})"),
            // Zero-leak redaction: render only the error kind, never the raw
            // payload (which may embed filesystem paths or other sensitive text).
            Self::Io(err) => write!(f, "StorageError::Io({:?})", err.kind()),
        }
    }
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyExists => f.write_str("blob already exists (immutable write policy)"),
            Self::NotFound => f.write_str("blob not found"),
            Self::PathTraversal => {
                f.write_str("path traversal rejected: non-regular or redirected file")
            }
            Self::BoundsExceeded { kind, limit } => {
                write!(f, "response bounds exceeded: {kind:?} (limit: {limit})")
            }
            Self::InvalidBlobName(reason) => {
                write!(f, "invalid opaque blob name: {reason}")
            }
            Self::InvalidId(err) => write!(f, "{err}"),
            Self::InvalidRoot(reason) => write!(f, "invalid storage root: {reason}"),
            Self::Io(err) => write!(f, "storage I/O error (kind: {:?})", err.kind()),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidId(err) => Some(err),
            // The raw `io::Error` payload is deliberately never exposed as a
            // source: its message may embed filesystem paths or other sensitive
            // text. Only the kind is surfaced via `Display`/`Debug`.
            Self::Io(_) => None,
            _ => None,
        }
    }
}

impl From<veil_core::InvalidIdError> for StorageError {
    fn from(err: veil_core::InvalidIdError) -> Self {
        Self::InvalidId(err)
    }
}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<veil_crypto::CryptoError> for StorageError {
    fn from(err: veil_crypto::CryptoError) -> Self {
        use veil_crypto::CryptoError;
        match err {
            CryptoError::InvalidBlobName(reason) => Self::InvalidBlobName(reason),
            CryptoError::InvalidId(id_err) => Self::InvalidId(id_err),
            CryptoError::RngFailure => Self::Io(std::io::Error::other("os csprng unavailable")),
            // Every other crypto failure is an internal/structural condition,
            // never an input-validation problem: surface it as a redacted I/O
            // error rather than misclassifying it as an invalid blob name.
            other => Self::Io(std::io::Error::other(other.to_string())),
        }
    }
}
