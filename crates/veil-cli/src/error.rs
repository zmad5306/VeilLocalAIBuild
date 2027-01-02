//! Typed error surface for `veil-cli`.
//!
//! Zero-leak policy: every variant carries only structural metadata (kinds,
//! lengths, reason codes) — never plaintext filenames, folder paths, raw
//! filesystem paths, key material, or document content — so errors are safe to
//! surface in logs, UI copy, and remote API responses.

use std::fmt;

use veil_core::InvalidIdError;
use veil_storage::StorageError;

/// Result alias used throughout `veil-cli`.
pub type Result<T> = std::result::Result<T, CliError>;

/// Typed error category for every fail-closed condition in `veil-cli`.
///
/// `Debug`/`Clone`/`PartialEq`/`Eq` are hand-written so the `Io` variant
/// compares/clones by [`std::io::ErrorKind`] only (never raw payloads), keeping
/// equality cheap and leak-free.
pub enum CliError {
    /// A pin-file path was rejected as a path-traversal hazard: empty, a `..`
    /// traversal component, containing NUL/control characters, resolving
    /// through a symlink, or not a regular file. The offending path is NEVER
    /// included.
    SymlinkOrTraversal,
    /// A pin file exceeded the hard [`MAX_PIN_FILE_BYTES`](crate::pin_file::MAX_PIN_FILE_BYTES)
    /// ceiling, or a pin store exceeded its bounded pin count. Fails closed
    /// rather than evicting or truncating silently.
    PinCapExceeded {
        /// Which bound was violated.
        kind: PinCapKind,
        /// The configured limit (bytes for size bounds, count for pin bounds).
        limit: usize,
    },
    /// A pin file exists but could not be parsed as canonical JSON. Fails
    /// closed — a corrupt/truncated pin file is NEVER silently reset.
    PinFileCorrupt,
    /// A monotonic trust pin would regress (root-key swap, `root_generation`,
    /// `roster_seq`, `authority_seq`, or `revision` rollback) — or a
    /// constant-time public-key comparison failed. Fails closed.
    PinRollbackDetected,
    /// A statement, commitment, or blob hash failed strict pre-decrypt
    /// verification (canonical transcript, strict Ed25519 `verify_strict`,
    /// SHA-256 blob binding, or AAD/HKDF binding). Fails closed.
    VerificationFailed(&'static str),
    /// A domain identifier (e.g. `UserId`) failed validation.
    InvalidId(InvalidIdError),
    /// A storage backend operation failed.
    Storage(StorageError),
    /// The underlying I/O operation failed. The source [`std::io::Error`] is
    /// preserved for programmatic inspection but its raw payload is never
    /// rendered by this error's own `Display`/`Debug` output.
    Io(std::io::Error),
    /// A DPoP proof failed client-side validation: duplicate `Authorization`
    /// or `X-Veil-DPoP` headers, malformed base64url/JSON claims, invalid
    /// `%XX` escapes or empty `&` query segments, a proof `device_id` that
    /// mismatches the enrolled device, or a failed strict Ed25519
    /// verification. Fails closed BEFORE any request is issued. The offending
    /// values are NEVER included.
    DpopRejected {
        /// Stable machine-readable reason code (never echoes sensitive input).
        reason: &'static str,
    },
    /// The once-per-session vault is locked (never unlocked, or locked via
    /// [`VaultSession::lock`](crate::vault_session::VaultSession::lock) /
    /// `logout`). Key-access operations fail closed with this typed error
    /// instead of silently re-deriving the passphrase.
    VaultSessionLocked,
    /// The once-per-session vault session TTL expired. Every key-access
    /// operation fails closed until the session is unlocked again.
    VaultSessionExpired,
    /// A vault session secret buffer (passphrase, derived master key, or
    /// unwrapped capability) failed to zeroize or a sealed capability failed
    /// to authenticate. Fails closed; the secret bytes are NEVER included.
    VaultSecretZeroizationFailed,
    /// The [`VeilApiClient`](crate::api_client::VeilApiClient) was configured
    /// with an invalid base URL or CA bundle (empty, non-`http`/`https` scheme,
    /// embedded userinfo, or invalid/empty PEM). Fails closed at construction;
    /// the offending value is NEVER included.
    InvalidConfig(&'static str),
    /// The HTTP transport failed before a typed API response was received
    /// (DNS, connect, TLS handshake, timeout, or body decode). The raw
    /// transport error payload is never surfaced; only the error kind context.
    TransportFailed,
    /// The server returned a typed API error response. Only the stable
    /// machine-readable error code and HTTP status are carried — never the raw
    /// response body, request payload, token, or URL.
    ApiError {
        /// HTTP status code returned by the server.
        status: u16,
        /// Stable machine-readable error code (never raw body/payload).
        code: String,
    },
    /// The server rejected a session whose DPoP proof was bound to a different
    /// device (HTTP 403 + `DPOP_DEVICE_MISMATCH`). The local
    /// [`VaultSession`](crate::vault_session::VaultSession) is transitioned to
    /// locked and the cached access token is zeroized; the client never retries,
    /// downgrades, or falls back to an unsigned bearer request.
    DpopDeviceMismatch,
}

/// Which bounded pin-store cap was violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinCapKind {
    /// The serialized pin file exceeded the hard byte ceiling.
    Size,
    /// The pin store exceeded its bounded entry count.
    Count,
}

impl CliError {
    /// Construct a [`CliError::PinCapExceeded`] variant.
    #[must_use]
    pub fn pin_cap_exceeded(kind: PinCapKind, limit: usize) -> Self {
        Self::PinCapExceeded { kind, limit }
    }

    /// Construct a [`CliError::VerificationFailed`] variant with a static
    /// machine-readable reason code (never echoes sensitive input).
    #[must_use]
    pub fn verification_failed(reason: &'static str) -> Self {
        Self::VerificationFailed(reason)
    }

    /// Construct a [`CliError::DpopRejected`] variant with a static
    /// machine-readable reason code (never echoes the rejected proof, token,
    /// or key material).
    #[must_use]
    pub fn dpop_rejected(reason: &'static str) -> Self {
        Self::DpopRejected { reason }
    }
}

impl Clone for CliError {
    fn clone(&self) -> Self {
        match self {
            Self::SymlinkOrTraversal => Self::SymlinkOrTraversal,
            Self::PinCapExceeded { kind, limit } => Self::PinCapExceeded {
                kind: *kind,
                limit: *limit,
            },
            Self::PinFileCorrupt => Self::PinFileCorrupt,
            Self::PinRollbackDetected => Self::PinRollbackDetected,
            Self::VerificationFailed(reason) => Self::VerificationFailed(reason),
            Self::InvalidId(err) => Self::InvalidId(err.clone()),
            Self::Storage(err) => Self::Storage(err.clone()),
            Self::Io(err) => Self::Io(std::io::Error::from(err.kind())),
            Self::DpopRejected { reason } => Self::DpopRejected { reason },
            Self::VaultSessionLocked => Self::VaultSessionLocked,
            Self::VaultSessionExpired => Self::VaultSessionExpired,
            Self::VaultSecretZeroizationFailed => Self::VaultSecretZeroizationFailed,
            Self::InvalidConfig(reason) => Self::InvalidConfig(reason),
            Self::TransportFailed => Self::TransportFailed,
            Self::ApiError { status, code } => Self::ApiError {
                status: *status,
                code: code.clone(),
            },
            Self::DpopDeviceMismatch => Self::DpopDeviceMismatch,
        }
    }
}

impl PartialEq for CliError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::PinCapExceeded { kind: a, limit: x },
                Self::PinCapExceeded { kind: b, limit: y },
            ) => a == b && x == y,
            (Self::VerificationFailed(a), Self::VerificationFailed(b)) => a == b,
            (Self::InvalidId(a), Self::InvalidId(b)) => {
                a.kind() == b.kind() && a.reason() == b.reason()
            }
            (Self::Storage(a), Self::Storage(b)) => a == b,
            (Self::Io(a), Self::Io(b)) => a.kind() == b.kind(),
            (Self::SymlinkOrTraversal, Self::SymlinkOrTraversal) => true,
            (Self::PinFileCorrupt, Self::PinFileCorrupt) => true,
            (Self::PinRollbackDetected, Self::PinRollbackDetected) => true,
            (Self::DpopRejected { reason: a }, Self::DpopRejected { reason: b }) => a == b,
            (Self::VaultSessionLocked, Self::VaultSessionLocked) => true,
            (Self::VaultSessionExpired, Self::VaultSessionExpired) => true,
            (Self::VaultSecretZeroizationFailed, Self::VaultSecretZeroizationFailed) => true,
            (Self::InvalidConfig(a), Self::InvalidConfig(b)) => a == b,
            (Self::TransportFailed, Self::TransportFailed) => true,
            (Self::ApiError { status: a, code: x }, Self::ApiError { status: b, code: y }) => {
                a == b && x == y
            }
            (Self::DpopDeviceMismatch, Self::DpopDeviceMismatch) => true,
            _ => false,
        }
    }
}

impl Eq for CliError {}

impl fmt::Debug for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkOrTraversal => f.write_str("CliError::SymlinkOrTraversal"),
            Self::PinCapExceeded { kind, limit } => {
                write!(
                    f,
                    "CliError::PinCapExceeded {{ kind: {kind:?}, limit: {limit} }}"
                )
            }
            Self::PinFileCorrupt => f.write_str("CliError::PinFileCorrupt"),
            Self::PinRollbackDetected => f.write_str("CliError::PinRollbackDetected"),
            Self::VerificationFailed(reason) => {
                write!(f, "CliError::VerificationFailed({reason:?})")
            }
            Self::InvalidId(_) => f.write_str("CliError::InvalidId(..)"),
            Self::Storage(err) => write!(f, "CliError::Storage({err:?})"),
            // Zero-leak redaction: render only the error kind, never the raw
            // payload (which may embed filesystem paths or other sensitive text).
            Self::Io(err) => write!(f, "CliError::Io({:?})", err.kind()),
            Self::DpopRejected { reason } => {
                write!(f, "CliError::DpopRejected({reason:?})")
            }
            Self::VaultSessionLocked => f.write_str("CliError::VaultSessionLocked"),
            Self::VaultSessionExpired => f.write_str("CliError::VaultSessionExpired"),
            Self::VaultSecretZeroizationFailed => {
                f.write_str("CliError::VaultSecretZeroizationFailed")
            }
            Self::InvalidConfig(reason) => write!(f, "CliError::InvalidConfig({reason:?})"),
            Self::TransportFailed => f.write_str("CliError::TransportFailed"),
            Self::ApiError { status, code } => {
                write!(
                    f,
                    "CliError::ApiError {{ status: {status}, code: {code:?} }}"
                )
            }
            Self::DpopDeviceMismatch => f.write_str("CliError::DpopDeviceMismatch"),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkOrTraversal => {
                f.write_str("path rejected: symlink, traversal, or non-regular file")
            }
            Self::PinCapExceeded { kind, limit } => {
                write!(f, "pin cap exceeded: {kind:?} (limit: {limit})")
            }
            Self::PinFileCorrupt => f.write_str("pin file is corrupt or truncated (fail-closed)"),
            Self::PinRollbackDetected => {
                f.write_str("monotonic trust pin regression detected (fail-closed)")
            }
            Self::VerificationFailed(reason) => {
                write!(f, "pre-decrypt verification failed: {reason}")
            }
            Self::InvalidId(err) => write!(f, "{err}"),
            Self::Storage(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "I/O error (kind: {:?})", err.kind()),
            Self::DpopRejected { reason } => {
                write!(f, "DPoP proof rejected: {reason} (fail-closed)")
            }
            Self::VaultSessionLocked => {
                f.write_str("vault session is locked; unlock required (fail-closed)")
            }
            Self::VaultSessionExpired => {
                f.write_str("vault session expired; unlock required (fail-closed)")
            }
            Self::VaultSecretZeroizationFailed => {
                f.write_str("vault secret zeroization failed (fail-closed)")
            }
            Self::InvalidConfig(reason) => {
                write!(f, "invalid client configuration: {reason} (fail-closed)")
            }
            Self::TransportFailed => {
                f.write_str("HTTP transport failed before a response was received (fail-closed)")
            }
            Self::ApiError { status, code } => {
                write!(f, "server API error: HTTP {status} ({code})")
            }
            Self::DpopDeviceMismatch => f.write_str(
                "DPoP device mismatch: session bound to a different device (fail-closed)",
            ),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidId(err) => Some(err),
            Self::Storage(err) => Some(err),
            // The raw `io::Error` payload is deliberately never exposed as a
            // source: its message may embed filesystem paths or other sensitive
            // text. Only the kind is surfaced via `Display`/`Debug`.
            Self::Io(_) => None,
            _ => None,
        }
    }
}

impl From<InvalidIdError> for CliError {
    fn from(err: InvalidIdError) -> Self {
        Self::InvalidId(err)
    }
}

impl From<StorageError> for CliError {
    fn from(err: StorageError) -> Self {
        Self::Storage(err)
    }
}

impl From<std::io::Error> for CliError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for CliError {
    fn from(_err: serde_json::Error) -> Self {
        // Fail closed: a malformed pin file is corrupt, never silently reset.
        Self::PinFileCorrupt
    }
}
