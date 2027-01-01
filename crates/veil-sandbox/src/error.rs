//! Typed error surface for `veil-sandbox`.
//!
//! Zero-leak policy: every variant carries only structural metadata (kinds,
//! lengths, static reason codes) — never tokens, payload bytes, raw paths, or
//! ambient environment contents — so errors are safe to surface in logs and
//! UI copy.

use std::fmt;

/// Result alias used throughout `veil-sandbox`.
pub type Result<T> = std::result::Result<T, SandboxError>;

/// Typed error category for every failure mode in `veil-sandbox`.
///
/// `Debug`/`Display` render only structural metadata; secret material
/// (tokens, payloads) is never included.
pub enum SandboxError {
    /// The OS CSPRNG (`getrandom`) failed; fail closed rather than reuse
    /// predictable material.
    RngFailure,
    /// A `VMEM` frame carried a bad magic header (not `b"VMEM"`).
    InvalidMagic,
    /// A `VMEM` frame carried an unsupported protocol version.
    InvalidVersion,
    /// A `VMEM` frame declared a payload length above
    /// [`MAX_VMEM_FRAME_PAYLOAD`](crate::vmem::MAX_VMEM_FRAME_PAYLOAD).
    /// Rejected before any payload allocation.
    OversizedFrame {
        /// The configured per-frame payload cap (bytes).
        limit: usize,
    },
    /// A `VMEM` frame's 256-bit channel token failed constant-time
    /// verification. The offending token is never rendered.
    TokenMismatch,
    /// A `VMEM` frame was truncated (header or payload ended early).
    TruncatedFrame,
    /// A scratch file name failed canonical validation (empty, contains a
    /// path separator, or is `.`/`..`). The offending value is never
    /// included.
    InvalidScratchName(&'static str),
    /// The underlying I/O operation failed. The source `std::io::Error` is
    /// preserved for programmatic inspection but its raw payload is never
    /// rendered by this error's own `Display`/`Debug` output.
    Io(std::io::Error),
    /// Strict posture: the primary native sandbox backend failed to
    /// initialize and Veil refuses to run the document unprotected. No
    /// fallback is permitted under [`Strict`](crate::posture::SandboxPosture::Strict).
    StrictSandboxUnavailable,
    /// Adaptive posture: a fallback to the pipe-isolated executor was
    /// attempted after document bytes had already been sent to a worker.
    /// Fallback is only permitted strictly pre-submission.
    FallbackAfterBytesSent,
}

impl SandboxError {
    /// Construct a [`SandboxError::OversizedFrame`] variant carrying the
    /// configured per-frame payload cap.
    #[must_use]
    pub fn oversized_frame(limit: usize) -> Self {
        Self::OversizedFrame { limit }
    }

    /// Construct a [`SandboxError::InvalidScratchName`] variant with a
    /// static machine-readable reason code (never echoes the offending name).
    #[must_use]
    pub fn invalid_scratch_name(reason: &'static str) -> Self {
        Self::InvalidScratchName(reason)
    }
}

impl Clone for SandboxError {
    fn clone(&self) -> Self {
        match self {
            Self::RngFailure => Self::RngFailure,
            Self::InvalidMagic => Self::InvalidMagic,
            Self::InvalidVersion => Self::InvalidVersion,
            Self::OversizedFrame { limit } => Self::OversizedFrame { limit: *limit },
            Self::TokenMismatch => Self::TokenMismatch,
            Self::TruncatedFrame => Self::TruncatedFrame,
            Self::InvalidScratchName(reason) => Self::InvalidScratchName(reason),
            Self::Io(err) => Self::Io(std::io::Error::from(err.kind())),
            Self::StrictSandboxUnavailable => Self::StrictSandboxUnavailable,
            Self::FallbackAfterBytesSent => Self::FallbackAfterBytesSent,
        }
    }
}

impl PartialEq for SandboxError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::RngFailure, Self::RngFailure) => true,
            (Self::InvalidMagic, Self::InvalidMagic) => true,
            (Self::InvalidVersion, Self::InvalidVersion) => true,
            (Self::OversizedFrame { limit: a }, Self::OversizedFrame { limit: b }) => a == b,
            (Self::TokenMismatch, Self::TokenMismatch) => true,
            (Self::TruncatedFrame, Self::TruncatedFrame) => true,
            (Self::InvalidScratchName(a), Self::InvalidScratchName(b)) => a == b,
            // Compare by error kind only — never the raw payload.
            (Self::Io(a), Self::Io(b)) => a.kind() == b.kind(),
            (Self::StrictSandboxUnavailable, Self::StrictSandboxUnavailable) => true,
            (Self::FallbackAfterBytesSent, Self::FallbackAfterBytesSent) => true,
            _ => false,
        }
    }
}

impl Eq for SandboxError {}

impl fmt::Debug for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailure => f.write_str("SandboxError::RngFailure"),
            Self::InvalidMagic => f.write_str("SandboxError::InvalidMagic"),
            Self::InvalidVersion => f.write_str("SandboxError::InvalidVersion"),
            Self::OversizedFrame { limit } => {
                write!(f, "SandboxError::OversizedFrame {{ limit: {limit} }}")
            }
            Self::TokenMismatch => f.write_str("SandboxError::TokenMismatch"),
            Self::TruncatedFrame => f.write_str("SandboxError::TruncatedFrame"),
            Self::InvalidScratchName(reason) => {
                write!(f, "SandboxError::InvalidScratchName({reason:?})")
            }
            // Zero-leak redaction: render only the error kind, never the raw
            // payload (which may embed filesystem paths or other sensitive text).
            Self::Io(err) => write!(f, "SandboxError::Io({:?})", err.kind()),
            Self::StrictSandboxUnavailable => f.write_str("SandboxError::StrictSandboxUnavailable"),
            Self::FallbackAfterBytesSent => f.write_str("SandboxError::FallbackAfterBytesSent"),
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RngFailure => f.write_str("operating-system CSPRNG unavailable"),
            Self::InvalidMagic => f.write_str("VMEM frame rejected: bad magic header"),
            Self::InvalidVersion => f.write_str("VMEM frame rejected: unsupported version"),
            Self::OversizedFrame { limit } => {
                write!(f, "VMEM frame rejected: payload exceeds {limit} byte cap")
            }
            Self::TokenMismatch => f.write_str("VMEM frame rejected: channel token mismatch"),
            Self::TruncatedFrame => f.write_str("VMEM frame rejected: truncated frame"),
            Self::InvalidScratchName(reason) => {
                write!(f, "invalid scratch file name: {reason}")
            }
            Self::Io(err) => write!(f, "sandbox I/O error (kind: {:?})", err.kind()),
            Self::StrictSandboxUnavailable => f.write_str(
                "strict sandbox policy: native sandbox unavailable; refusing to run unprotected",
            ),
            Self::FallbackAfterBytesSent => {
                f.write_str("sandbox fallback refused: document bytes were already sent")
            }
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // The raw `io::Error` payload is deliberately never exposed as a
            // source: its message may embed filesystem paths or other sensitive
            // text. Only the kind is surfaced via `Display`/`Debug`.
            Self::Io(_) => None,
            _ => None,
        }
    }
}

impl From<std::io::Error> for SandboxError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::SandboxError;

    #[test]
    fn debug_and_display_never_leak_secret_material() {
        let err = SandboxError::TokenMismatch;
        let dbg = format!("{err:?}");
        let disp = format!("{err}");
        assert!(dbg.contains("TokenMismatch"));
        assert!(!disp.is_empty());

        let err = SandboxError::oversized_frame(65_536);
        assert_eq!(err, SandboxError::OversizedFrame { limit: 65_536 });
        assert!(format!("{err:?}").contains("65536"));

        let err = SandboxError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        // Raw io payload is redacted; only the kind is rendered.
        assert!(format!("{err:?}").contains("PermissionDenied"));
        assert_eq!(
            err,
            SandboxError::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        );
    }
}
