//! Typed error surface for `veil-sandbox`.
//!
//! Zero-leak policy: every variant carries only structural metadata
//! (static operation labels, `std::io::ErrorKind`, and bounded numeric
//! limits) — never raw filesystem paths, channel tokens, or document
//! bytes — so errors are safe to surface in logs, UI copy, and remote
//! diagnostics.

use std::fmt;

/// Result alias used throughout `veil-sandbox`.
pub type Result<T> = std::result::Result<T, SandboxError>;

/// Typed error category for every failure mode in `veil-sandbox`.
///
/// `Debug`/`Display` render only static labels and error kinds; the
/// `Io` variant never exposes the raw `std::io::Error` payload (which
/// may embed filesystem paths or other sensitive text) — only its
/// [`std::io::ErrorKind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    /// The [`SandboxPolicy`](crate::SandboxPolicy) failed validation
    /// (network enabled, frame/scratch bounds out of range, or an empty
    /// executable path). Carries only a static reason code.
    InvalidPolicy(&'static str),
    /// A frame name or path component failed single-component
    /// validation (path separator, `.`, `..`, NUL, or empty). The
    /// offending value is NEVER included.
    InvalidComponent(&'static str),
    /// The bounded scratch quota would be exceeded by the requested
    /// write. Carries the configured limit in bytes only.
    ScratchQuotaExceeded {
        /// The configured scratch limit in bytes.
        limit_bytes: u64,
    },
    /// A `VMEM` pipe frame was malformed, mis-authenticated, or
    /// exceeded the hard 64 KiB payload cap. Carries only a static
    /// reason code.
    VmemFrame(&'static str),
    /// No native isolation backend is available for the requested
    /// isolation posture. In `IsolationMode::Strict` this fails closed
    /// with zero fallback.
    NativeBackendUnavailable,
    /// The sandboxed worker exited, or its pipe transport failed.
    /// Carries only the process exit status (when available) — never
    /// worker output payloads.
    WorkerFailed {
        /// The child process exit status code, when the child exited
        /// normally with a code.
        exit_code: Option<i32>,
    },
    /// The OS CSPRNG source was unavailable, so no channel token or
    /// lease name could be generated. Fails closed everywhere: no
    /// fallback entropy source is ever used.
    EntropyUnavailable,
    /// A native OS sandbox primitive failed on Windows (AppContainer
    /// profile/SID creation, hidden desktop, Job Object limits or
    /// assignment, protected DACL, anonymous pipes, or process thread
    /// attribute lists). Carries only a static reason code — never raw
    /// paths, SIDs, or Win32 error message strings.
    NativeSandbox(&'static str),
    /// The underlying I/O operation failed. The source
    /// [`std::io::ErrorKind`] is preserved for programmatic inspection
    /// but the raw error payload is never rendered.
    Io(std::io::ErrorKind),
}

impl SandboxError {
    /// Construct a [`SandboxError::InvalidPolicy`] variant with a static
    /// machine-readable reason code (never echoes raw input).
    #[must_use]
    pub fn invalid_policy(reason: &'static str) -> Self {
        Self::InvalidPolicy(reason)
    }

    /// Construct a [`SandboxError::InvalidComponent`] variant with a static
    /// machine-readable reason code (never echoes the offending value).
    #[must_use]
    pub fn invalid_component(reason: &'static str) -> Self {
        Self::InvalidComponent(reason)
    }

    /// Construct a [`SandboxError::ScratchQuotaExceeded`] variant.
    #[must_use]
    pub fn scratch_quota_exceeded(limit_bytes: u64) -> Self {
        Self::ScratchQuotaExceeded { limit_bytes }
    }

    /// Construct a [`SandboxError::VmemFrame`] variant with a static
    /// machine-readable reason code.
    #[must_use]
    pub fn vmem_frame(reason: &'static str) -> Self {
        Self::VmemFrame(reason)
    }

    /// Construct a [`SandboxError::NativeSandbox`] variant with a static
    /// machine-readable reason code (never echoes raw paths, SIDs, or
    /// Win32 message strings).
    #[must_use]
    pub fn native_sandbox(reason: &'static str) -> Self {
        Self::NativeSandbox(reason)
    }

    /// Construct a [`SandboxError::WorkerFailed`] variant from an
    /// optional exit status.
    #[must_use]
    pub fn worker_failed(exit_code: Option<i32>) -> Self {
        Self::WorkerFailed { exit_code }
    }

    /// The [`std::io::ErrorKind`] behind this error, when the error is
    /// an I/O failure. Used by callers that branch on I/O conditions
    /// without ever seeing raw payloads.
    #[must_use]
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Io(kind) => Some(*kind),
            _ => None,
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(reason) => {
                write!(f, "invalid sandbox policy: {reason}")
            }
            Self::InvalidComponent(reason) => {
                write!(f, "invalid sandbox component: {reason}")
            }
            Self::ScratchQuotaExceeded { limit_bytes } => {
                write!(f, "scratch quota exceeded (limit: {limit_bytes} bytes)")
            }
            Self::VmemFrame(reason) => {
                write!(f, "vmem frame rejected: {reason}")
            }
            Self::NativeBackendUnavailable => f.write_str(
                "native isolation backend unavailable (strict posture refuses fallback)",
            ),
            Self::WorkerFailed { exit_code } => match exit_code {
                Some(code) => write!(f, "sandboxed worker failed (exit code: {code})"),
                None => f.write_str("sandboxed worker failed"),
            },
            Self::NativeSandbox(reason) => {
                write!(f, "native sandbox primitive failed: {reason}")
            }
            Self::EntropyUnavailable => f.write_str("OS CSPRNG unavailable (no entropy source)"),
            Self::Io(kind) => write!(f, "sandbox I/O error (kind: {kind:?})"),
        }
    }
}

impl std::error::Error for SandboxError {}

impl From<std::io::Error> for SandboxError {
    fn from(err: std::io::Error) -> Self {
        // Redaction boundary: retain only the error kind, never the raw
        // payload (which may embed filesystem paths or sensitive text).
        Self::Io(err.kind())
    }
}

#[cfg(test)]
mod tests {
    use super::SandboxError;

    #[test]
    fn native_sandbox_variant_renders_only_static_reason_code() {
        let err = SandboxError::native_sandbox("appcontainer_profile");
        assert_eq!(
            err.to_string(),
            "native sandbox primitive failed: appcontainer_profile"
        );
        assert_eq!(err, SandboxError::NativeSandbox("appcontainer_profile"));
        assert_eq!(err.io_kind(), None);
    }

    #[test]
    fn native_sandbox_variant_is_clone_eq_debug() {
        let err = SandboxError::NativeSandbox("job_object_limits");
        assert_eq!(err.clone(), err);
        assert!(format!("{err:?}").contains("job_object_limits"));
    }
}
