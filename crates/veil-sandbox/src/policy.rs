//! Validated sandbox policy surface: [`SandboxPolicy`], [`IsolationMode`],
//! and [`BackendKind`].
//!
//! The policy is the single source of truth for what a sandboxed document
//! worker may do: it always rejects network access, bounds frame and scratch
//! sizes, and requires a non-empty executable path. [`SandboxPolicy::validate`]
//! is the fail-closed gate every executor must call before spawning a worker.

use serde::{Deserialize, Serialize};

use crate::error::{Result, SandboxError};

/// Maximum accepted single-frame document payload size (64 KiB), matching the
/// hard `VMEM` frame cap from
/// `docs/architecture/05-os-sandboxing-ci-and-supply-chain.md` §1.
pub const MAX_FRAME_BYTES: u64 = 64 * 1024;

/// Which isolation backend a worker would run under.
///
/// The native backends (Linux namespaces/seccomp, Windows AppContainer,
/// macOS Seatbelt) land in sibling stories; this enum is the stable seam
/// those backends will implement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendKind {
    /// Native OS isolation (namespace/seccomp, AppContainer, or Seatbelt),
    /// selected per-platform by sibling stories.
    Native,
    /// Pipe-isolated fallback executor (`OsPipeSandboxExecutor`) used only
    /// under `IsolationMode::PlatformAdaptive` on pre-submission startup
    /// failure. Pairs with `IsolationMode::Strict` only as an invalid
    /// policy (`strict-mode-forbids-os-pipe`).
    OsPipe,
}

/// How strictly Veil must isolate a document worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    /// Fail closed: if no native isolation backend is available, refuse to
    /// run the worker at all (zero silent downgrade). The
    /// `(Strict, BackendKind::OsPipe)` combination is rejected outright
    /// with `SandboxError::InvalidPolicy("strict-mode-forbids-os-pipe")`.
    Strict,
    /// Fall back to the pipe-isolated executor strictly on pre-submission
    /// startup failure — never after any document bytes have been submitted.
    PlatformAdaptive,
}

/// Validated resource bounds for a sandboxed document worker session.
///
/// Construct via [`SandboxPolicy::new`], which validates eagerly; every
/// executor must additionally call [`SandboxPolicy::validate`] before
/// spawning (defense in depth against hand-constructed values).
#[derive(Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    executable: String,
    isolation: IsolationMode,
    backend: BackendKind,
    max_frame_bytes: u64,
    max_scratch_bytes: u64,
    allow_network: bool,
}

impl SandboxPolicy {
    /// Construct and validate a new sandbox policy.
    ///
    /// `allow_network` is always forced to `false` regardless of the
    /// argument: sandboxed document workers must never have outbound
    /// network access (parent user story #30). The argument is retained so
    /// callers that request network access receive a typed error rather
    /// than a silent surprise.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when `allow_network` is
    /// `true`, `max_frame_bytes` is `0` or greater than
    /// [`MAX_FRAME_BYTES`], `max_scratch_bytes` is `0`, `executable`
    /// is empty, or the combination
    /// `(IsolationMode::Strict, BackendKind::OsPipe)` is requested —
    /// strict mode forbids the pipe-isolated fallback backend and fails
    /// closed with `"strict-mode-forbids-os-pipe"`.
    pub fn new(
        executable: impl Into<String>,
        isolation: IsolationMode,
        backend: BackendKind,
        max_frame_bytes: u64,
        max_scratch_bytes: u64,
        allow_network: bool,
    ) -> Result<Self> {
        let policy = Self {
            executable: executable.into(),
            isolation,
            backend,
            max_frame_bytes,
            max_scratch_bytes,
            allow_network,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Fail-closed validation of this policy.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when the policy permits
    /// network access, declares an out-of-range frame size (`0` or
    /// `> 65_536` bytes), declares a zero scratch budget, names an
    /// empty executable path, or pairs `IsolationMode::Strict` with
    /// `BackendKind::OsPipe` (strict mode forbids the pipe-isolated
    /// fallback backend; reason `"strict-mode-forbids-os-pipe"`).
    pub fn validate(&self) -> Result<()> {
        if self.isolation == IsolationMode::Strict && self.backend == BackendKind::OsPipe {
            return Err(SandboxError::invalid_policy("strict-mode-forbids-os-pipe"));
        }
        if self.allow_network {
            return Err(SandboxError::invalid_policy("network-access-forbidden"));
        }
        if self.max_frame_bytes == 0 || self.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(SandboxError::invalid_policy("frame-size-out-of-bounds"));
        }
        if self.max_scratch_bytes == 0 {
            return Err(SandboxError::invalid_policy("scratch-budget-zero"));
        }
        if self.executable.is_empty() {
            return Err(SandboxError::invalid_policy("empty-executable-path"));
        }
        Ok(())
    }

    /// The sandboxed worker executable path.
    ///
    /// Never rendered by this crate's `Debug`/`Display` output; callers
    /// that log policy values must redact it themselves.
    #[must_use]
    pub fn executable(&self) -> &str {
        &self.executable
    }

    /// The requested isolation posture.
    #[must_use]
    pub fn isolation(&self) -> IsolationMode {
        self.isolation
    }

    /// The requested isolation backend.
    #[must_use]
    pub fn backend(&self) -> BackendKind {
        self.backend
    }

    /// The maximum single-frame document payload size in bytes.
    #[must_use]
    pub fn max_frame_bytes(&self) -> u64 {
        self.max_frame_bytes
    }

    /// The maximum scratch directory budget in bytes.
    #[must_use]
    pub fn max_scratch_bytes(&self) -> u64 {
        self.max_scratch_bytes
    }

    /// Always `false`: sandboxed workers never have network access.
    #[must_use]
    pub fn allow_network(&self) -> bool {
        false
    }
}

/// Hand-written `Debug` so the executable path is redacted: raw paths must
/// never leak into logs or diagnostics (zero-leak policy).
impl std::fmt::Debug for SandboxPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxPolicy")
            .field("executable", &"<redacted>")
            .field("isolation", &self.isolation)
            .field("backend", &self.backend)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_scratch_bytes", &self.max_scratch_bytes)
            .field("allow_network", &self.allow_network)
            .finish()
    }
}

/// Test-only constructor for a raw `(IsolationMode::Strict,
/// BackendKind::OsPipe)` policy that bypasses [`SandboxPolicy::new`]'s
/// validation, so tests can prove the defense-in-depth checks in
/// [`SandboxPolicy::validate`] and
/// [`SandboxPostureManager::open_session`](crate::posture::SandboxPostureManager::open_session)
/// fail closed independently. Never available in production builds.
#[cfg(test)]
pub(crate) fn raw_strict_os_pipe_for_tests(executable: &str) -> SandboxPolicy {
    SandboxPolicy {
        executable: executable.to_owned(),
        isolation: IsolationMode::Strict,
        backend: BackendKind::OsPipe,
        max_frame_bytes: 64 * 1024,
        max_scratch_bytes: 64 * 1024,
        allow_network: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(
        executable: &str,
        isolation: IsolationMode,
        backend: BackendKind,
        frame: u64,
        scratch: u64,
        network: bool,
    ) -> Result<SandboxPolicy> {
        SandboxPolicy::new(executable, isolation, backend, frame, scratch, network)
    }

    /// Lint-safe replacement for `Result::expect_err`: asserts the value is
    /// an error and returns it, without using the denied `expect_err` API.
    fn match_err<T>(result: Result<T>, context: &'static str) -> SandboxError {
        match result {
            Ok(_) => {
                // Test-only failure path; `panic` lint is satisfied because
                // this branch is unreachable in passing runs and the message
                // contains no sensitive data.
                #[allow(clippy::panic)]
                {
                    panic!("expected an error: {context}");
                }
            }
            Err(err) => err,
        }
    }

    /// Lint-safe replacement for `Result::expect`.
    fn match_ok<T>(result: Result<T>, context: &'static str) -> T {
        match result {
            Ok(value) => value,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("expected success ({context}): {err}");
                }
            }
        }
    }

    #[test]
    fn accepts_valid_policy_and_exposes_bounds() -> Result<()> {
        let p = policy(
            "/usr/bin/veil-lok-worker",
            IsolationMode::Strict,
            BackendKind::Native,
            65_536,
            1024 * 1024,
            false,
        )?;
        p.validate()?;
        assert_eq!(p.executable(), "/usr/bin/veil-lok-worker");
        assert_eq!(p.isolation(), IsolationMode::Strict);
        assert_eq!(p.backend(), BackendKind::Native);
        assert_eq!(p.max_frame_bytes(), MAX_FRAME_BYTES);
        assert_eq!(p.max_scratch_bytes(), 1024 * 1024);
        assert!(!p.allow_network());
        Ok(())
    }

    #[test]
    fn validate_rejects_network_enabled() {
        let policy_result = policy(
            "/bin/worker",
            IsolationMode::Strict,
            BackendKind::Native,
            1024,
            1024,
            true,
        );
        let err = match_err(policy_result, "network-enabled policy must be rejected");
        assert_eq!(err, SandboxError::InvalidPolicy("network-access-forbidden"));
    }

    #[test]
    fn validate_rejects_zero_and_oversized_frame_bounds() {
        for frame in [0u64, MAX_FRAME_BYTES + 1, u64::MAX] {
            let policy_result = policy(
                "/bin/worker",
                IsolationMode::Strict,
                BackendKind::Native,
                frame,
                1024,
                false,
            );
            let err = match_err(policy_result, "out-of-bounds frame size must be rejected");
            assert_eq!(err, SandboxError::InvalidPolicy("frame-size-out-of-bounds"));
        }
    }

    #[test]
    fn validate_rejects_zero_scratch_budget() {
        let policy_result = policy(
            "/bin/worker",
            IsolationMode::Strict,
            BackendKind::Native,
            1024,
            0,
            false,
        );
        let err = match_err(policy_result, "zero scratch budget must be rejected");
        assert_eq!(err, SandboxError::InvalidPolicy("scratch-budget-zero"));
    }

    #[test]
    fn validate_rejects_empty_executable_path() {
        let policy_result = policy(
            "",
            IsolationMode::Strict,
            BackendKind::Native,
            1024,
            1024,
            false,
        );
        let err = match_err(policy_result, "empty executable path must be rejected");
        assert_eq!(err, SandboxError::InvalidPolicy("empty-executable-path"));
    }

    #[test]
    fn strict_mode_forbids_os_pipe_backend() {
        // Story #119: (Strict, OsPipe) is an invalid policy combination and
        // must fail closed at construction time with the exact typed error.
        let policy_result = policy(
            "/bin/worker",
            IsolationMode::Strict,
            BackendKind::OsPipe,
            1024,
            1024,
            false,
        );
        let err = match_err(policy_result, "strict + os-pipe must be rejected");
        assert_eq!(
            err,
            SandboxError::InvalidPolicy("strict-mode-forbids-os-pipe")
        );
    }

    #[test]
    fn validate_rejects_strict_os_pipe_on_raw_struct_literal() {
        // Defense in depth: even a hand-constructed policy that bypasses
        // `SandboxPolicy::new` must be rejected by `validate`.
        let raw = raw_strict_os_pipe_for_tests("/bin/worker");
        let err = match raw.validate() {
            Ok(_) => {
                #[allow(clippy::panic)]
                {
                    panic!("raw strict + os-pipe policy must not validate");
                }
            }
            Err(err) => err,
        };
        assert_eq!(
            err,
            SandboxError::InvalidPolicy("strict-mode-forbids-os-pipe")
        );
    }

    #[test]
    fn strict_native_and_adaptive_os_pipe_remain_valid() {
        // The new rejection must not disturb the other valid combinations.
        let strict_native = policy(
            "/bin/worker",
            IsolationMode::Strict,
            BackendKind::Native,
            1024,
            1024,
            false,
        );
        assert!(strict_native.is_ok());
        let adaptive_pipe = policy(
            "/bin/worker",
            IsolationMode::PlatformAdaptive,
            BackendKind::OsPipe,
            1024,
            1024,
            false,
        );
        assert!(adaptive_pipe.is_ok());
    }

    #[test]
    fn debug_redacts_executable_path() {
        let policy_result = policy(
            "/secret/worker/path",
            IsolationMode::Strict,
            BackendKind::Native,
            1024,
            1024,
            false,
        );
        let p = match_ok(policy_result, "valid policy");
        let rendered = format!("{p:?}");
        assert!(rendered.contains("<redacted>"), "debug output: {rendered}");
        assert!(
            !rendered.contains("/secret/worker/path"),
            "debug output leaked the path: {rendered}"
        );
    }

    #[test]
    fn frame_boundary_accepts_max_and_rejects_one_over() -> Result<()> {
        let at_max = policy(
            "/bin/worker",
            IsolationMode::PlatformAdaptive,
            BackendKind::OsPipe,
            MAX_FRAME_BYTES,
            1,
            false,
        )?;
        at_max.validate()?;
        assert!(policy(
            "/bin/worker",
            IsolationMode::PlatformAdaptive,
            BackendKind::OsPipe,
            MAX_FRAME_BYTES + 1,
            1,
            false
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn serde_round_trip_preserves_policy_fields() -> Result<()> {
        let p = policy(
            "/bin/worker",
            IsolationMode::PlatformAdaptive,
            BackendKind::OsPipe,
            4096,
            8192,
            false,
        )?;
        let isolation = serde_json_round_trip(p.isolation())?;
        let backend = serde_json_round_trip(p.backend())?;
        assert_eq!(isolation, IsolationMode::PlatformAdaptive);
        assert_eq!(backend, BackendKind::OsPipe);
        Ok(())
    }

    fn serde_json_round_trip<T>(value: T) -> Result<T>
    where
        T: Serialize + serde::de::DeserializeOwned,
    {
        let json = serde_json::to_string(&value)
            .map_err(|_| SandboxError::invalid_policy("serialize-failed"))?;
        serde_json::from_str(&json).map_err(|_| SandboxError::invalid_policy("deserialize-failed"))
    }
}
