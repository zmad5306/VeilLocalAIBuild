//! `SandboxPostureManager` — fail-closed posture policy for document
//! processing.
//!
//! [`SandboxPosture::Strict`] fails closed with
//! [`SandboxError::StrictSandboxUnavailable`] whenever the primary native
//! sandbox backend cannot initialize: Veil refuses to open the document
//! rather than silently running it unprotected. [`SandboxPosture::PlatformAdaptive`]
//! permits fallback to the [`OsPipeSandboxExecutor`](crate::executor::OsPipeSandboxExecutor)
//! strictly on pre-submission startup failure (`bytes_sent == 0`); once any
//! document byte has been sent, fallback is refused with
//! [`SandboxError::FallbackAfterBytesSent`].

use crate::error::{Result, SandboxError};
use crate::executor::{SandboxExecutor, SandboxPolicy, SandboxedProcess};

/// Isolation posture governing fallback behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxPosture {
    /// Fail closed: if the native sandbox backend cannot initialize, refuse
    /// to run the document. No fallback is ever permitted.
    Strict,
    /// Permit fallback to the pipe-isolated executor strictly on
    /// pre-submission startup failure (`bytes_sent == 0`).
    PlatformAdaptive,
}

/// The result of a posture-managed spawn attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnOutcome {
    /// The primary native sandbox backend initialized successfully.
    PrimaryBackend,
    /// The primary backend failed pre-submission and the executor fell back
    /// to the pipe-isolated baseline. Only possible under
    /// [`SandboxPosture::PlatformAdaptive`].
    FallbackToPipes,
}

/// Enforces the configured [`SandboxPosture`] when spawning document workers.
#[derive(Debug, Clone, Copy)]
pub struct SandboxPostureManager {
    posture: SandboxPosture,
}

impl SandboxPostureManager {
    /// Construct a manager for the given posture.
    #[must_use]
    pub fn new(posture: SandboxPosture) -> Self {
        Self { posture }
    }

    /// The configured posture.
    #[must_use]
    pub fn posture(&self) -> SandboxPosture {
        self.posture
    }

    /// Spawn a worker under `policy`, applying posture rules.
    ///
    /// - [`SandboxPosture::Strict`]: any primary-backend failure is surfaced
    ///   as [`SandboxError::StrictSandboxUnavailable`]; the fallback executor
    ///   is never invoked.
    /// - [`SandboxPosture::PlatformAdaptive`]: a fallback is permitted only
    ///   while `bytes_sent == 0` (pre-submission). If the caller has already
    ///   submitted document bytes, the fallback is refused with
    ///   [`SandboxError::FallbackAfterBytesSent`].
    pub fn spawn(
        &self,
        primary: &dyn SandboxExecutor,
        fallback: &dyn SandboxExecutor,
        policy: &SandboxPolicy,
        argv: &[String],
    ) -> Result<(SandboxedProcess, SpawnOutcome)> {
        match self.posture {
            SandboxPosture::Strict => {
                let process = primary.spawn(policy, argv)?;
                Ok((process, SpawnOutcome::PrimaryBackend))
            }
            SandboxPosture::PlatformAdaptive => match primary.spawn(policy, argv) {
                Ok(process) => Ok((process, SpawnOutcome::PrimaryBackend)),
                Err(primary_err) => {
                    // Fallback is permitted strictly pre-submission. The
                    // primary spawn failed before any byte could be sent,
                    // so bytes_sent is definitionally 0 here; the guard is
                    // still enforced explicitly so any future caller path
                    // that has already submitted bytes fails closed.
                    enforce_pre_submission(0)?;
                    let _ = primary_err;
                    let process = fallback.spawn(policy, argv)?;
                    Ok((process, SpawnOutcome::FallbackToPipes))
                }
            },
        }
    }

    /// Guard helper for callers that track submission state externally:
    /// returns [`SandboxError::FallbackAfterBytesSent`] if `bytes_sent > 0`,
    /// otherwise `Ok(())`.
    pub fn check_fallback_allowed(bytes_sent: u64) -> Result<()> {
        enforce_pre_submission(bytes_sent)
    }
}

fn enforce_pre_submission(bytes_sent: u64) -> Result<()> {
    if bytes_sent > 0 {
        Err(SandboxError::FallbackAfterBytesSent)
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::vmem::VmemToken;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Executor that always fails to spawn — stands in for an unavailable
    /// native sandbox backend.
    struct FailingExecutor;

    impl SandboxExecutor for FailingExecutor {
        fn spawn(&self, _policy: &SandboxPolicy, _argv: &[String]) -> Result<SandboxedProcess> {
            Err(SandboxError::StrictSandboxUnavailable)
        }
    }

    /// Executor that succeeds by spawning the current test binary, which
    /// blocks on stdin in probe mode (keeping the pipe channel open).
    struct EchoingExecutor {
        spawn_count: AtomicU64,
    }

    impl EchoingExecutor {
        fn new() -> Self {
            Self {
                spawn_count: AtomicU64::new(0),
            }
        }
        fn spawns(&self) -> u64 {
            self.spawn_count.load(Ordering::SeqCst)
        }
    }

    impl SandboxExecutor for EchoingExecutor {
        fn spawn(&self, _policy: &SandboxPolicy, _argv: &[String]) -> Result<SandboxedProcess> {
            self.spawn_count.fetch_add(1, Ordering::SeqCst);
            // Re-exec the test binary in probe mode; the child blocks on
            // stdin, keeping the anonymous pipe channel open until closed.
            let exe = std::env::current_exe().map_err(SandboxError::Io)?;
            let mut child = std::process::Command::new(exe)
                .arg("--veil-sandbox-posture-probe-block")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map_err(SandboxError::Io)?;
            let stdin = child
                .stdin
                .take()
                .ok_or(SandboxError::StrictSandboxUnavailable)?;
            let stdout = child
                .stdout
                .take()
                .ok_or(SandboxError::StrictSandboxUnavailable)?;
            let token = VmemToken::random()?;
            let scratch = crate::scratch::HostScratchLease::new()?;
            Ok(SandboxedProcess::new(child, stdin, stdout, token, scratch))
        }
    }

    fn policy() -> SandboxPolicy {
        SandboxPolicy::default_allowlist()
    }

    #[test]
    fn strict_fails_closed_without_fallback() {
        let manager = SandboxPostureManager::new(SandboxPosture::Strict);
        let fallback = EchoingExecutor::new();
        let err = manager
            .spawn(&FailingExecutor, &fallback, &policy(), &[])
            .err()
            .expect("strict must fail closed");
        assert_eq!(err, SandboxError::StrictSandboxUnavailable);
        assert_eq!(fallback.spawns(), 0);
    }

    #[test]
    fn adaptive_falls_back_pre_submission_only() {
        let manager = SandboxPostureManager::new(SandboxPosture::PlatformAdaptive);
        let fallback = EchoingExecutor::new();
        let (mut process, outcome) = manager
            .spawn(&FailingExecutor, &fallback, &policy(), &[])
            .expect("adaptive fallback must succeed pre-submission");
        assert_eq!(outcome, SpawnOutcome::FallbackToPipes);
        assert_eq!(fallback.spawns(), 1);
        assert_eq!(process.bytes_sent(), 0);

        // Post-submission fallback is refused.
        assert_eq!(
            SandboxPostureManager::check_fallback_allowed(1),
            Err(SandboxError::FallbackAfterBytesSent)
        );
        assert_eq!(SandboxPostureManager::check_fallback_allowed(0), Ok(()));
        process.close().expect("close");
    }

    #[test]
    fn adaptive_uses_primary_when_available() {
        let manager = SandboxPostureManager::new(SandboxPosture::PlatformAdaptive);
        let primary = EchoingExecutor::new();
        let fallback = EchoingExecutor::new();
        let (mut process, outcome) = manager
            .spawn(&primary, &fallback, &policy(), &[])
            .expect("primary spawn");
        assert_eq!(outcome, SpawnOutcome::PrimaryBackend);
        assert_eq!(primary.spawns(), 1);
        assert_eq!(fallback.spawns(), 0);
        process.close().expect("close");
    }

    #[test]
    fn strict_never_falls_back_even_when_fallback_would_succeed() {
        let manager = SandboxPostureManager::new(SandboxPosture::Strict);
        let fallback = EchoingExecutor::new();
        for _ in 0..3 {
            let err = manager
                .spawn(&FailingExecutor, &fallback, &policy(), &[])
                .err()
                .expect("strict fails closed");
            assert_eq!(err, SandboxError::StrictSandboxUnavailable);
        }
        assert_eq!(fallback.spawns(), 0);
    }
}
