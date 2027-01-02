//! Isolation posture enforcement: [`SandboxPostureManager`] and
//! [`WorkerSession`].
//!
//! The posture manager is the fail-closed gate for every worker session:
//!
//! - [`IsolationMode::Strict`](crate::IsolationMode::Strict): if no native
//!   isolation backend is available, the session refuses to spawn and
//!   returns [`SandboxError::NativeBackendUnavailable`] — zero silent
//!   downgrade.
//! - [`IsolationMode::PlatformAdaptive`](crate::IsolationMode::PlatformAdaptive):
//!   falls back to the pipe-isolated [`OsPipeSandboxExecutor`] strictly on
//!   pre-submission startup failure. Once any document byte has been
//!   submitted to a worker, failures surface as errors and never trigger
//!   fallback.

use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(test, feature = "__test-injection"))]
use std::sync::Arc;

use crate::error::{Result, SandboxError};
use crate::executor::{OsPipeSandboxExecutor, SandboxExecutor, SandboxWorker};
use crate::policy::{BackendKind, IsolationMode, SandboxPolicy};

/// Enforces the isolation posture for every worker session.
///
/// Construct with [`SandboxPostureManager::new`] and open sessions with
/// [`open_session`](Self::open_session). The manager holds no document
/// bytes; it only decides whether a worker may launch and under which
/// executor.
pub struct SandboxPostureManager {
    native_available: bool,
    #[cfg(any(test, feature = "__test-injection"))]
    injected_executor: Option<Arc<dyn SandboxExecutor + Send + Sync>>,
}

#[cfg(any(test, feature = "__test-injection"))]
impl std::fmt::Debug for SandboxPostureManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxPostureManager")
            .field("native_available", &self.native_available)
            .field("injected_executor", &self.injected_executor.is_some())
            .finish()
    }
}

impl SandboxPostureManager {
    /// Construct a posture manager.
    ///
    /// `native_available` reports whether the platform-native isolation
    /// backend (Linux namespaces/seccomp, Windows AppContainer, macOS
    /// Seatbelt — sibling stories) can initialize on this host.
    #[must_use]
    pub const fn new(native_available: bool) -> Self {
        Self {
            native_available,
            #[cfg(any(test, feature = "__test-injection"))]
            injected_executor: None,
        }
    }

    /// Test-only seam: install a custom [`SandboxExecutor`] that the
    /// posture manager consults instead of its internal executors.
    ///
    /// This lets adversarial tests drive the fallback and post-submission
    /// invariants through the real [`open_session`](Self::open_session)
    /// seam (e.g. proving that a post-submission worker failure surfaces
    /// as an error and never triggers a fallback spawn). Not available in
    /// production builds.
    #[cfg(any(test, feature = "__test-injection"))]
    #[must_use]
    pub fn with_injected_executor(
        mut self,
        executor: Arc<dyn SandboxExecutor + Send + Sync>,
    ) -> Self {
        self.injected_executor = Some(executor);
        self
    }

    /// The executor the posture manager would consult for this policy's
    /// backend: the injected executor when one is installed (test builds),
    /// otherwise the platform-native executor (`LinuxNamespaceSandboxExecutor`
    /// on Linux, `AppContainerSandboxExecutor` on Windows,
    /// `SeatbeltSandboxExecutor` on macOS) or `OsPipeSandboxExecutor`.
    fn executor_for(&self, backend: BackendKind) -> Box<dyn SandboxExecutor> {
        #[cfg(any(test, feature = "__test-injection"))]
        {
            if let Some(executor) = &self.injected_executor {
                return Box::new(SharedExecutor(std::sync::Arc::clone(executor)));
            }
        }
        match backend {
            BackendKind::Native => {
                #[cfg(target_os = "linux")]
                {
                    if self.native_available {
                        Box::new(crate::linux::LinuxNamespaceSandboxExecutor::new())
                    } else {
                        Box::new(NoNativeBackend)
                    }
                }
                #[cfg(target_os = "macos")]
                {
                    if self.native_available {
                        Box::new(crate::macos::SeatbeltSandboxExecutor::new())
                    } else {
                        Box::new(NoNativeBackend)
                    }
                }
                #[cfg(target_os = "windows")]
                {
                    if self.native_available {
                        Box::new(crate::windows::AppContainerSandboxExecutor::new())
                    } else {
                        Box::new(NoNativeBackend)
                    }
                }
                #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
                {
                    Box::new(NoNativeBackend)
                }
            }
            BackendKind::OsPipe => Box::new(OsPipeSandboxExecutor::new()),
        }
    }

    /// Whether the platform-native isolation backend is available.
    #[must_use]
    pub const fn native_available(&self) -> bool {
        self.native_available
    }

    /// Open a worker session under the posture demanded by `policy`.
    ///
    /// # Errors
    ///
    /// - `IsolationMode::Strict` with `BackendKind::OsPipe`: returns
    ///   [`SandboxError::InvalidPolicy`] (`"strict-mode-forbids-os-pipe"`)
    ///   with zero spawns, regardless of native availability.
    /// - `IsolationMode::Strict` with no native backend: returns
    ///   [`SandboxError::NativeBackendUnavailable`] with zero fallback.
    /// - `IsolationMode::PlatformAdaptive`: attempts the policy's backend
    ///   first; on pre-submission startup failure falls back to the
    ///   [`OsPipeSandboxExecutor`](crate::OsPipeSandboxExecutor) exactly
    ///   once.
    /// - Invalid policies always fail with [`SandboxError::InvalidPolicy`].
    pub fn open_session(&self, policy: &SandboxPolicy) -> Result<WorkerSession> {
        policy.validate()?;
        match policy.isolation() {
            IsolationMode::Strict => {
                // Defense in depth: strict mode forbids the pipe-isolated
                // fallback backend outright, even when a native backend is
                // available and even if `policy.validate()` were ever
                // bypassed. Zero spawns, zero scratch allocation.
                if policy.backend() == BackendKind::OsPipe {
                    return Err(SandboxError::invalid_policy("strict-mode-forbids-os-pipe"));
                }
                if !self.native_available {
                    return Err(SandboxError::NativeBackendUnavailable);
                }
                // Single fail-closed spawn path: `executor_for` already
                // selects the real Linux namespace executor on Linux, the
                // real Seatbelt executor on macOS, and the real AppContainer
                // executor on Windows for `BackendKind::Native` (and the
                // always-failing `NoNativeBackend` elsewhere), so a failing
                // native backend propagates its typed error — zero silent
                // downgrade.
                let worker = self.executor_for(policy.backend()).spawn(policy)?;
                Ok(WorkerSession::new(worker, policy))
            }
            IsolationMode::PlatformAdaptive => {
                match self.executor_for(policy.backend()).spawn(policy) {
                    Ok(worker) => Ok(WorkerSession::new(worker, policy)),
                    Err(first) => {
                        // Pre-submission fallback: no document byte has been
                        // handed to any worker yet, so a single fallback to the
                        // pipe-isolated executor is permitted. The fallback is
                        // only attempted when the primary attempt targeted the
                        // native backend; it always uses the internal pipe
                        // executor so a failing injected executor can never
                        // spawn a second time.
                        if policy.backend() == BackendKind::Native {
                            let fallback = OsPipeSandboxExecutor::new();
                            return fallback
                                .spawn(policy)
                                .map(|worker| session_from(worker, policy))
                                .map_err(|_| first);
                        }
                        Err(first)
                    }
                }
            }
        }
    }
}

fn session_from(worker: Box<dyn SandboxWorker>, policy: &SandboxPolicy) -> WorkerSession {
    WorkerSession::new(worker, policy)
}

/// Test-only wrapper that forwards [`SandboxExecutor::spawn`] to a shared
/// injected executor, so tests can count spawn attempts through the real
/// posture seam.
#[cfg(any(test, feature = "__test-injection"))]
struct SharedExecutor(Arc<dyn SandboxExecutor + Send + Sync>);

#[cfg(any(test, feature = "__test-injection"))]
impl std::fmt::Debug for SharedExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedExecutor").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "__test-injection"))]
impl SandboxExecutor for SharedExecutor {
    fn spawn(&self, policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
        self.0.spawn(policy)
    }
}

/// Placeholder executor used when `native_available` is `false` (or on an
/// unsupported OS target with no native backend). Its `spawn` always fails
/// with `NativeBackendUnavailable`, which the posture manager treats as the
/// pre-submission startup failure that licenses a single pipe fallback under
/// `PlatformAdaptive` and fails closed under `Strict`.
/// Linux, macOS, and Windows builds route `BackendKind::Native` through
/// `LinuxNamespaceSandboxExecutor`, `SeatbeltSandboxExecutor`, and
/// `AppContainerSandboxExecutor` respectively when `native_available` is `true`.
#[derive(Debug, Clone, Copy)]
struct NoNativeBackend;

impl SandboxExecutor for NoNativeBackend {
    fn spawn(&self, _policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
        Err(SandboxError::NativeBackendUnavailable)
    }
}

/// An open worker session enforcing the submission invariant: once any
/// document byte has been handed to a worker, failures surface as errors
/// and never trigger a fallback restart.
pub struct WorkerSession {
    worker: Box<dyn SandboxWorker>,
    policy: SandboxPolicy,
    document_bytes_submitted: AtomicBool,
}

impl WorkerSession {
    fn new(worker: Box<dyn SandboxWorker>, policy: &SandboxPolicy) -> Self {
        Self {
            worker,
            policy: policy.clone(),
            document_bytes_submitted: AtomicBool::new(false),
        }
    }

    /// The policy this session was opened under.
    #[must_use]
    pub const fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    /// Whether any document bytes have been submitted to the worker.
    #[must_use]
    pub fn document_bytes_submitted(&self) -> bool {
        self.document_bytes_submitted.load(Ordering::Acquire)
    }

    /// Submit one document frame to the worker.
    ///
    /// Sets the `document_bytes_submitted` latch **before** touching the
    /// worker transport so any post-submission failure surfaces as an error
    /// and never triggers a fallback restart.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::VmemFrame`] when the payload exceeds the
    /// frame cap, and propagates worker transport failures.
    pub fn submit_document_frame(&mut self, payload: &[u8]) -> Result<()> {
        self.document_bytes_submitted.store(true, Ordering::Release);
        self.worker.submit_document_frame(payload)
    }

    /// Read one authenticated response frame from the worker.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::VmemFrame`] on malformed, oversized, or
    /// mis-authenticated frames, and propagates transport failures.
    pub fn read_response_frame(&mut self) -> Result<crate::vmem::VmemFrame> {
        self.worker.read_response_frame()
    }

    /// Close the session: terminate + reap the worker and release its
    /// scratch lease. Idempotent.
    ///
    /// # Errors
    ///
    /// Propagates worker teardown failures.
    pub fn close(&mut self) -> Result<()> {
        self.worker.close()
    }
}

impl Drop for WorkerSession {
    fn drop(&mut self) {
        // Panic-safe best-effort teardown; the worker's own Drop also
        // terminates + reaps its child and releases its lease.
        let _ = self.worker.close();
    }
}

impl std::fmt::Debug for WorkerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerSession")
            .field("policy", &self.policy)
            .field("document_bytes_submitted", &self.document_bytes_submitted())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    /// Mock worker that accepts any submission but fails every read,
    /// simulating a compromised worker whose transport dies after the
    /// document bytes were handed to it.
    #[derive(Debug)]
    struct PostSubmitFailingWorker {
        submissions: std::sync::Arc<AtomicUsize>,
    }

    impl SandboxWorker for PostSubmitFailingWorker {
        fn submit_document_frame(&mut self, payload: &[u8]) -> Result<()> {
            if payload.is_empty() {
                return Err(SandboxError::vmem_frame("empty-payload"));
            }
            // The submission is accepted; the latch must already be set.
            self.submissions.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(())
        }

        fn read_response_frame(&mut self) -> Result<crate::vmem::VmemFrame> {
            Err(SandboxError::worker_failed(None))
        }

        fn close(&mut self) -> Result<()> {
            Ok(())
        }
    }

    /// Mock executor that always spawns the failing worker above and
    /// counts every spawn attempt, so tests can prove the posture manager
    /// never spawns a second time after document bytes were submitted.
    #[derive(Debug)]
    struct PostSubmitFailingExecutor {
        spawns: std::sync::Arc<AtomicUsize>,
        submissions: std::sync::Arc<AtomicUsize>,
    }

    impl SandboxExecutor for PostSubmitFailingExecutor {
        fn spawn(&self, _policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
            self.spawns.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(Box::new(PostSubmitFailingWorker {
                submissions: std::sync::Arc::clone(&self.submissions),
            }))
        }
    }

    /// Mock executor that counts every spawn attempt and always succeeds,
    /// proving the posture manager never spawns under Strict + OsPipe.
    #[derive(Debug)]
    struct CountingSpawnExecutor {
        spawns: std::sync::Arc<AtomicUsize>,
    }

    impl SandboxExecutor for CountingSpawnExecutor {
        fn spawn(&self, _policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
            self.spawns.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(Box::new(PostSubmitFailingWorker {
                submissions: std::sync::Arc::new(AtomicUsize::new(0)),
            }))
        }
    }

    fn match_err<T>(result: Result<T>, context: &'static str) -> SandboxError {
        match result {
            Ok(_) => {
                #[allow(clippy::panic)]
                {
                    panic!("expected an error: {context}");
                }
            }
            Err(err) => err,
        }
    }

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

    fn policy(executable: &str, isolation: IsolationMode, backend: BackendKind) -> SandboxPolicy {
        match_ok(
            SandboxPolicy::new(executable, isolation, backend, 64 * 1024, 64 * 1024, false),
            "policy",
        )
    }

    /// Build a (Strict, OsPipe) policy for the posture-seam defense-in-depth
    /// test. `SandboxPolicy::new` rejects it, so the raw struct literal is
    /// constructed via `policy::raw_strict_os_pipe_for_tests` (same crate).
    fn policy_strict_os_pipe() -> SandboxPolicy {
        crate::policy::raw_strict_os_pipe_for_tests("/bin/true")
    }

    #[test]
    fn strict_mode_fails_closed_without_native_backend() {
        let manager = SandboxPostureManager::new(false);
        let p = policy("/bin/true", IsolationMode::Strict, BackendKind::Native);
        let err = match_err(manager.open_session(&p), "strict must fail closed");
        assert_eq!(err, SandboxError::NativeBackendUnavailable);
    }

    #[cfg(unix)]
    #[test]
    fn adaptive_native_backend_falls_back_to_pipe_executor_pre_submission() {
        let manager = SandboxPostureManager::new(false);
        // Native backend requested but unavailable; the posture manager must
        // fall back to the pipe executor before any document bytes exist.
        let p = policy(
            "/bin/cat",
            IsolationMode::PlatformAdaptive,
            BackendKind::Native,
        );
        let mut session = match_ok(manager.open_session(&p), "fallback session");
        assert!(!session.document_bytes_submitted());
        let payload = vec![0x77u8; 512];
        match_ok(session.submit_document_frame(&payload), "submit");
        // The child echoes the bootstrap token frame first; consume it.
        let bootstrap = match_ok(session.read_response_frame(), "bootstrap echo");
        assert_eq!(bootstrap.payload().len(), crate::vmem::CHANNEL_TOKEN_LEN);
        let frame = match_ok(session.read_response_frame(), "echo");
        assert_eq!(frame.payload().as_slice(), payload.as_slice());
        assert!(session.document_bytes_submitted());
        match_ok(session.close(), "close");
    }

    #[test]
    fn post_submission_failure_surfaces_as_error_without_fallback() {
        // Drive the invariant through the real posture seam: an injected
        // executor whose worker accepts submissions but fails every read
        // afterwards. The spawn count must stay exactly 1 — no fallback
        // may occur once document bytes have been submitted.
        let spawns = std::sync::Arc::new(AtomicUsize::new(0));
        let submissions = std::sync::Arc::new(AtomicUsize::new(0));
        let executor = PostSubmitFailingExecutor {
            spawns: std::sync::Arc::clone(&spawns),
            submissions: std::sync::Arc::clone(&submissions),
        };
        let manager =
            SandboxPostureManager::new(false).with_injected_executor(std::sync::Arc::new(executor));
        let p = policy(
            "/nonexistent/veil-lok-worker-binary",
            IsolationMode::PlatformAdaptive,
            BackendKind::OsPipe,
        );
        let mut session = match_ok(manager.open_session(&p), "open session");
        assert!(!session.document_bytes_submitted());
        // The submission succeeds and latches the session...
        match_ok(session.submit_document_frame(&[0x42u8; 64]), "submit");
        assert!(session.document_bytes_submitted());
        // ...and the post-submission read failure surfaces as an error
        // without any fallback spawn.
        let err = match_err(session.read_response_frame(), "post-submit read");
        assert!(
            matches!(err, SandboxError::WorkerFailed { .. }),
            "error: {err}"
        );
        assert_eq!(
            spawns.load(AtomicOrdering::SeqCst),
            1,
            "post-submission failure must never trigger a fallback spawn"
        );
        assert_eq!(submissions.load(AtomicOrdering::SeqCst), 1);
        match_ok(session.close(), "close");
        assert_eq!(spawns.load(AtomicOrdering::SeqCst), 1);
    }

    #[test]
    fn strict_mode_forbids_os_pipe_with_zero_spawns() {
        // Story #119: (Strict, OsPipe) must be rejected by `open_session`
        // BEFORE any executor is consulted, for both native availability
        // states, with zero spawned worker processes.
        for native_available in [true, false] {
            let spawns = std::sync::Arc::new(AtomicUsize::new(0));
            let manager = SandboxPostureManager::new(native_available).with_injected_executor(
                std::sync::Arc::new(CountingSpawnExecutor {
                    spawns: std::sync::Arc::clone(&spawns),
                }),
            );
            // `SandboxPolicy::new` already rejects (Strict, OsPipe) at
            // construction time; both layers fail closed identically.
            let raw_result = SandboxPolicy::new(
                "/bin/true",
                IsolationMode::Strict,
                BackendKind::OsPipe,
                64 * 1024,
                64 * 1024,
                false,
            );
            let raw = match_err(raw_result, "raw strict + os-pipe policy rejected");
            assert_eq!(
                raw,
                SandboxError::InvalidPolicy("strict-mode-forbids-os-pipe")
            );
            // And the posture seam independently rejects the same shape
            // (defense in depth) via its own pre-dispatch check.
            let err = match_err(
                manager.open_session(&policy_strict_os_pipe()),
                "strict + os-pipe rejected",
            );
            assert_eq!(
                err,
                SandboxError::InvalidPolicy("strict-mode-forbids-os-pipe")
            );
            assert_eq!(
                spawns.load(AtomicOrdering::SeqCst),
                0,
                "strict + os-pipe must never spawn (native_available={native_available})"
            );
        }
    }

    #[test]
    fn strict_native_without_native_backend_fails_closed_no_fallback() {
        // Strict + Native with native_available == false must still return
        // NativeBackendUnavailable with zero spawns (no OsPipe downgrade).
        let spawns = std::sync::Arc::new(AtomicUsize::new(0));
        let manager = SandboxPostureManager::new(false).with_injected_executor(
            std::sync::Arc::new(CountingSpawnExecutor {
                spawns: std::sync::Arc::clone(&spawns),
            }),
        );
        let p = policy("/bin/true", IsolationMode::Strict, BackendKind::Native);
        let err = match_err(manager.open_session(&p), "strict fails closed");
        assert_eq!(err, SandboxError::NativeBackendUnavailable);
        assert_eq!(spawns.load(AtomicOrdering::SeqCst), 0);
    }

    #[test]
    fn strict_mode_rejects_invalid_policy_before_posture_check() {
        let _manager = SandboxPostureManager::new(true);
        let bad = SandboxPolicy::new(
            "/bin/true",
            IsolationMode::Strict,
            BackendKind::Native,
            0,
            1024,
            false,
        );
        assert!(bad.is_err(), "invalid policy must not construct");
    }
}
