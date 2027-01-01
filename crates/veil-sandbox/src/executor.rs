//! Sandbox worker execution seams: [`SandboxExecutor`], [`SandboxWorker`],
//! [`OsPipeSandboxExecutor`], and [`OsPipeWorker`].
//!
//! Every untrusted document worker must launch through a
//! [`SandboxExecutor`] — never through a raw `std::process::Command` in
//! caller code. [`OsPipeSandboxExecutor`] is the pipe-isolated fallback
//! executor used under [`IsolationMode::PlatformAdaptive`](crate::IsolationMode::PlatformAdaptive)
//! on pre-submission startup failure:
//!
//! - The child is spawned with `env_clear()` (zero inherited environment),
//!   anonymous piped `stdin`/`stdout`, `stderr(Stdio::null())`, and
//!   `current_dir` pinned to the private [`HostScratchLease`] directory.
//! - The 256-bit [`ChannelToken`] is transmitted over the anonymous stdin
//!   pipe as a bootstrap `VMEM` frame — never via CLI arguments or env vars.
//! - [`OsPipeWorker::close`] and `Drop` terminate **and reap** the child
//!   (`wait()`), then release the scratch lease, leaving zero orphans,
//!   zombies, or residual temp files.

use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::error::{Result, SandboxError};
use crate::policy::SandboxPolicy;
use crate::scratch::HostScratchLease;
use crate::vmem::{VmemChannel, VmemFrame};

/// A running sandboxed document worker, addressed only through framed,
/// token-authenticated messages over anonymous OS pipes.
///
/// Implementations must terminate and reap their child process on
/// [`close`](SandboxWorker::close) and on `Drop`.
pub trait SandboxWorker {
    /// Submit one document frame (payload capped by the channel's frame
    /// limit) to the worker over the authenticated pipe.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::VmemFrame`] when the payload exceeds the
    /// frame cap, [`SandboxError::Io`] when the pipe is broken (e.g. the
    /// child exited), and propagates the worker transport failures.
    fn submit_document_frame(&mut self, payload: &[u8]) -> Result<()>;

    /// Read one authenticated response frame from the worker.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::VmemFrame`] on malformed, oversized, or
    /// mis-authenticated frames, and [`SandboxError::Io`] on transport
    /// failure or EOF.
    fn read_response_frame(&mut self) -> Result<VmemFrame>;

    /// Terminate the worker, reap the child process, and release the
    /// scratch lease. Idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::Io`] if the child cannot be reaped or the
    /// lease cannot be released.
    fn close(&mut self) -> Result<()>;

    /// The OS process id of the child process backing this worker, when the
    /// implementation spawns one.
    ///
    /// Exposed so callers (and tests) can assert the exact child lifecycle
    /// (e.g. that `/proc/<pid>` is gone after [`close`](Self::close))
    /// without scanning `/proc` by working directory, which can collide with
    /// concurrently running workers. Mock implementations that do not spawn a
    /// real child return `None`.
    fn child_pid(&self) -> Option<u32> {
        None
    }
}

/// The execution seam every untrusted document worker must pass through.
///
/// Callers (e.g. `veil-desktop`) must never spawn document workers with a
/// raw `std::process::Command`; they must go through this trait.
pub trait SandboxExecutor {
    /// Validate `policy` and spawn an isolated worker session.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when the policy fails
    /// validation, and propagates spawn, lease, and transport failures.
    fn spawn(&self, policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>>;
}

/// Pipe-isolated fallback executor: spawns the child with a cleared
/// environment, anonymous piped stdio, a null stderr, and a working
/// directory pinned to a private bounded scratch lease.
///
/// Used strictly under [`IsolationMode::PlatformAdaptive`](crate::IsolationMode::PlatformAdaptive)
/// on pre-submission startup failure; never under `Strict` posture.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OsPipeSandboxExecutor;

impl OsPipeSandboxExecutor {
    /// Construct the pipe-isolated executor.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl SandboxExecutor for OsPipeSandboxExecutor {
    fn spawn(&self, policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
        policy.validate()?;
        let mut lease = HostScratchLease::acquire(policy.max_scratch_bytes())?;
        let child = Command::new(policy.executable())
            .env_clear()
            .current_dir(lease.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(err) => {
                // Startup failure: leave zero residue before surfacing it.
                let _ = lease.release();
                return Err(SandboxError::from(err));
            }
        };
        let channel = match VmemChannel::new(policy.max_frame_bytes()) {
            Ok(channel) => channel,
            Err(err) => {
                reap_and_release(&mut child, &mut lease);
                return Err(err);
            }
        };
        let mut stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => {
                reap_and_release(&mut child, &mut lease);
                return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
            }
        };
        // Bootstrap: transmit the 256-bit channel token over the anonymous
        // stdin pipe (never via argv or environment variables).
        if let Err(err) = channel.write_frame(&mut stdin, channel.token().as_bytes()) {
            reap_and_release(&mut child, &mut lease);
            return Err(err);
        }
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                reap_and_release(&mut child, &mut lease);
                return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
            }
        };
        Ok(Box::new(OsPipeWorker::new(
            child, stdin, stdout, lease, channel,
        )))
    }
}

/// Best-effort teardown used on every pre-handoff startup failure path:
/// terminate + reap the child, then release the scratch lease.
fn reap_and_release(child: &mut Child, lease: &mut HostScratchLease) {
    let _ = child.kill();
    let _ = child.wait();
    let _ = lease.release();
}

/// Pipe-isolated worker: owns the child process, its anonymous stdin/stdout
/// pipes, the authenticated [`VmemChannel`], and the bounded scratch lease.
///
/// [`close`](SandboxWorker::close) and `Drop` terminate and reap the child
/// and release the lease, leaving zero orphans, zombies, or temp files.
pub struct OsPipeWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    lease: HostScratchLease,
    channel: VmemChannel,
    closed: bool,
    exit_code: Option<i32>,
}

impl OsPipeWorker {
    /// Construct a worker from already-spawned pieces (used by
    /// [`OsPipeSandboxExecutor::spawn`]).
    pub(crate) fn new(
        child: Child,
        stdin: ChildStdin,
        stdout: ChildStdout,
        lease: HostScratchLease,
        channel: VmemChannel,
    ) -> Self {
        Self {
            child,
            stdin,
            stdout,
            lease,
            channel,
            closed: false,
            exit_code: None,
        }
    }

    /// The authenticated channel bound to this worker's pipes.
    #[must_use]
    pub fn channel(&self) -> &VmemChannel {
        &self.channel
    }

    /// The OS process id of this worker's child process.
    ///
    /// Exposed so callers (and tests) can assert the exact child lifecycle
    /// (e.g. that `/proc/<pid>` is gone after [`close`](Self::close))
    /// without scanning `/proc` by working directory, which can collide
    /// with concurrently running workers.
    #[must_use]
    pub fn child_pid(&self) -> u32 {
        self.child.id()
    }

    /// The child process exit status code, once the worker has been closed.
    /// Returns `None` while the worker is running or when the child was
    /// killed by a signal.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}

impl SandboxWorker for OsPipeWorker {
    fn submit_document_frame(&mut self, payload: &[u8]) -> Result<()> {
        if self.closed {
            return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
        }
        self.channel.write_frame(&mut self.stdin, payload)
    }

    fn read_response_frame(&mut self) -> Result<VmemFrame> {
        if self.closed {
            return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
        }
        self.channel.read_frame(&mut self.stdout)
    }

    fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Terminate and reap: zero orphans, zero zombies. A child that has
        // already exited is fine (kill surfaces an error we intentionally
        // ignore); the wait() below always reaps.
        let _ = self.child.kill();
        let status = self.child.wait()?;
        self.exit_code = status.code();
        self.lease.release()
    }

    fn child_pid(&self) -> Option<u32> {
        Some(self.child.id())
    }
}

impl Drop for OsPipeWorker {
    fn drop(&mut self) {
        // Panic-safe best-effort teardown: terminate + reap the child and
        // release the lease. Errors cannot be returned from Drop, but the
        // cleanup is always attempted.
        if !self.closed {
            self.closed = true;
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = self.lease.release();
    }
}

impl std::fmt::Debug for OsPipeWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OsPipeWorker")
            .field("channel", &self.channel)
            .field("lease", &self.lease)
            .field("closed", &self.closed)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{BackendKind, IsolationMode};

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

    fn os_pipe_policy(executable: &str) -> SandboxPolicy {
        match_ok(
            SandboxPolicy::new(
                executable,
                IsolationMode::PlatformAdaptive,
                BackendKind::OsPipe,
                64 * 1024,
                64 * 1024,
                false,
            ),
            "policy",
        )
    }

    #[test]
    fn spawn_with_missing_executable_returns_typed_error() {
        let executor = OsPipeSandboxExecutor::new();
        let policy = os_pipe_policy("/nonexistent/veil-lok-worker-binary");
        let err = match_err(executor.spawn(&policy), "spawn must fail");
        assert!(
            err.io_kind().is_some(),
            "expected an I/O-kind error, got: {err}"
        );
    }

    #[test]
    fn spawn_validates_policy_before_spawning() {
        // A network-enabled policy must never even construct, and an
        // empty-executable policy must be rejected at construction time.
        let bad = SandboxPolicy::new(
            "/bin/true",
            IsolationMode::Strict,
            BackendKind::Native,
            1024,
            1024,
            true,
        );
        assert!(bad.is_err(), "network-enabled policy must not construct");
        // An empty-executable policy fails validation at construction time,
        // so it can never reach spawn.
        let empty = SandboxPolicy::new(
            "",
            IsolationMode::PlatformAdaptive,
            BackendKind::OsPipe,
            1024,
            1024,
            false,
        );
        let err = match_err(empty, "empty executable must be rejected");
        assert_eq!(
            err,
            SandboxError::InvalidPolicy("empty-executable-path"),
            "error: {err}"
        );
    }

    /// Spawn a child worker, return its OS process id, and confirm the
    /// child is reaped after `close`.
    #[cfg(unix)]
    fn spawn_child_pid_and_verify_reaped(executable: &str) -> i32 {
        let executor = OsPipeSandboxExecutor::new();
        let policy = os_pipe_policy(executable);
        let mut worker = match executor.spawn(&policy) {
            Ok(worker) => worker,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("spawn of {executable} must succeed: {err}");
                }
            }
        };
        // Target exactly this worker's child via its pid (never by scanning
        // /proc for cwd, which can collide with concurrently running tests).
        #[cfg(target_os = "linux")]
        let pid = i32::try_from(worker.child_pid().unwrap_or(0)).unwrap_or(0);
        #[cfg(not(target_os = "linux"))]
        let pid = 0;
        match worker.close() {
            Ok(()) => {}
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("close must succeed: {err}");
                }
            }
        }
        // After close, the child must be reaped: /proc/<pid> is gone.
        assert!(
            !std::path::Path::new(&format!("/proc/{pid}")).exists(),
            "child pid {pid} must be reaped after close"
        );
        pid
    }

    #[cfg(unix)]
    #[test]
    fn pipe_round_trip_with_echo_child_and_clean_teardown() {
        // `/bin/cat` echoes every frame back verbatim, giving a deterministic
        // bidirectional transport for lifecycle assertions.
        let executor = OsPipeSandboxExecutor::new();
        let policy = os_pipe_policy("/bin/cat");
        let mut worker = match executor.spawn(&policy) {
            Ok(worker) => worker,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("spawn of /bin/cat must succeed on unix: {err}");
                }
            }
        };
        let payload = vec![0x5Au8; 2048];
        match_ok(worker.submit_document_frame(&payload), "submit frame");
        // The child echoes the bootstrap token frame first; consume it.
        let bootstrap = match_ok(worker.read_response_frame(), "read bootstrap echo");
        assert_eq!(bootstrap.payload().len(), crate::vmem::CHANNEL_TOKEN_LEN);
        let frame = match_ok(worker.read_response_frame(), "read echo frame");
        assert_eq!(frame.payload().as_slice(), payload.as_slice());
        match_ok(worker.close(), "close worker");
        // Second close is idempotent.
        match_ok(worker.close(), "idempotent close");
        // Submits after close fail closed.
        let err = match_err(
            worker.submit_document_frame(&payload),
            "post-close submit must fail",
        );
        assert_eq!(err.io_kind(), Some(std::io::ErrorKind::NotConnected));
    }

    #[cfg(unix)]
    #[test]
    fn close_reaps_child_process() {
        let pid = spawn_child_pid_and_verify_reaped("/bin/cat");
        // Sanity: on Linux we located a real pid; on other Unixes 0 is fine.
        #[cfg(target_os = "linux")]
        assert!(pid > 0, "child pid must be discoverable on linux");
    }

    #[cfg(unix)]
    #[test]
    fn drop_reaps_child_and_releases_lease() {
        fn count_lease_dirs() -> usize {
            std::fs::read_dir(std::env::temp_dir())
                .map(|entries| {
                    entries
                        .filter_map(|entry| entry.ok())
                        .filter(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .starts_with("veil-scratch-")
                        })
                        .count()
                })
                .unwrap_or(0)
        }
        // Other tests may hold live leases concurrently, and the child may be
        // mid-spawn when we sample; assert the count returns to the observed
        // baseline once this worker's teardown settles.
        let baseline = count_lease_dirs();
        {
            let executor = OsPipeSandboxExecutor::new();
            let policy = os_pipe_policy("/bin/cat");
            let mut worker = match executor.spawn(&policy) {
                Ok(worker) => worker,
                Err(err) => {
                    #[allow(clippy::panic)]
                    {
                        panic!("spawn must succeed: {err}");
                    }
                }
            };
            match_ok(worker.submit_document_frame(&[1u8; 16]), "submit");
            // Dropping the worker must terminate + reap the child and remove
            // its lease directory.
        }
        let mut after = count_lease_dirs();
        for _ in 0..50 {
            if after <= baseline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
            after = count_lease_dirs();
        }
        assert!(
            after <= baseline,
            "drop must remove the lease directory (baseline={baseline}, after={after})"
        );
    }
}
