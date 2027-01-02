//! Windows AppContainer, Job Object, and hidden desktop sandbox backend
//! (`docs/architecture/05-os-sandboxing-ci-and-supply-chain.md` §2.2).
//!
//! All raw Win32 FFI is confined strictly to [`ffi`] (the exact-file allowlisted
//! module enforced by `scripts/audit-unsafe.sh`); this file contains ZERO
//! `unsafe` code.
//!
//! Every spawned worker runs:
//! - under a freshly created per-session **zero-capability AppContainer SID**
//!   (no internet, no private network, no user profile/Documents access);
//! - on an isolated **hidden Win32 desktop** (`CreateDesktopW`, omitting
//!   `DESKTOP_SWITCHDESKTOP`);
//! - inside a Win32 **Job Object** with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//!   process & job memory limits, and an active-process cap — assigned while
//!   suspended **before** `ResumeThread`;
//! - with a double-NUL empty Unicode environment, explicit `HANDLE_LIST`
//!   inheriting only the anonymous `VMEM` stdin/stdout pipes, and a bounded
//!   protected-DACL [`HostScratchLease`] directory (granting access only to
//!   the host owner and this session's ephemeral AppContainer SID, zero
//!   inherited ACEs).

pub mod ffi;

use std::fmt;
use std::fs::File;
use std::path::PathBuf;

use crate::error::{Result, SandboxError};
use crate::executor::{SandboxExecutor, SandboxWorker};
use crate::policy::{BackendKind, IsolationMode, SandboxPolicy};
use crate::scratch::HostScratchLease;
use crate::vmem::{VmemChannel, VmemFrame};

/// Default per-process and per-job memory limit (512 MiB).
pub const DEFAULT_WORKER_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024;

/// Default maximum active processes inside one worker's Job Object.
/// Threads inside the worker process are unaffected; child-process spawning
/// is blocked.
pub const DEFAULT_WORKER_ACTIVE_PROCESS_LIMIT: u32 = 1;

/// Anonymous pipe buffer hint in bytes (64 KiB, matching `VMEM` frame cap).
const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

/// Wait budget (milliseconds) when reaping a terminated worker process.
const WORKER_REAP_TIMEOUT_MS: u32 = 5_000;

/// Length in random bytes for per-session AppContainer / desktop suffixes.
const SESSION_SUFFIX_BYTES: usize = 16;

/// Compile-checked projection of [`SandboxPolicy`] onto the Windows
/// AppContainer launch parameters. Every field of [`SandboxPolicy`] is
/// inspected during construction so no policy constraint can be bypassed.
#[derive(Clone, PartialEq, Eq)]
pub struct AppContainerLaunchConfig {
    /// Worker executable path (validated non-empty).
    pub executable: PathBuf,
    /// Requested isolation mode (`Strict` or `PlatformAdaptive`).
    pub isolation: IsolationMode,
    /// Requested backend kind.
    pub backend: BackendKind,
    /// Maximum `VMEM` frame payload size in bytes (`1..=65_536`).
    pub max_frame_bytes: u64,
    /// Maximum scratch directory budget in bytes (`>= 1`).
    pub max_scratch_bytes: u64,
    /// Job Object process and job memory limit in bytes (`>= 1`).
    pub max_memory_bytes: usize,
    /// Job Object active-process limit (`>= 1`).
    pub max_active_processes: u32,
}

impl AppContainerLaunchConfig {
    /// Validate `policy` and explicit Job Object limits, returning a
    /// compile-checked launch config.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when `policy` fails validation
    /// or either resource limit is zero.
    pub fn from_policy(
        policy: &SandboxPolicy,
        max_memory_bytes: usize,
        max_active_processes: u32,
    ) -> Result<Self> {
        policy.validate()?;
        if max_memory_bytes == 0 {
            return Err(SandboxError::invalid_policy("job-memory-limit-zero"));
        }
        if max_active_processes == 0 {
            return Err(SandboxError::invalid_policy(
                "job-active-process-limit-zero",
            ));
        }
        // Exhaustively bind every policy accessor so policy additions force a
        // deliberate update here.
        let executable = PathBuf::from(policy.executable());
        let isolation = policy.isolation();
        let backend = policy.backend();
        let max_frame_bytes = policy.max_frame_bytes();
        let max_scratch_bytes = policy.max_scratch_bytes();
        let allow_network = policy.allow_network();
        if allow_network {
            return Err(SandboxError::invalid_policy("network-access-forbidden"));
        }
        Ok(Self {
            executable,
            isolation,
            backend,
            max_frame_bytes,
            max_scratch_bytes,
            max_memory_bytes,
            max_active_processes,
        })
    }
}

impl fmt::Debug for AppContainerLaunchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppContainerLaunchConfig")
            .field("executable", &"<redacted>")
            .field("isolation", &self.isolation)
            .field("backend", &self.backend)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_scratch_bytes", &self.max_scratch_bytes)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_active_processes", &self.max_active_processes)
            .finish()
    }
}

fn random_session_hex() -> Result<String> {
    let mut bytes = [0u8; SESSION_SUFFIX_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| SandboxError::EntropyUnavailable)?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(SESSION_SUFFIX_BYTES * 2);
    for byte in &bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    Ok(out)
}

/// Native Windows sandbox executor backed by a per-session zero-capability
/// AppContainer SID, isolated hidden Win32 desktop, Job Object kill-on-close
/// + memory/process caps, and protected-DACL [`HostScratchLease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppContainerSandboxExecutor {
    memory_limit_bytes: usize,
    max_active_processes: u32,
}

impl Default for AppContainerSandboxExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl AppContainerSandboxExecutor {
    /// Construct the executor with default Job Object caps
    /// ([`DEFAULT_WORKER_MEMORY_LIMIT_BYTES`] and
    /// [`DEFAULT_WORKER_ACTIVE_PROCESS_LIMIT`]).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
            max_active_processes: DEFAULT_WORKER_ACTIVE_PROCESS_LIMIT,
        }
    }

    /// Construct the executor with explicit Job Object memory and
    /// active-process limits.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when either limit is zero.
    pub fn with_limits(memory_limit_bytes: usize, max_active_processes: u32) -> Result<Self> {
        if memory_limit_bytes == 0 {
            return Err(SandboxError::invalid_policy("job-memory-limit-zero"));
        }
        if max_active_processes == 0 {
            return Err(SandboxError::invalid_policy(
                "job-active-process-limit-zero",
            ));
        }
        Ok(Self {
            memory_limit_bytes,
            max_active_processes,
        })
    }

    /// Configured Job Object memory limit in bytes.
    #[must_use]
    pub const fn memory_limit_bytes(&self) -> usize {
        self.memory_limit_bytes
    }

    /// Configured Job Object active-process limit.
    #[must_use]
    pub const fn max_active_processes(&self) -> u32 {
        self.max_active_processes
    }
}

impl SandboxExecutor for AppContainerSandboxExecutor {
    fn spawn(&self, policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
        let config = AppContainerLaunchConfig::from_policy(
            policy,
            self.memory_limit_bytes,
            self.max_active_processes,
        )?;
        let session_hex = random_session_hex()?;
        let profile_name = format!("VeilWorker-{session_hex}");
        let desktop_name = format!("VeilDesktop-{session_hex}");

        let mut lease = HostScratchLease::acquire(config.max_scratch_bytes)?;
        let profile = ffi::AppContainerProfile::create(&profile_name)?;
        // Tighten the session scratch directory to a protected DACL granting
        // full access strictly to the host owner and this session's ephemeral
        // zero-capability AppContainer SID (zero inherited ACEs, zero ambient
        // principals) so `lpCurrentDirectory` works inside the AppContainer.
        if let Err(err) = ffi::apply_session_scratch_dacl(lease.path(), &profile) {
            let _ = lease.release();
            return Err(err);
        }
        let desktop = match ffi::HiddenDesktop::create(&desktop_name) {
            Ok(desktop) => desktop,
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };
        let job = match ffi::JobObject::create(config.max_memory_bytes, config.max_active_processes)
        {
            Ok(job) => job,
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };
        let (child_stdin, parent_stdin_raw) = match ffi::AnonymousPipePair::new(PIPE_BUFFER_BYTES) {
            Ok(pair) => pair.into_parts(),
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };
        let (parent_stdout_raw, child_stdout) = match ffi::AnonymousPipePair::new(PIPE_BUFFER_BYTES)
        {
            Ok(pair) => pair.into_parts(),
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };
        let channel = match VmemChannel::new(config.max_frame_bytes) {
            Ok(channel) => channel,
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };

        let spawned = match ffi::spawn_in_app_container(
            &config.executable,
            lease.path(),
            &desktop,
            &profile,
            &child_stdin,
            &child_stdout,
            &job,
        ) {
            Ok(spawned) => spawned,
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };
        // Drop child-side pipe handles immediately so EOF propagates if the
        // worker exits unexpectedly.
        drop(child_stdin);
        drop(child_stdout);

        let mut stdin = match parent_stdin_raw.into_file() {
            Ok(file) => file,
            Err(err) => {
                let _ = spawned.process.terminate_process(1);
                drop(job);
                let _ = spawned.process.wait_ms(WORKER_REAP_TIMEOUT_MS);
                let _ = lease.release();
                return Err(err);
            }
        };
        let stdout = match parent_stdout_raw.into_file() {
            Ok(file) => file,
            Err(err) => {
                let _ = spawned.process.terminate_process(1);
                drop(stdin);
                drop(job);
                let _ = spawned.process.wait_ms(WORKER_REAP_TIMEOUT_MS);
                let _ = lease.release();
                return Err(err);
            }
        };

        // Bootstrap: transmit the 256-bit channel token over the anonymous
        // stdin pipe (never via argv or environment variables).
        if let Err(err) = channel.write_frame(&mut stdin, channel.token().as_bytes()) {
            let _ = spawned.process.terminate_process(1);
            drop(stdin);
            drop(stdout);
            drop(job);
            let _ = spawned.process.wait_ms(WORKER_REAP_TIMEOUT_MS);
            let _ = lease.release();
            return Err(err);
        }

        Ok(Box::new(AppContainerWorker {
            process: spawned.process,
            pid: spawned.pid,
            stdin: Some(stdin),
            stdout: Some(stdout),
            job: Some(job),
            desktop: Some(desktop),
            profile: Some(profile),
            lease,
            channel,
            closed: false,
            exit_code: None,
        }))
    }
}

/// Running Windows AppContainer worker. Owns the process handle, anonymous
/// `VMEM` pipe ends, Job Object (kill-on-close), hidden Win32 desktop,
/// zero-capability AppContainer profile, and bounded protected-DACL scratch
/// lease.
pub struct AppContainerWorker {
    process: ffi::OwnedHandle,
    pid: u32,
    stdin: Option<File>,
    stdout: Option<File>,
    job: Option<ffi::JobObject>,
    desktop: Option<ffi::HiddenDesktop>,
    profile: Option<ffi::AppContainerProfile>,
    lease: HostScratchLease,
    channel: VmemChannel,
    closed: bool,
    exit_code: Option<i32>,
}

impl AppContainerWorker {
    /// Authenticated `VMEM` channel bound to this worker's anonymous pipes.
    #[must_use]
    pub fn channel(&self) -> &VmemChannel {
        &self.channel
    }

    /// Exit code of the worker process once closed (or exited).
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    /// Lease path for testing/auditing (never log this value in production).
    #[must_use]
    pub fn scratch_path(&self) -> &std::path::Path {
        self.lease.path()
    }

    fn teardown(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Close pipes first to signal EOF.
        let _ = self.stdin.take();
        let _ = self.stdout.take();
        // Terminate the primary worker if still alive, then close the Job
        // Object (enforcing JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE across the
        // entire job tree).
        let _ = self.process.terminate_process(1);
        let _ = self.job.take();
        let _ = self.process.wait_ms(WORKER_REAP_TIMEOUT_MS);
        self.exit_code = self.process.process_exit_code().ok().flatten();
        let _ = self.desktop.take();
        let _ = self.profile.take();
        self.lease.release()
    }
}

impl SandboxWorker for AppContainerWorker {
    fn submit_document_frame(&mut self, payload: &[u8]) -> Result<()> {
        if self.closed {
            return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(SandboxError::Io(std::io::ErrorKind::NotConnected))?;
        self.channel.write_frame(stdin, payload)
    }

    fn read_response_frame(&mut self) -> Result<VmemFrame> {
        if self.closed {
            return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
        }
        let stdout = self
            .stdout
            .as_mut()
            .ok_or(SandboxError::Io(std::io::ErrorKind::NotConnected))?;
        self.channel.read_frame(stdout)
    }

    fn close(&mut self) -> Result<()> {
        self.teardown()
    }

    fn child_pid(&self) -> Option<u32> {
        Some(self.pid)
    }
}

impl Drop for AppContainerWorker {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

impl fmt::Debug for AppContainerWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppContainerWorker")
            .field("pid", &self.pid)
            .field("channel", &self.channel)
            .field("lease", &self.lease)
            .field("closed", &self.closed)
            .finish()
    }
}
