//! `SandboxExecutor` — process isolation primitives for document workers.
//!
//! The [`SandboxExecutor`] trait defines the seam OS-specific backends
//! (Linux namespaces, Windows AppContainer, macOS Seatbelt) implement in
//! sibling stories. [`OsPipeSandboxExecutor`] is the always-available
//! baseline: every child IPC channel flows through anonymous `Stdio::piped()`
//! OS pipes carrying authenticated `VMEM` frames — zero loopback TCP, zero
//! Unix domain sockets, zero `UNO` ports. Children are spawned with
//! `env_clear()` plus an explicit policy allowlist only.

use std::io::{BufReader, Write};
use std::process::{Child, Command, Stdio};

use crate::error::{Result, SandboxError};
use crate::scratch::HostScratchLease;
use crate::vmem::{VmemFrame, VmemReader, VmemToken, MAX_VMEM_FRAME_PAYLOAD};

/// Environment variable allowlist applied to every sandboxed child.
///
/// The child environment is cleared (`env_clear()`) and only these keys are
/// restored, so ambient secrets (vault tokens, session keys, proxy settings)
/// can never reach the isolated worker.
const ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "SYSTEMROOT",
    "TMPDIR",
    "USERPROFILE",
];

/// Isolation policy applied when spawning a document worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Environment variable keys the child is allowed to inherit.
    env_allowlist: Vec<String>,
}

impl SandboxPolicy {
    /// Construct a policy from an explicit environment allowlist.
    pub fn new<I, S>(env_allowlist: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            env_allowlist: env_allowlist.into_iter().map(Into::into).collect(),
        }
    }

    /// The default policy: the crate-level [`DEFAULT_ENV_ALLOWLIST`].
    #[must_use]
    pub fn default_allowlist() -> Self {
        Self::new(DEFAULT_ENV_ALLOWLIST.iter().copied())
    }

    /// The environment variable keys the child may inherit.
    #[must_use]
    pub fn env_allowlist(&self) -> &[String] {
        &self.env_allowlist
    }
}

/// The default environment allowlist for sandboxed children.
pub const DEFAULT_ENV_ALLOWLIST: &[&str] = ENV_ALLOWLIST;

/// A running isolated document worker with tracked byte accounting and
/// guaranteed kill/reap + scratch teardown on [`close`](Self::close) and
/// `Drop`.
pub struct SandboxedProcess {
    child: Option<Child>,
    stdin: Option<std::process::ChildStdin>,
    reader: Option<VmemReader<BufReader<std::process::ChildStdout>>>,
    scratch: Option<HostScratchLease>,
    bytes_sent: u64,
    closed: bool,
}

impl SandboxedProcess {
    pub(crate) fn new(
        child: Child,
        stdin: std::process::ChildStdin,
        stdout: std::process::ChildStdout,
        token: VmemToken,
        scratch: HostScratchLease,
    ) -> Self {
        Self {
            child: Some(child),
            stdin: Some(stdin),
            reader: Some(VmemReader::new(BufReader::new(stdout), token)),
            scratch: Some(scratch),
            bytes_sent: 0,
            closed: false,
        }
    }

    /// Total document bytes sent to the child so far.
    #[must_use]
    pub fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// The scratch lease directory path, if still open.
    #[must_use]
    pub fn scratch_path(&self) -> Option<&std::path::Path> {
        self.scratch.as_ref().and_then(HostScratchLease::path)
    }

    /// Send one authenticated `VMEM` frame to the child's stdin.
    ///
    /// Fails with [`SandboxError::OversizedFrame`] if the payload exceeds
    /// [`MAX_VMEM_FRAME_PAYLOAD`] — checked before any write. Increments
    /// [`bytes_sent`](Self::bytes_sent) only on a fully successful send.
    pub fn send_frame(&mut self, frame: &VmemFrame) -> Result<()> {
        if self.closed {
            return Err(SandboxError::StrictSandboxUnavailable);
        }
        let payload = frame.payload();
        if payload.len() > MAX_VMEM_FRAME_PAYLOAD {
            return Err(SandboxError::oversized_frame(MAX_VMEM_FRAME_PAYLOAD));
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or(SandboxError::StrictSandboxUnavailable)?;
        frame.encode(&mut *stdin)?;
        stdin.flush()?;
        self.bytes_sent += payload.len() as u64;
        Ok(())
    }

    /// Read one authenticated `VMEM` frame from the child's stdout.
    pub fn recv_frame(&mut self) -> Result<VmemFrame> {
        if self.closed {
            return Err(SandboxError::StrictSandboxUnavailable);
        }
        let reader = self
            .reader
            .as_mut()
            .ok_or(SandboxError::StrictSandboxUnavailable)?;
        reader.read_frame()
    }

    /// Close the worker: kill and reap the child, then wipe and remove the
    /// scratch lease. Idempotent.
    pub fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;

        // Drop the write half first so the child observes EOF and can exit
        // cleanly before we signal it.
        self.stdin = None;
        self.reader = None;

        let mut kill_err: Option<SandboxError> = None;
        if let Some(mut child) = self.child.take() {
            if let Err(err) = child.kill() {
                // Tolerate already-exited processes; reap regardless.
                let _ = err;
            }
            if let Err(err) = child.wait() {
                kill_err = Some(SandboxError::Io(err));
            }
        }
        if let Some(err) = kill_err {
            return Err(err);
        }

        match self.scratch.take() {
            Some(mut lease) => lease.close(),
            None => Ok(()),
        }
    }
}

impl Drop for SandboxedProcess {
    fn drop(&mut self) {
        // Best-effort teardown; close() remains the authoritative typed path.
        let _ = self.close();
    }
}

/// Spawns isolated document workers.
///
/// Implementations must never open loopback TCP listeners, Unix domain
/// sockets, or `UNO` ports for child IPC; all child communication flows
/// through anonymous OS pipes carrying authenticated `VMEM` frames.
pub trait SandboxExecutor: Send + Sync {
    /// Spawn a new isolated worker under `policy`.
    fn spawn(&self, policy: &SandboxPolicy, argv: &[String]) -> Result<SandboxedProcess>;
}

/// Baseline executor: anonymous `Stdio::piped()` OS pipes only, with
/// `env_clear()` plus the policy environment allowlist.
///
/// This executor provides process-level isolation (fresh environment, piped
/// IPC, scratch lease ownership) but no OS-level kernel sandbox; kernel-grade
/// isolation backends are supplied by sibling stories.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsPipeSandboxExecutor;

impl OsPipeSandboxExecutor {
    /// Construct the pipe-based executor.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl SandboxExecutor for OsPipeSandboxExecutor {
    fn spawn(&self, policy: &SandboxPolicy, argv: &[String]) -> Result<SandboxedProcess> {
        let (program, args) = argv
            .split_first()
            .ok_or(SandboxError::StrictSandboxUnavailable)?;

        let token = VmemToken::random()?;
        let scratch = HostScratchLease::new()?;

        let mut command = Command::new(program);
        command
            .args(args)
            .env_clear()
            .current_dir(scratch.path().unwrap_or_else(|| std::path::Path::new(".")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in policy.env_allowlist() {
            if let Ok(value) = std::env::var(key) {
                command.env(key, value);
            }
        }

        let mut child = command.spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or(SandboxError::StrictSandboxUnavailable)?;
        let stdout = child
            .stdout
            .take()
            .ok_or(SandboxError::StrictSandboxUnavailable)?;
        Ok(SandboxedProcess::new(child, stdin, stdout, token, scratch))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn policy_exposes_allowlist() {
        let policy = SandboxPolicy::new(["FOO", "BAR"]);
        assert_eq!(
            policy.env_allowlist(),
            &["FOO".to_string(), "BAR".to_string()]
        );
        let default = SandboxPolicy::default_allowlist();
        assert!(default.env_allowlist().contains(&"PATH".to_string()));
    }

    #[test]
    fn empty_argv_fails_closed() {
        let executor = OsPipeSandboxExecutor::new();
        let policy = SandboxPolicy::default_allowlist();
        assert!(executor.spawn(&policy, &[]).is_err());
    }

    #[test]
    fn drop_of_spawn_failure_is_typed() {
        // Spawning a nonexistent program yields a typed Io error, never a panic.
        let executor = OsPipeSandboxExecutor::new();
        let policy = SandboxPolicy::default_allowlist();
        let err = executor
            .spawn(
                &policy,
                &["veil-sandbox-definitely-not-a-program".to_string()],
            )
            .err()
            .expect("spawn must fail");
        assert!(matches!(err, SandboxError::Io(_)));
    }
}
