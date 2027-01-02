//! [`LinuxNamespaceWorker`]: the [`SandboxWorker`] implementation for the
//! Linux namespace / RAM-backed `tmpfs` / `seccomp-bpf` confinement backend
//! (Issue #84).
//!
//! Mirrors the [`OsPipeWorker`](crate::OsPipeWorker) teardown contract:
//! [`close`](SandboxWorker::close) and `Drop` terminate and reap the confined
//! worker (PID 1 of its PID namespace, which immediately terminates any child
//! processes inside that namespace) and its middle supervisor, then remove the
//! private root anchor directory — leaving zero orphans, zombies, or
//! unencrypted scratch residue.

use std::fmt;
use std::fs::File;

use crate::error::{Result, SandboxError};
use crate::executor::SandboxWorker;
use crate::linux::namespaces::{self, PrivateRoot};
use crate::vmem::{VmemChannel, VmemFrame};

/// A document worker confined by Linux `CLONE_NEWUSER`, `CLONE_NEWNET`,
/// `CLONE_NEWPID`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, `CLONE_NEWNS`,
/// `pivot_root`, read-only runtime mounts, a private RAM-backed `tmpfs`
/// `/tmp`, `rlimit` caps, `PR_SET_NO_NEW_PRIVS`, and `seccomp-bpf`.
pub struct LinuxNamespaceWorker {
    supervisor_pid: i32,
    worker_pid: i32,
    stdin: Option<File>,
    stdout: Option<File>,
    root: PrivateRoot,
    channel: VmemChannel,
    closed: bool,
    exit_code: Option<i32>,
}

impl LinuxNamespaceWorker {
    /// Construct a worker from already-spawned confinement resources.
    pub(crate) fn new(
        supervisor_pid: i32,
        worker_pid: i32,
        stdin: File,
        stdout: File,
        root: PrivateRoot,
        channel: VmemChannel,
    ) -> Self {
        Self {
            supervisor_pid,
            worker_pid,
            stdin: Some(stdin),
            stdout: Some(stdout),
            root,
            channel,
            closed: false,
            exit_code: None,
        }
    }

    /// The authenticated `VMEM` channel bound to this worker's anonymous pipes.
    #[must_use]
    pub fn channel(&self) -> &VmemChannel {
        &self.channel
    }

    /// The host OS process ID of the confined worker (PID 1 in its PID ns).
    #[must_use]
    pub fn child_pid(&self) -> u32 {
        u32::try_from(self.worker_pid).unwrap_or(0)
    }

    /// The worker exit status once the worker has been closed.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }

    fn teardown(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Close pipes first so the worker observes EOF cleanly.
        self.stdin = None;
        self.stdout = None;
        // Kill the confined worker (PID 1 of its PID namespace -> kernel
        // terminates every process in the namespace). The middle supervisor
        // reaps it and exits; reaping the supervisor guarantees both host PIDs
        // are completely gone before teardown returns.
        let _ = namespaces::kill_pid(self.worker_pid);
        self.exit_code = namespaces::wait_status(self.supervisor_pid);
        self.root.remove()
    }
}

impl SandboxWorker for LinuxNamespaceWorker {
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
        u32::try_from(self.worker_pid).ok()
    }
}

impl Drop for LinuxNamespaceWorker {
    fn drop(&mut self) {
        // Panic-safe best-effort teardown: terminate + reap + delete anchor.
        let _ = self.teardown();
    }
}

impl fmt::Debug for LinuxNamespaceWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxNamespaceWorker")
            .field("worker_pid", &self.worker_pid)
            .field("channel", &self.channel)
            .field("closed", &self.closed)
            .finish()
    }
}
