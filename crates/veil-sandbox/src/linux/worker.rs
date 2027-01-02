//! [`LinuxNamespaceWorker`]: the `SandboxWorker` implementation for the
//! Linux namespace / tmpfs confinement backend (Issue #84).
//!
//! The worker mirrors the [`OsPipeWorker`](crate::OsPipeWorker) contract
//! exactly: [`close`](SandboxWorker::close) and `Drop` terminate and reap
//! the child process and remove the private root, leaving zero orphans,
//! zombies, or unencrypted scratch. The transport reuses the authenticated
//! [`VmemChannel`] over the anonymous stdin/stdout pipes, so the posture
//! manager's submit/read seams are unchanged.

use crate::error::{Result, SandboxError};
use crate::executor::SandboxWorker;
use crate::linux::{ffi, namespaces::PrivateRoot};
use crate::vmem::{VmemChannel, VmemFrame};

/// A document worker confined by Linux user/mount/pid/net/ipc/uts
/// namespaces, a private `pivot_root` root, and a RAM-backed tmpfs scratch.
pub struct LinuxNamespaceWorker {
    child_pid: u32,
    stdin: Option<std::fs::File>,
    stdout: Option<std::fs::File>,
    root: PrivateRoot,
    channel: VmemChannel,
    closed: bool,
    exit_code: Option<i32>,
}

impl LinuxNamespaceWorker {
    /// Construct a worker from already-spawned pieces (used by the Linux
    /// executor's spawn orchestration).
    pub(crate) fn new(
        child_pid: u32,
        stdin: std::fs::File,
        stdout: std::fs::File,
        root: PrivateRoot,
        channel: VmemChannel,
    ) -> Self {
        Self {
            child_pid,
            stdin: Some(stdin),
            stdout: Some(stdout),
            root,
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

    /// The OS process id of the confined child process.
    #[must_use]
    pub fn child_pid(&self) -> u32 {
        self.child_pid
    }

    /// The child process exit status once the worker has been closed.
    #[must_use]
    pub fn exit_code(&self) -> Option<i32> {
        self.exit_code
    }
}

impl SandboxWorker for LinuxNamespaceWorker {
    fn submit_document_frame(&mut self, payload: &[u8]) -> Result<()> {
        if self.closed {
            return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
        }
        let stdin = self
            .stdin
            .as_ref()
            .ok_or(SandboxError::Io(std::io::ErrorKind::NotConnected))?;
        let mut stdin = stdin;
        self.channel.write_frame(&mut stdin, payload)
    }

    fn read_response_frame(&mut self) -> Result<VmemFrame> {
        if self.closed {
            return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
        }
        let stdout = self
            .stdout
            .as_ref()
            .ok_or(SandboxError::Io(std::io::ErrorKind::NotConnected))?;
        let mut stdout = stdout;
        self.channel.read_frame(&mut stdout)
    }

    fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Terminate and reap: zero orphans, zero zombies. A child that has
        // already exited surfaces an error from kill that we intentionally
        // ignore; the wait below always reaps.
        let _ = kill_child(self.child_pid as i32);
        self.exit_code = wait_status(self.child_pid as i32);
        // Drop the pipe handles so the child's transport sees EOF, then
        // remove the private root (zero unencrypted scratch residue).
        self.stdin = None;
        self.stdout = None;
        self.root.remove()
    }

    fn child_pid(&self) -> Option<u32> {
        Some(self.child_pid)
    }
}

impl Drop for LinuxNamespaceWorker {
    fn drop(&mut self) {
        // Panic-safe best-effort teardown: terminate + reap the child and
        // remove the private root. Never panics from a `Drop`.
        if !self.closed {
            self.closed = true;
            let _ = kill_child(self.child_pid as i32);
            self.exit_code = wait_status(self.child_pid as i32);
        }
        let _ = self.root.remove();
    }
}

fn kill_child(pid: i32) -> Result<()> {
    // SAFETY: `kill` takes a process id by value; SIGKILL is a valid signal
    // constant and no pointer arguments are involved.
    let rc = ffi::kill_raw(pid, ffi::SIGKILL);
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn wait_status(pid: i32) -> Option<i32> {
    let mut status: i32 = 0;
    // SAFETY: `waitpid` writes the exit status into the caller-provided
    // integer; the pid and options are valid values for this call.
    let rc = ffi::waitpid_raw(pid, &mut status as *mut i32, 0);
    if rc < 0 {
        return None;
    }
    if status & 0x7F != 0 {
        Some(status & 0x7F)
    } else {
        Some((status >> 8) & 0xFF)
    }
}

/// Adopt a raw fd into a streaming file handle exactly once.
pub(crate) fn adopt_fd(fd: std::os::unix::io::RawFd) -> Result<std::fs::File> {
    // SAFETY: the fd is owned by this process and is transferred into an
    // `OwnedFd` exactly once here, so it is closed exactly once.
    let owned = adopt_fd_local(fd);
    Ok(std::fs::File::from(owned))
}

fn adopt_fd_local(fd: std::os::unix::io::RawFd) -> std::os::fd::OwnedFd {
    // SAFETY: the fd is owned by this process and is transferred into an
    // `OwnedFd` exactly once here, so it is closed exactly once.
    ffi::adopt_fd(fd)
}
