//! Linux namespace / RAM-backed tmpfs / seccomp-bpf sandbox backend
//! (Issue #84).
//!
//! This module tree implements the native Linux confinement backend:
//!
//! - [`ffi`]: the crate's ONLY unsafe boundary — raw Linux syscall FFI
//!   (`clone3`, `unshare`, `mount`, `pivot_root`, `statfs`, `setrlimit`,
//!   `prctl`, `execve`), confined to the exact file allowlisted by
//!   `scripts/audit-unsafe.sh`.
//! - [`namespaces`]: safe orchestration of the user-namespace /
//!   `pivot_root` / RAM-backed tmpfs spawn sequence.
//! - [`worker`]: [`LinuxNamespaceWorker`], the `SandboxWorker`
//!   implementation mirroring the `OsPipeWorker` reap contract.
//! - [`seccomp`]: the hand-built cBPF `seccomp(2)` filter denying
//!   `ptrace`/`bpf`/`mount`/`kexec_*`/`io_uring_setup`/module-loading/
//!   `unshare`/`setns`/`personality`/`socket(AF_INET*)` with
//!   `SECCOMP_RET_ERRNO(EPERM)`.

#![cfg(target_os = "linux")]

pub mod ffi;
#[allow(dead_code)]
pub mod namespaces;
pub mod seccomp;
#[allow(dead_code)]
pub mod worker;

pub use worker::LinuxNamespaceWorker;

/// Install the seccomp-bpf filter on the calling (confined) process.
///
/// Must be called AFTER `PR_SET_NO_NEW_PRIVS` and BEFORE `execve`.
///
/// # Errors
///
/// Returns [`SandboxError::Io`](crate::SandboxError) when the kernel
/// refuses the filter (fail-closed: the spawn sequence aborts).
pub(crate) fn install_seccomp_filter() -> crate::error::Result<()> {
    seccomp::install_filter()
}
