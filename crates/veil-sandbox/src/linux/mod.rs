//! Linux namespace / RAM-backed tmpfs / seccomp-bpf sandbox backend
//! (`docs/architecture/05-os-sandboxing-ci-and-supply-chain.md` §2.1,
//! Issue #84).
//!
//! This module tree implements the native Linux confinement backend:
//!
//! - [`ffi`]: the ONLY Linux `unsafe` boundary — raw Linux syscall FFI
//!   (`unshare`, `mount`, `umount2`, `pivot_root`, `statfs`, `setrlimit`,
//!   `prctl`, `fork`, `execve`), confined strictly to the exact file
//!   allowlisted by `scripts/audit-unsafe.sh`.
//! - [`namespaces`]: safe orchestration of [`LinuxNamespaceSandboxExecutor`],
//!   [`LinuxLaunchConfig`], private RAM-backed `tmpfs` `/tmp` verification
//!   (`TMPFS_MAGIC` / `RAMFS_MAGIC`), read-only runtime mount preparation,
//!   and `pivot_root` plan construction.
//! - [`seccomp`]: pure-Rust cBPF `seccomp(2)` filter denying wrong-arch
//!   compat syscalls, `ptrace`, `bpf`, `mount`, `kexec_load`,
//!   `kexec_file_load`, `io_uring_setup`, module loading, `unshare`, `setns`,
//!   non-default `personality`, and outbound `socket(AF_INET)` /
//!   `socket(AF_INET6)` with `SECCOMP_RET_ERRNO(EPERM)`.
//! - [`worker`]: [`LinuxNamespaceWorker`], the [`SandboxWorker`](crate::SandboxWorker)
//!   implementation mirroring the zero-orphan, zero-residue reap contract.

#![cfg(target_os = "linux")]

pub mod ffi;
pub mod namespaces;
pub mod seccomp;
pub mod worker;

pub use namespaces::{
    verify_ram_backed_magic, verify_ram_backed_path, LinuxLaunchConfig,
    LinuxNamespaceSandboxExecutor, DEFAULT_WORKER_MEMORY_LIMIT_BYTES, DEFAULT_WORKER_NPROC_LIMIT,
    RAMFS_MAGIC, TMPFS_MAGIC,
};
pub use worker::LinuxNamespaceWorker;
