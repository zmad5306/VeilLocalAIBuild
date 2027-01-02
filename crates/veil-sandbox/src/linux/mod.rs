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

#![cfg(target_os = "linux")]

pub mod ffi;
#[allow(dead_code)]
pub mod namespaces;
#[allow(dead_code)]
pub mod worker;

pub use worker::LinuxNamespaceWorker;
