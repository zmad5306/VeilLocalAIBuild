//! `veil-sandbox` — OS-sandboxed document processing primitives.
//!
//! This crate provides the isolation layer that every untrusted document
//! worker must pass through: the [`SandboxPolicy`] / [`IsolationMode`] /
//! [`BackendKind`] policy surface, the typed [`SandboxError`] error
//! envelope, the [`SandboxExecutor`] / [`SandboxWorker`] execution seam
//! with the pipe-isolated [`OsPipeSandboxExecutor`] / [`OsPipeWorker`],
//! the fail-closed [`SandboxPostureManager`] / [`WorkerSession`] posture
//! gate, the authenticated `VMEM` anonymous OS pipe transport
//! ([`VmemChannel`]), and the bounded [`HostScratchLease`] scratch
//! directory — as described in
//! `docs/architecture/05-os-sandboxing-ci-and-supply-chain.md`.
//!
//! `unsafe` is denied at the crate root (`#![deny(unsafe_code)]`, an
//! overridable lint level). The ONLY overriders are the exact-file
//! allowlist entries enforced by `scripts/audit-unsafe.sh`:
//! `crates/veil-sandbox/src/linux/ffi.rs` (Linux namespace/tmpfs/seccomp
//! syscalls) and `crates/veil-sandbox/src/windows/ffi.rs` (Win32
//! AppContainer/Job/Desktop FFI). `deny` (not `forbid`) is used here
//! because Rust forbids overriding `forbid` in submodules, and the audit
//! script permits omitting the root `forbid` line only once an allowlisted
//! file under this crate exists on disk.

#![deny(unsafe_code)]

pub mod error;
pub mod executor;
pub mod macos;
pub mod policy;
pub mod posture;
pub mod scratch;
pub mod vmem;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;

pub use error::{Result, SandboxError};
pub use executor::{OsPipeSandboxExecutor, OsPipeWorker, SandboxExecutor, SandboxWorker};
pub use policy::{BackendKind, IsolationMode, SandboxPolicy};
pub use posture::{SandboxPostureManager, WorkerSession};
pub use scratch::HostScratchLease;
pub use vmem::{ChannelToken, VmemChannel, VmemFrame, MAX_VMEM_PAYLOAD_BYTES};
