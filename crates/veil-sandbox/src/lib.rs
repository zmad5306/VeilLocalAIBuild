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
//! overridable lint level). The ONLY overrider is the exact-file allowlist
//! entry `crates/veil-sandbox/src/linux/ffi.rs`, which confines every raw
//! Linux syscall FFI declaration and unsafe block for the Linux
//! namespace/tmpfs/seccomp backend (Issue #84). No other module may
//! contain `unsafe`; `scripts/audit-unsafe.sh` enforces the allowlist.

#![deny(unsafe_code)]

pub mod error;
pub mod executor;
pub mod policy;
pub mod posture;
pub mod scratch;
pub mod vmem;

#[cfg(target_os = "linux")]
pub mod linux;

pub use error::{Result, SandboxError};
pub use executor::{OsPipeSandboxExecutor, OsPipeWorker, SandboxExecutor, SandboxWorker};
pub use policy::{BackendKind, IsolationMode, SandboxPolicy};
pub use posture::{SandboxPostureManager, WorkerSession};
pub use scratch::HostScratchLease;
pub use vmem::{ChannelToken, VmemChannel, VmemFrame, MAX_VMEM_PAYLOAD_BYTES};
