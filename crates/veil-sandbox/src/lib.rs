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
//! `unsafe` is forbidden at the crate root; no OS FFI modules exist in
//! this crate and none may be added without an explicit, reviewed
//! allowlist change.

#![forbid(unsafe_code)]

pub mod error;
pub mod executor;
pub mod macos;
pub mod policy;
pub mod posture;
pub mod scratch;
pub mod vmem;

pub use error::{Result, SandboxError};
pub use executor::{OsPipeSandboxExecutor, OsPipeWorker, SandboxExecutor, SandboxWorker};
pub use policy::{BackendKind, IsolationMode, SandboxPolicy};
pub use posture::{SandboxPostureManager, WorkerSession};
pub use scratch::HostScratchLease;
pub use vmem::{ChannelToken, VmemChannel, VmemFrame, MAX_VMEM_PAYLOAD_BYTES};
