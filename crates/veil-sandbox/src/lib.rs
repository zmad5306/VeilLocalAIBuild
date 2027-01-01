#![forbid(unsafe_code)]
//! `veil-sandbox` — OS-sandboxed document processing primitives.
//!
//! Provides the [`SandboxError`](error::SandboxError) typed error surface,
//! the [`HostScratchLease`](scratch::HostScratchLease) owner-only scratch
//! directory lifecycle (zero-overwrite wipe + removal on close/Drop), and the
//! authenticated `VMEM` anonymous-pipe framing
//! ([`VmemToken`](vmem::VmemToken), [`VmemFrame`](vmem::VmemFrame),
//! [`VmemReader`](vmem::VmemReader)) used for child-worker IPC.
//!
//! Zero-leak policy: tokens and frame payloads are wiped on drop and never
//! rendered by `Debug`/`Display`; every failure is a typed
//! [`SandboxError`](error::SandboxError) variant — no `unwrap`/`expect`/
//! `panic` in library code.

pub mod error;
pub mod scratch;
pub mod vmem;

pub use error::{Result, SandboxError};
pub use scratch::HostScratchLease;
pub use vmem::{VmemFrame, VmemReader, VmemToken, MAX_VMEM_FRAME_PAYLOAD};
