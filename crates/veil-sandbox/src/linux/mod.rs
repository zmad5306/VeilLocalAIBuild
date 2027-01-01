//! Linux-native confinement backend (Issue #84).
//!
//! This module hosts the Linux namespace / RAM-backed tmpfs / seccomp-bpf
//! sandbox backend behind `#[cfg(target_os = "linux")]`:
//!
//! - [`ffi`]: the crate's ONLY unsafe boundary — every raw `extern "C"`
//!   declaration and every `unsafe` block lives in `ffi.rs` alone (added to
//!   the `scripts/audit-unsafe.sh` exact-file allowlist). Each unsafe block
//!   carries a `// SAFETY:` comment.
//!
//! Later stories of Issue #84 build on this boundary:
//! `namespaces.rs` (clone3/clone orchestration + pivot_root + tmpfs),
//! `seccomp.rs` (hand-built cBPF filter tables), and `worker.rs`
//! (`LinuxNamespaceWorker`).

pub mod ffi;
