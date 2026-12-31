//! `veil-crypto` — Veil cryptography crate root.
//!
//! Provides the client-side confidentiality and authenticity primitives
//! specified in `docs/architecture/02-cryptography-and-key-lifecycle.md`
//! (§3 and §5):
//!
//! - [`blob_stream`] — chunked AEAD blob streaming (`AES-256-GCM` default,
//!   `ChaCha20-Poly1305` optional) with encrypted `DocumentMetadata`,
//!   caller-verified `(workspace_id, resource_id)` header+chunk AAD binding,
//!   and canonical lowercase [`blob_stream::OpaqueBlobName`].
//! - [`kem_wrap`] — hybrid `X25519 + ML-KEM-768` key wrapping with
//!   `UnwrapPolicy::HybridOnly` anti-downgrade, low-order X25519 rejection,
//!   and constant-time local recipient public-key binding.
//! - [`workspace_manifest`] — encrypted `WorkspaceManifest` with contextual
//!   `(workspace_id, wk_version, manifest_revision)` AAD binding, iterative
//!   (non-recursive) path/graph validation, and bounded deserialization.
//! - [`signing`] — canonical big-endian length-prefixed signed statement
//!   transcripts with strict Ed25519 verification (`verify_strict`) and
//!   rejection of unexpected `pq_signature` payloads.
//!
//! ## Pre-decrypt verification contract (tracked consumer: `veil-cli`)
//!
//! Before any client decrypts a document blob, `veil-cli` MUST verify, in
//! order: `IdentityPinStore` -> [`signing::DeviceRosterStatement`] ->
//! [`signing::WorkspaceAuthorityStatement`] -> [`signing::WkekEpochCommitment`]
//! -> [`signing::BlobFreshnessCommitment`] -> blob SHA-256 -> monotonic pin
//! check. [`blob_stream::open_blob_stream`] additionally enforces the
//! caller-supplied `(workspace_id, resource_id)` binding in BOTH the encrypted
//! header and every chunk AAD, so whole-stream substitution under the same DEK
//! fails closed.
//!
//! This crate currently contains no `unsafe` code: the workspace lint policy
//! denies `unsafe_code` crate-wide and `scripts/audit-unsafe.sh` enforces the
//! exact-file allowlist for future `ffi.rs` / `secret_buffer.rs` / `scrub.rs`
//! modules.

#![forbid(unsafe_code)]

pub mod blob_stream;
pub mod error;
pub mod kem_wrap;
pub mod signing;
pub mod workspace_manifest;

pub use error::{CryptoError, Result};
