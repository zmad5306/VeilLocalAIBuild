//! `veil-cli` — client trust pin stores and the pre-decrypt
//! tamper/rollback gate.
//!
//! This crate is the client-side enforcement point for the Veil zero-knowledge
//! contract: before ANY AEAD/KEM decryption call, the client MUST verify, in
//! order: [`pin_file`]-backed trust pins -> `DeviceRosterStatement` ->
//! `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` ->
//! `BlobFreshnessCommitment` -> blob SHA-256 -> monotonic pin check.
//!
//! This crate provides the hardened local pin-file I/O layer ([`error`] and
//! [`pin_file`]), the TOFU/monotonic trust pin stores ([`identity_pin_store`]
//! and [`workspace_state_store`]), and the strict pre-decrypt verification
//! gate ([`pre_decrypt`]).
//!
//! Zero-knowledge boundary: pin stores persist ONLY public keys, hashes, and
//! monotonic counters. No plaintext, DEK/WKEK, original filename, folder path,
//! or key material is ever written here.

#![forbid(unsafe_code)]

pub mod api_client;
pub mod dpop;
pub mod error;
pub mod identity_pin_store;
pub mod pin_file;
pub mod pre_decrypt;
pub mod vault_session;
pub mod workspace_state_store;

pub use error::{CliError, Result};
pub use pre_decrypt::{
    verify_before_decrypt, BlobDecryptor, CountingDecryptor, FailOnCallDecryptor, GateApproval,
    GateInputs, ManifestDecryptor, RealBlobDecryptor, RealManifestDecryptor,
};
