//! `veil-storage` — blind storage backend contract, bounded streaming, and
//! local driver (Issue #37, `docs/architecture/03-server-api-and-storage-design.md` §4).
//!
//! This crate is the storage layer boundary: every blob is addressed strictly
//! by [`address::BlobAddress { workspace_id, blob_id }`], where `blob_id` is
//! a canonical lowercase opaque `blob_<uuid-v4>.vblob` name parsed by
//! `veil_crypto::blob_stream::OpaqueBlobName`. Plaintext filenames, folder
//! trees, and MIME hints never reach this crate; error variants likewise carry
//! only structural metadata (lengths, kinds) — never raw paths or names.
//!
//! This crate forbids `unsafe` entirely (`#![forbid(unsafe_code)]`) and
//! inherits the strict workspace lint policy (`[lints] workspace = true`).

#![forbid(unsafe_code)]

pub mod address;
pub mod backend;
pub mod bounds;
pub mod error;
pub mod local;

pub use address::BlobAddress;
pub use backend::{StorageBackend, WriteCondition};
pub use bounds::ResponseBounds;
pub use error::{Result, StorageError};
pub use local::LocalStorageBackend;
