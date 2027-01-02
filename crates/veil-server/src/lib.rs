//! `veil-server` — zero-knowledge orchestration server crate root.
//!
//! Implements the server-side half of the Veil workspace
//! (`docs/architecture/03-server-api-and-storage-design.md` §1): the
//! SQLSTATE-safe typed error surface, the KeyVault domain types, the shared
//! canonical-statement verification helper, and the embedded contiguous SQLx
//! schema migration `migrations/0001_key_vault_schema.sql`.
//!
//! This crate forbids `unsafe` entirely (`#![forbid(unsafe_code)]`) and
//! inherits the workspace lint policy denying `unwrap_used`, `expect_used`,
//! `panic`, and `dbg_macro`.

#![forbid(unsafe_code)]

pub mod config;
pub mod error;
pub mod http;
pub mod memory;
pub mod postgres;
pub mod store;
pub mod types;
pub mod verify;

pub use config::ServerConfig;
pub use error::{ErrorCode, Result, ServerError};
pub use http::{build_router, mounted_routes, AppState, DynKeyVaultStore};

pub use memory::{
    in_memory_identity_session_pair, InMemoryIdentityStore, InMemoryKeyVaultStore,
    InMemorySessionStore,
};
pub use postgres::{PostgresIdentityStore, PostgresKeyVaultStore, PostgresSessionStore};
pub use store::{
    AccountId, AccountRegistration, DevicePublicKeyRecord, DeviceStatus, DynIdentityStore,
    DynSessionStore, IdentityAccount, IdentitySessionState, IdentityStore, KeyVaultStore,
    PublicKey32, RosterSubmission, SessionCreation, SessionId, SessionRecord, SessionStore,
};
pub use types::{
    AccountHandle, AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    CommitmentRevision, OpaqueResource, PasswordHash, RotationPolicy, SessionTokenHash, WkekEpoch,
    WkekEpochCommitmentRecord, WkekEpochRotation, WkekEpochStatus, WrappedKeyEnvelope,
};
