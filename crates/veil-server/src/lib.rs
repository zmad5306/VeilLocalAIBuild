//! `veil-server` — zero-knowledge orchestration server crate root.
//!
//! Implements the server-side half of the Veil workspace
//! (`docs/architecture/03-server-api-and-storage-design.md` §1): the
//! SQLSTATE-safe typed error surface, the KeyVault domain types, the shared
//! canonical-statement verification helper, and the embedded contiguous SQLx
//! schema migrations `migrations/0001..0005_*.sql`.
//!
//! This crate forbids `unsafe` entirely (`#![forbid(unsafe_code)]`) and
//! inherits the workspace lint policy denying `unwrap_used`, `expect_used`,
//! `panic`, and `dbg_macro`.

#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod dpop;
pub mod error;
pub mod http;
pub mod memory;
pub mod postgres;
pub mod store;
pub mod types;
pub mod verify;

pub use auth::{
    client_ip_from_extensions, decoy_hash_verify, Argon2Params, Argon2idHasher, AuthConfig,
    AuthRateLimiter, SecretBytes,
};
pub use config::ServerConfig;
pub use error::{ErrorCode, Result, ServerError};
pub use http::{build_router, mounted_routes, AppState, DynKeyVaultStore};

pub use memory::{
    in_memory_identity_session_pair, InMemoryAccountIdentityStore, InMemoryDpopNonceStore,
    InMemoryIdentityStore, InMemoryKeyVaultStore, InMemorySessionStore, InMemoryTotpStore,
};
// Note: main (#91) ships the user-scoped `IdentityStore` trait; the
// account/session flow of story #94 uses the renamed `AccountIdentityStore`
// (exported above) to avoid the name collision after the merge.
pub use postgres::{
    PostgresAccountIdentityStore, PostgresDpopNonceStore, PostgresIdentityStore,
    PostgresKeyVaultStore, PostgresSessionStore, PostgresTotpStore,
};
pub use store::{
    AccountId, AccountIdentityStore, AccountRegistration, DevicePublicKeyRecord, DeviceStatus,
    DpopNonceStore, DynAccountIdentityStore, DynDpopNonceStore, DynIdentityStore, DynSessionStore,
    DynTotpStore, IdentityAccount, IdentitySessionState, IdentityStore, KeyVaultStore, PublicKey32,
    RosterSubmission, SessionCreation, SessionId, SessionRecord, SessionStore, StepUpTokenRecord,
    TotpEnrollment, TotpStepAdvance, TotpStore, MAX_ACTIVE_STEP_UP_TOKENS_PER_USER,
};
pub use types::{
    AccountHandle, AuthorityStatementRecord, BlobFreshnessCommitment, BlobFreshnessCommitmentInput,
    CommitmentRevision, DeviceRosterRecord, IdentityRootKey, OpaqueResource, PasswordHash,
    RotationPolicy, SessionTokenHash, StepUpTokenHash, TotpSeed, WkekEpoch,
    WkekEpochCommitmentRecord, WkekEpochRotation, WkekEpochStatus, WrappedKeyEnvelope,
};
