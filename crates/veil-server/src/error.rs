//! Structured, SQLSTATE-safe server error surface.
//!
//! Maps PostgreSQL SQLSTATE classes (unique violation `23505`, exclusion
//! violation `23P01`, serialization failure `40001`, deadlock detected
//! `40P01`) to stable typed [`ErrorCode`] values WITHOUT ever surfacing raw
//! SQL text, query parameters, connection strings, or credentials in
//! `Display`/`Debug` output (see
//! `docs/architecture/03-server-api-and-storage-design.md` §1.2).

use std::fmt;

/// Stable, machine-readable server error codes.
///
/// These codes are safe to expose over the wire (they carry no SQL text,
/// query parameters, or credentials).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorCode {
    /// A uniqueness constraint was violated (SQLSTATE `23505`).
    Conflict,
    /// A `BlobFreshnessCommitment` CAS precondition failed: the expected
    /// revision no longer matches the stored head on ANY backend. Normalized
    /// across backends so a logical CAS race yields this identical code whether
    /// it manifests as an in-memory revision mismatch or a PostgreSQL unique
    /// violation on the revision guard.
    CommitmentConflict,
    /// The transaction aborted with a serialization failure (SQLSTATE `40001`)
    /// and the caller should retry.
    SerializationFailure,
    /// The transaction aborted with a deadlock (SQLSTATE `40P01`) and the
    /// caller should retry.
    DeadlockDetected,
    /// The workspace WKEK epoch is stale (`WKEK_EPOCH_STALE`); team mutations
    /// must wait for a rotation that wraps `WKEK(v+1)`.
    WkekEpochStale,
    /// A signed `WorkspaceAuthorityStatement` is required before legacy
    /// (unsigned) role mutations are accepted (`SIGNED_AUTHORITY_REQUIRED`).
    SignedAuthorityRequired,
    /// A required record does not exist.
    NotFound,
    /// The supplied statement, envelope, or key failed strict verification.
    VerificationFailed,
    /// The request is malformed or violates a policy bound.
    InvalidInput,
    /// An internal failure that must never leak raw SQL text or credentials.
    Internal,
}

impl ErrorCode {
    /// Map a PostgreSQL SQLSTATE code to its stable typed error code.
    ///
    /// Unknown SQLSTATE classes map to [`ErrorCode::Internal`] so raw SQL
    /// text is never propagated.
    #[must_use]
    pub fn from_sqlstate(sqlstate: &str) -> Self {
        match sqlstate {
            "23505" => Self::Conflict,
            "23P01" => Self::CommitmentConflict,
            "40001" => Self::SerializationFailure,
            "40P01" => Self::DeadlockDetected,
            _ => Self::Internal,
        }
    }

    /// Stable string representation used by API error bodies.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Conflict => "CONFLICT",
            Self::CommitmentConflict => "COMMITMENT_CONFLICT",
            Self::SerializationFailure => "SERIALIZATION_FAILURE",
            Self::DeadlockDetected => "DEADLOCK_DETECTED",
            Self::WkekEpochStale => "WKEK_EPOCH_STALE",
            Self::SignedAuthorityRequired => "SIGNED_AUTHORITY_REQUIRED",
            Self::NotFound => "NOT_FOUND",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::InvalidInput => "INVALID_INPUT",
            Self::Internal => "INTERNAL",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed server error carrying only stable [`ErrorCode`] values.
///
/// `Display` and `Debug` never include raw SQL text, query parameters,
/// connection strings, or credentials.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServerError {
    code: ErrorCode,
}

impl ServerError {
    /// Construct a typed error from a stable [`ErrorCode`].
    #[must_use]
    pub const fn new(code: ErrorCode) -> Self {
        Self { code }
    }

    /// The stable typed error code.
    #[must_use]
    pub const fn code(self) -> ErrorCode {
        self.code
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "veil-server error: {}", self.code)
    }
}

impl fmt::Debug for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerError")
            .field("code", &self.code.as_str())
            .finish()
    }
}

impl std::error::Error for ServerError {}

/// Convenience result alias for fallible server operations.
pub type Result<T, E = ServerError> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::ErrorCode::{
        CommitmentConflict, Conflict, DeadlockDetected, Internal, SerializationFailure,
    };
    use super::{ErrorCode, ServerError};

    #[test]
    fn maps_required_sqlstate_codes() {
        assert_eq!(ErrorCode::from_sqlstate("23505"), Conflict);
        assert_eq!(ErrorCode::from_sqlstate("23P01"), CommitmentConflict);
        assert_eq!(ErrorCode::from_sqlstate("40001"), SerializationFailure);
        assert_eq!(ErrorCode::from_sqlstate("40P01"), DeadlockDetected);
    }

    #[test]
    fn unknown_sqlstate_maps_to_internal_without_leaking() {
        let code = ErrorCode::from_sqlstate("08006");
        assert_eq!(code, Internal);
        let rendered = format!("{code}");
        assert!(!rendered.contains("08006"));
    }

    #[test]
    fn display_and_debug_never_expose_sql_text_or_credentials() {
        let err = ServerError::new(CommitmentConflict);
        let display = format!("{err}");
        let debug = format!("{err:?}");
        for rendered in [display, debug] {
            assert!(rendered.contains("COMMITMENT_CONFLICT"));
            assert!(!rendered.contains("SELECT"));
            assert!(!rendered.contains("password"));
            assert!(!rendered.contains("postgres://"));
        }
    }

    #[test]
    fn error_trait_impls_and_stable_codes_round_trip() {
        let err = ServerError::new(ErrorCode::WkekEpochStale);
        let as_error: &dyn std::error::Error = &err;
        assert!(as_error.to_string().contains("WKEK_EPOCH_STALE"));
        assert_eq!(err.code(), ErrorCode::WkekEpochStale);
    }
}
