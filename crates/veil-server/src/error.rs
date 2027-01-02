//! Structured, SQLSTATE-safe server error surface.
//!
//! Maps PostgreSQL SQLSTATE classes (unique violation `23505`, exclusion
//! violation `23P01`, serialization failure `40001`, deadlock detected
//! `40P01`, foreign key violation `23503`, and the `08xxx` connection
//! exception class) to stable typed [`ErrorCode`] values WITHOUT ever
//! surfacing raw SQL text, query parameters, connection strings, or
//! credentials in `Display`/`Debug` output (see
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
    /// revision no longer matches the stored head on ANY backend. On
    /// PostgreSQL, CAS atomicity is achieved by the `SELECT ... FOR UPDATE`
    /// row lock on `opaque_resources` taken inside the transaction (see
    /// `crates/veil-server/src/postgres.rs`), so concurrent writers
    /// serialize and the guarded `UPDATE ... WHERE revision = $5` affects
    /// exactly one winner; losers observe this identical code.
    CommitmentConflict,
    /// The transaction aborted with a serialization failure (SQLSTATE `40001`)
    /// and the caller should retry.
    SerializationFailure,
    /// The transaction aborted with a deadlock (SQLSTATE `40P01`) and the
    /// caller should retry.
    DeadlockDetected,
    /// A foreign key constraint was violated (SQLSTATE `23503`): the request
    /// references a record (account, device, workspace) that does not exist.
    ForeignKeyViolation,
    /// A database connection exception occurred (SQLSTATE class `08xxx`):
    /// the pool/backend connection is unavailable or failed.
    Unavailable,
    /// The workspace WKEK epoch is stale (`WKEK_EPOCH_STALE`); team mutations
    /// must wait for a rotation that wraps `WKEK(v+1)`.
    WkekEpochStale,
    /// A signed `WorkspaceAuthorityStatement` is required before legacy
    /// (unsigned) role mutations are accepted (`SIGNED_AUTHORITY_REQUIRED`).
    SignedAuthorityRequired,
    /// A required record does not exist.
    NotFound,
    /// A one-way commitment ratchet was violated: the target resource row is
    /// already committed (`revision > 0` or a head blob exists) and therefore
    /// can never be re-registered through the generic `put_resource` path.
    /// Only `commit_blob_freshness` may advance a committed resource.
    BlobCommitmentRequired,
    /// Missing, malformed, or duplicate authentication credentials.
    Unauthorized,
    /// The supplied statement, envelope, or key failed strict verification.
    VerificationFailed,
    /// The request is malformed or violates a policy bound.
    InvalidInput,
    /// The per-IP or (client_ip, handle) failure budget is exhausted: the
    /// client must back off (HTTP 429). Carries no client-identifying detail.
    TooManyRequests,
    /// The DPoP proof's bound device does not match the session's enrolled
    /// device (HTTP 403): an intercepted token replayed from a different
    /// device is rejected fail-closed.
    DpopDeviceMismatch,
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
        if sqlstate.starts_with("08") {
            // Connection exception class (08000..08xxx): never leak the raw
            // class or any connection detail — surface a stable code only.
            return Self::Unavailable;
        }
        match sqlstate {
            "23505" => Self::Conflict,
            "23503" => Self::ForeignKeyViolation,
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
            Self::ForeignKeyViolation => "FOREIGN_KEY_VIOLATION",
            Self::Unavailable => "UNAVAILABLE",
            Self::WkekEpochStale => "WKEK_EPOCH_STALE",
            Self::SignedAuthorityRequired => "SIGNED_AUTHORITY_REQUIRED",
            Self::NotFound => "NOT_FOUND",
            Self::BlobCommitmentRequired => "BLOB_COMMITMENT_REQUIRED",
            Self::Unauthorized => "UNAUTHORIZED",
            Self::VerificationFailed => "VERIFICATION_FAILED",
            Self::InvalidInput => "INVALID_INPUT",
            Self::TooManyRequests => "TOO_MANY_REQUESTS",
            Self::DpopDeviceMismatch => "DPOP_DEVICE_MISMATCH",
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
        CommitmentConflict, Conflict, DeadlockDetected, ForeignKeyViolation, SerializationFailure,
        Unavailable,
    };
    use super::{ErrorCode, ServerError};

    #[test]
    fn maps_required_sqlstate_codes() {
        assert_eq!(ErrorCode::from_sqlstate("23505"), Conflict);
        assert_eq!(ErrorCode::from_sqlstate("23503"), ForeignKeyViolation);
        assert_eq!(ErrorCode::from_sqlstate("23P01"), CommitmentConflict);
        assert_eq!(ErrorCode::from_sqlstate("40001"), SerializationFailure);
        assert_eq!(ErrorCode::from_sqlstate("40P01"), DeadlockDetected);
    }

    #[test]
    fn unknown_sqlstate_maps_to_internal_without_leaking() {
        // Unmapped SQLSTATE classes fall back to the opaque INTERNAL code and
        // never render the raw SQLSTATE, SQL text, or credentials.
        for sqlstate in ["99999", "57014", "55P03"] {
            let code = ErrorCode::from_sqlstate(sqlstate);
            assert_eq!(code, ErrorCode::Internal, "sqlstate {sqlstate}");
            let rendered = format!("{code}");
            assert!(!rendered.contains(sqlstate));
            assert!(!rendered.contains("postgres://"));
        }
    }

    #[test]
    fn connection_class_sqlstate_maps_to_unavailable_without_leaking() {
        // The entire 08xxx connection exception class maps to a stable typed
        // code, and the raw SQLSTATE / connection detail is never rendered.
        for sqlstate in ["08000", "08003", "08006", "08001", "08S01"] {
            let code = ErrorCode::from_sqlstate(sqlstate);
            assert_eq!(code, Unavailable, "sqlstate {sqlstate}");
            let rendered = format!("{code}");
            assert!(!rendered.contains(sqlstate));
            assert!(!rendered.contains("postgres://"));
        }
    }

    #[test]
    fn foreign_key_violation_renders_stable_code_without_leaking() {
        let code = ErrorCode::from_sqlstate("23503");
        assert_eq!(code, ForeignKeyViolation);
        let rendered = format!("{code}");
        assert!(!rendered.contains("23503"));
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
        assert_eq!(ErrorCode::Unauthorized.as_str(), "UNAUTHORIZED");
    }
}
