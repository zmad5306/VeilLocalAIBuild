//! Fail-closed server configuration loaded from environment variables.
//!
//! Every secret value is loaded directly into a [`Zeroizing`] wrapper so the
//! plaintext never survives in an unzeroized `String`/`Vec` after startup:
//!
//! - `VEIL_API_BEARER_TOKEN` — the single `Authorization: Bearer` token the
//!   HTTP surface accepts (whitespace-only values are rejected).
//! - `DATABASE_URL` — PostgreSQL connection string (required unless the
//!   dev-only in-memory opt-in is used).
//! - `VEIL_ALLOW_IN_MEMORY` — explicit dev-only opt-in for
//!   [`crate::InMemoryKeyVaultStore`]; refused when `debug_assertions` is off
//!   (release/production profiles).
//! - `VEIL_BIND_ADDR` — listen address (default `127.0.0.1:8080`).
//!
//! No error produced here ever carries a secret value, connection string, or
//! file path — only stable typed [`crate::error::ErrorCode`] values.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::{ErrorCode, Result, ServerError};

/// Default listen address when `VEIL_BIND_ADDR` is unset.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";

/// Construct the typed invalid-input configuration error (never carries the
/// offending value).
#[must_use]
pub fn config_invalid() -> ServerError {
    ServerError::new(ErrorCode::InvalidInput)
}

/// Validate a secret environment value: reject empty and whitespace-only
/// values fail-closed, wrapping the accepted value in [`Zeroizing`].
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] for empty or whitespace-only values.
pub fn validate_secret(raw: &str) -> Result<Zeroizing<String>> {
    if raw.trim().is_empty() {
        return Err(config_invalid());
    }
    Ok(Zeroizing::new(raw.to_owned()))
}

/// Enforce the dev-only in-memory opt-in policy: the in-memory backend is
/// refused whenever the binary is built without `debug_assertions`
/// (release/production profiles).
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] when the in-memory backend is requested
/// in a non-debug build.
pub fn validate_in_memory_opt_in(requested: bool) -> Result<()> {
    if requested && !cfg!(debug_assertions) {
        return Err(config_invalid());
    }
    Ok(())
}

/// Validated, fail-closed server configuration.
///
/// `Debug` is implemented manually and renders `[REDACTED]` for every secret
/// value (`bearer_token`, `database_url`) so a `{cfg:?}` in logs can never
/// leak secrets.
#[derive(Clone)]
pub struct ServerConfig {
    /// PostgreSQL connection string (zeroized); `None` only when the explicit
    /// dev-only in-memory opt-in is active.
    pub database_url: Option<Zeroizing<String>>,
    /// The single `Authorization: Bearer` token accepted by the HTTP surface.
    pub bearer_token: Zeroizing<String>,
    /// Whether the explicit dev-only in-memory opt-in is active.
    pub allow_in_memory: bool,
    /// Listen address for the Axum server.
    pub bind_addr: String,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted Debug: secret values are NEVER rendered.
        f.debug_struct("ServerConfig")
            .field(
                "database_url",
                &self.database_url.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bearer_token", &"[REDACTED]")
            .field("allow_in_memory", &self.allow_in_memory)
            .field("bind_addr", &self.bind_addr)
            .finish()
    }
}

impl ServerConfig {
    /// Load and validate the full configuration from environment variables.
    ///
    /// # Errors
    ///
    /// Returns a typed [`ServerError`] (never carrying secret values) when a
    /// required secret is missing, whitespace-only, or when no backend is
    /// configured (no `DATABASE_URL` and no dev in-memory opt-in).
    pub fn from_env() -> Result<Self> {
        let bearer_token = std::env::var("VEIL_API_BEARER_TOKEN")
            .map(Zeroizing::new)
            .map_err(|_| config_invalid())
            .and_then(|raw| validate_secret(&raw))?;
        let database_url = match std::env::var("DATABASE_URL") {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                Some(validate_secret(&raw)?)
            }
            // Fail closed on non-UTF-8 values: never silently fall back to
            // `None` (which could enable the in-memory backend by accident).
            Err(std::env::VarError::NotUnicode(_)) => return Err(config_invalid()),
            Err(std::env::VarError::NotPresent) => None,
        };
        let allow_in_memory = match std::env::var("VEIL_ALLOW_IN_MEMORY") {
            Ok(raw) => raw.eq_ignore_ascii_case("true"),
            // Fail closed on non-UTF-8 values: never silently treat a
            // malformed opt-in as "off".
            Err(std::env::VarError::NotUnicode(_)) => return Err(config_invalid()),
            Err(std::env::VarError::NotPresent) => false,
        };
        validate_in_memory_opt_in(allow_in_memory)?;
        if database_url.is_none() && !allow_in_memory {
            // Fail closed: no backend configured at all.
            return Err(config_invalid());
        }
        let bind_addr = match std::env::var("VEIL_BIND_ADDR") {
            Ok(raw) => raw,
            // Fail closed on non-UTF-8 values: never silently fall back to the
            // default listen address.
            Err(std::env::VarError::NotUnicode(_)) => return Err(config_invalid()),
            Err(std::env::VarError::NotPresent) => DEFAULT_BIND_ADDR.to_owned(),
        };
        Ok(Self {
            database_url,
            bearer_token,
            allow_in_memory,
            bind_addr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_in_memory_opt_in, validate_secret};

    #[test]
    fn rejects_empty_and_whitespace_only_secrets() {
        for raw in ["", " ", "\t", "\n", "  \t\n "] {
            assert!(
                validate_secret(raw).is_err(),
                "whitespace-only secret accepted: {raw:?}"
            );
        }
    }

    #[test]
    fn accepts_non_whitespace_secrets() {
        let secret = validate_secret("correct-horse-battery").ok();
        assert!(secret.is_some());
    }

    #[test]
    fn in_memory_opt_in_is_allowed_in_debug_builds() {
        // This test binary is always a debug build (`debug_assertions` on),
        // so the explicit opt-in must be accepted here; release refusal is
        // enforced by `validate_in_memory_opt_in` via `cfg!(debug_assertions)`.
        assert!(validate_in_memory_opt_in(true).is_ok());
        assert!(validate_in_memory_opt_in(false).is_ok());
    }
}
