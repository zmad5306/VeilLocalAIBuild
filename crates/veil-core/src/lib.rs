//! `veil-core` — validated domain identifiers and shared value primitives.
//!
//! This crate is the foundation of the Veil workspace and forbids `unsafe`
//! entirely (`#![forbid(unsafe_code)]`). It provides strictly validated domain
//! IDs used across every layer: [`UserId`], [`WorkspaceId`], [`ResourceId`],
//! and [`DeviceId`].
//!
//! ## Pre-decrypt verification contract (tracked consumer: `veil-cli`)
//!
//! Before any client decrypts a document blob, `veil-cli` MUST verify, in
//! order: `IdentityPinStore` -> `DeviceRosterStatement` ->
//! `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` ->
//! `BlobFreshnessCommitment` -> blob SHA-256 -> monotonic pin check. The
//! statement types themselves land in `veil-crypto` (story #36, follow-up
//! steps); this crate supplies the validated [`WorkspaceId`], [`ResourceId`],
//! [`DeviceId`], and [`UserId`] values those statements bind to.

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Deserialize, Deserializer};
use serde::{Serialize, Serializer};

/// Inclusive byte-length bounds for every Veil domain identifier.
/// Maximum accepted length for any validated identifier.
pub const MAX_ID_LEN: usize = 128;

/// Error returned when a domain identifier fails validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidIdError {
    kind: &'static str,
    reason: &'static str,
}

impl InvalidIdError {
    fn new(kind: &'static str, reason: &'static str) -> Self {
        Self { kind, reason }
    }

    /// The identifier kind that failed validation (e.g. `"WorkspaceId"`).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// A short, stable machine-readable reason code.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl fmt::Display for InvalidIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {}: {}", self.kind, self.reason)
    }
}

impl std::error::Error for InvalidIdError {}

/// Validate a raw candidate identifier string.
///
/// Single source of truth for identifier acceptance, shared by veil-core
/// domain IDs and (via `veil_core::validate`) veil-crypto manifest folder
/// IDs: an explicit ASCII allowlist `[A-Za-z0-9._:@-]`. This rejects empty,
/// overlong, ASCII control characters (0x00..=0x1F and 0x7F), all whitespace,
/// path separators (`/` and `\`), degenerate all-dot identifiers (`.`, `..`),
/// and Unicode Cf/Zl/Zp/Cc characters (zero-width, bidi-override, BOM) that
/// would enable terminal/log injection or display spoofing downstream.
pub fn validate(kind: &'static str, raw: &str) -> Result<(), InvalidIdError> {
    if raw.is_empty() {
        return Err(InvalidIdError::new(kind, "empty"));
    }
    if raw.len() > MAX_ID_LEN {
        return Err(InvalidIdError::new(kind, "overlong"));
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '@' | '-'))
    {
        return Err(InvalidIdError::new(kind, "invalid-character"));
    }
    // Degenerate all-dot identifiers (".", "..", "...") are rejected: they are
    // latent path-traversal hazards when downstream drivers join IDs into
    // filesystem-adjacent keys.
    if raw.chars().all(|c| c == '.') {
        return Err(InvalidIdError::new(kind, "all-dot-identifier"));
    }
    Ok(())
}

/// Shared backing representation for validated domain identifiers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Id(String);

impl Id {
    fn new(kind: &'static str, raw: &str) -> Result<Self, InvalidIdError> {
        validate(kind, raw)?;
        Ok(Self(raw.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Id {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

macro_rules! domain_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Id);

        impl $name {
            /// Construct a validated identifier from any string-like value.
            ///
            /// # Errors
            ///
            /// Returns [`InvalidIdError`] when the value is empty, overlong,
            /// contains whitespace, NUL/control characters, `/`/`\`, or is a
            /// degenerate all-dot identifier (`.`, `..`).
            pub fn new(raw: &str) -> Result<Self, InvalidIdError> {
                Ok(Self(Id::new(stringify!($name), raw)?))
            }

            /// Borrow the validated raw string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }
        }

        impl FromStr for $name {
            type Err = InvalidIdError;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                Self::new(raw)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = InvalidIdError;

            fn try_from(raw: &str) -> Result<Self, Self::Error> {
                Self::new(raw)
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidIdError;

            fn try_from(raw: String) -> Result<Self, Self::Error> {
                Self::new(&raw)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0.as_str())
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.0.serialize(serializer)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::new(&raw).map_err(de::Error::custom)
            }
        }
    };
}

domain_id!(
    /// Validated user identifier.
    UserId
);
domain_id!(
    /// Validated workspace identifier.
    WorkspaceId
);
domain_id!(
    /// Validated resource (document) identifier.
    ResourceId
);
domain_id!(
    /// Validated device identifier.
    DeviceId
);

#[cfg(test)]
mod tests {
    use super::*;

    type IdParser = fn(&str) -> Result<String, InvalidIdError>;

    fn all_kinds() -> Vec<(&'static str, IdParser)> {
        vec![
            ("UserId", |s: &str| UserId::new(s).map(|id| id.to_string())),
            ("WorkspaceId", |s: &str| {
                WorkspaceId::new(s).map(|id| id.to_string())
            }),
            ("ResourceId", |s: &str| {
                ResourceId::new(s).map(|id| id.to_string())
            }),
            ("DeviceId", |s: &str| {
                DeviceId::new(s).map(|id| id.to_string())
            }),
        ]
    }

    #[test]
    fn accepts_valid_ids_and_round_trips_serde() -> Result<(), InvalidIdError> {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Holder {
            id: UserId,
        }

        let raw = "abc-123_XYZ.9";
        let user = UserId::new(raw)?;
        let json = serde_json::to_string(&user)
            .map_err(|_| InvalidIdError::new("UserId", "serialize failed"))?;
        assert!(json.contains("abc-123"));
        let back: UserId = serde_json::from_str(&json)
            .map_err(|_| InvalidIdError::new("UserId", "deserialize failed"))?;
        assert_eq!(back, user);

        let holder = Holder { id: user.clone() };
        let holder_json = serde_json::to_string(&holder)
            .map_err(|_| InvalidIdError::new("UserId", "serialize holder failed"))?;
        let holder_back: Holder = serde_json::from_str(&holder_json)
            .map_err(|_| InvalidIdError::new("UserId", "deserialize holder failed"))?;
        assert_eq!(holder_back.id, user);

        for (kind, parse) in all_kinds() {
            let id = parse(raw)?;
            assert_eq!(id, raw, "{kind} did not preserve the raw value");
        }
        Ok(())
    }

    #[test]
    fn rejects_empty_overlong_whitespace_nul_control_and_separators() {
        let overlong = "a".repeat(MAX_ID_LEN + 1);
        let bad: Vec<&str> = vec![
            "",
            &overlong,
            "has space",
            "has\ttab",
            "nul\u{0}byte",
            "control\u{1}char",
            "bel\u{7}char",
            "del\u{7f}char",
            "path/sep",
            "path\\sep",
            "zero\u{200b}width",
            "bidi\u{202e}override",
            "bom\u{feff}char",
            ".",
            "..",
        ];
        for (_, parse) in all_kinds() {
            for raw in &bad {
                assert!(parse(raw).is_err(), "accepted invalid id {raw:?}");
            }
        }
    }

    #[test]
    fn deserialization_rejects_invalid_values() -> Result<(), InvalidIdError> {
        #[derive(serde::Deserialize)]
        struct Holder {
            id: UserId,
        }
        let holder: Holder = serde_json::from_str(r#"{"id":"good-id"}"#)
            .map_err(|_| InvalidIdError::new("UserId", "deserialize failed"))?;
        assert_eq!(holder.id.as_str(), "good-id");
        for raw in [
            "",
            "bad/id",
            "bad\\id",
            "has space",
            "zero\u{200b}width",
            ".",
            "..",
        ] {
            let payload = format!(r#"{{"id":"{raw}"}}"#);
            assert!(
                serde_json::from_str::<Holder>(&payload).is_err(),
                "deserialized invalid id {raw:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn max_length_boundary_is_accepted() {
        let at_max = "z".repeat(MAX_ID_LEN);
        assert!(UserId::new(&at_max).is_ok());
        assert!(UserId::new(&(at_max + "z")).is_err());
    }
}
