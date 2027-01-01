//! Strict blob addressing: every blob is partitioned by
//! [`BlobAddress { workspace_id, blob_id }`].
//!
//! `workspace_id` is validated by `veil_core::WorkspaceId` (ASCII allowlist
//! `[A-Za-z0-9._:@-]`, rejecting `/`, `\`, NUL, control characters,
//! whitespace, and degenerate all-dot identifiers). `blob_id` is validated
//! by `veil_crypto::blob_stream::OpaqueBlobName::parse`, which enforces the
//! canonical lowercase `blob_<uuid-v4>.vblob` form and rejects uppercase hex,
//! non-v4 UUIDs, non-RFC4122 variants, path separators, NUL, and control
//! characters — all BEFORE any filesystem or network I/O.

use std::fmt;
use std::str::FromStr;

use veil_core::WorkspaceId;
use veil_crypto::blob_stream::OpaqueBlobName;

use crate::error::{Result, StorageError};

/// Strictly validated blob address partitioning every blob by
/// `(workspace_id, blob_id)`.
///
/// The address is the ONLY addressing primitive accepted by storage
/// backends: on-disk / remote naming uses exclusively the canonical opaque
/// [`OpaqueBlobName`], never a plaintext filename, folder path, or MIME
/// hint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobAddress {
    workspace_id: WorkspaceId,
    blob_id: OpaqueBlobName,
}

impl BlobAddress {
    /// Construct a strictly validated [`BlobAddress`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidId`] when `workspace_id` is empty,
    /// overlong, or contains whitespace, NUL/control characters, `/`/`\`, or
    /// is a degenerate all-dot identifier; returns
    /// [`StorageError::InvalidBlobName`] when `blob_id` is not the canonical
    /// lowercase `blob_<uuid-v4>.vblob` form.
    pub fn new(workspace_id: WorkspaceId, blob_id: OpaqueBlobName) -> Self {
        Self {
            workspace_id,
            blob_id,
        }
    }

    /// Validate raw strings and construct a [`BlobAddress`], rejecting
    /// uppercase hex, non-v4 UUIDs, non-RFC4122 variants, path separators
    /// (`/`, `\`), `..`, NUL, and control characters before any I/O.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::InvalidId`] / [`StorageError::InvalidBlobName`]
    /// on validation failure; neither error ever echoes the offending value.
    pub fn parse(raw_workspace_id: &str, raw_blob_id: &str) -> Result<Self> {
        let workspace_id = WorkspaceId::new(raw_workspace_id)?;
        let blob_id = OpaqueBlobName::parse(raw_blob_id)?;
        Ok(Self::new(workspace_id, blob_id))
    }

    /// Borrow the validated workspace identifier.
    #[must_use]
    pub fn workspace_id(&self) -> &WorkspaceId {
        &self.workspace_id
    }

    /// Borrow the validated canonical opaque blob name.
    #[must_use]
    pub fn blob_id(&self) -> &OpaqueBlobName {
        &self.blob_id
    }
}

impl fmt::Display for BlobAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Display renders only validated identifiers (workspace ID and the
        // canonical opaque blob name) — never raw input or filesystem paths.
        write!(f, "{}/{}", self.workspace_id, self.blob_id)
    }
}

impl FromStr for BlobAddress {
    type Err = StorageError;

    fn from_str(raw: &str) -> Result<Self> {
        // Convenience split on the first `/` separator between the two
        // validated components; any additional separator inside either
        // component is rejected by the component parsers.
        let Some((workspace, blob)) = raw.split_once('/') else {
            return Err(StorageError::InvalidBlobName(
                "missing workspace/blob separator",
            ));
        };
        Self::parse(workspace, blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_workspace() -> &'static str {
        "ws-1"
    }

    fn valid_blob() -> String {
        // A canonical lowercase v4 UUID blob name (variant nibble `a` = RFC 4122).
        "blob_550e8400-e29b-41d4-a716-44665544000a.vblob".to_owned()
    }

    #[test]
    fn accepts_canonical_address() -> Result<()> {
        let addr = BlobAddress::parse(valid_workspace(), &valid_blob())?;
        assert_eq!(addr.workspace_id().as_str(), "ws-1");
        assert_eq!(
            addr.blob_id().as_str(),
            "blob_550e8400-e29b-41d4-a716-44665544000a.vblob"
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_workspace_ids() {
        let bad: &[&str] = &[
            "",
            "has space",
            "nul\u{0}byte",
            "control\u{1}char",
            "path/sep",
            "path\\sep",
            "..",
            ".",
            "zero\u{200b}width",
            &"a".repeat(129),
        ];
        for raw in bad {
            assert!(
                BlobAddress::parse(raw, &valid_blob()).is_err(),
                "accepted invalid workspace id {raw:?}"
            );
        }
    }

    #[test]
    fn rejects_bad_blob_names() {
        let mut bad: Vec<String> = vec![
            String::new(),
            "blob_550E8400-e29b-41d4-a716-446655440000.vblob".to_owned(), // uppercase hex
            "blob_550e8400-e29b-11d4-a716-446655440000.vblob".to_owned(), // non-v4 UUID
            "blob_550e8400-e29b-41d4-0716-44665544000a.vblob".to_owned(), // non-RFC4122 variant
            "blob_550e8400e29b41d4a716446655440000.vblob".to_owned(),     // missing hyphens
            "blob_550e8400-e29b-41d4-a716-44665544000.vblob".to_owned(),  // short UUID
            format!(
                "blob_{}\\nested.vblob",
                "550e8400-e29b-41d4-a716-44665544000a"
            ),
            format!(
                "blob_{}/nested.vblob",
                "550e8400-e29b-41d4-a716-44665544000a"
            ),
            "blob_550e8400-e29b-41d4-a716-44665544000a.vblob\u{0}".to_owned(),
            "blob_550e8400-e29b-41d4-a716-44665544000a.vblob\u{1}".to_owned(),
            "BLOB_550e8400-e29b-41d4-a716-44665544000a.vblob".to_owned(),
            "blob_550e8400-e29b-41d4-a716-44665544000a".to_owned(), // missing suffix
            "..".to_owned(),
        ];
        bad.push("blob_550e8400-e29b-41d4-a716-44665544000a.vblob.vblob".to_owned());
        for raw in bad {
            assert!(
                BlobAddress::parse(valid_workspace(), &raw).is_err(),
                "accepted invalid blob name {raw:?}"
            );
        }
    }

    #[test]
    fn from_str_round_trip_and_rejection() -> Result<()> {
        let raw = format!("{}/{}", valid_workspace(), valid_blob());
        let parsed: BlobAddress = raw.parse()?;
        assert_eq!(parsed.blob_id().as_str(), valid_blob());

        assert!("no-separator".parse::<BlobAddress>().is_err());
        match "no-separator".parse::<BlobAddress>() {
            Err(StorageError::InvalidBlobName(_)) => {}
            Err(other) => {
                let rendered = format!("{other:?}");
                return Err(StorageError::Io(std::io::Error::other(rendered)));
            }
            Ok(_) => {
                return Err(StorageError::Io(std::io::Error::other(
                    "unexpectedly parsed",
                )))
            }
        }
        assert!("ws-1/blob_550E8400-e29b-41d4-a716-446655440000.vblob.vblob"
            .parse::<BlobAddress>()
            .is_err());
        Ok(())
    }

    #[test]
    fn error_display_never_leaks_raw_values() {
        let err = match BlobAddress::parse("ws-1", "SECRET-plaintext-name") {
            Ok(_) => unreachable!("parser must reject the invalid blob name"),
            Err(e) => e,
        };
        let rendered = format!("{err}");
        assert!(!rendered.contains("SECRET"));
        assert!(matches!(err, StorageError::InvalidBlobName(_)));
    }
}
