//! Typed error surface for `veil-crypto`.

use std::fmt;

use veil_core::InvalidIdError;

/// Result alias used throughout `veil-crypto`.
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Typed error category for every failure mode in `veil-crypto`.
///
/// Error variants deliberately carry NO plaintext, key material, or secret
/// bytes — only structural metadata (lengths, kinds, reason codes) safe to
/// surface in logs and UI copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Caller-supplied `(workspace_id, resource_id)` binding does not match the
    /// binding authenticated into the blob header or chunk AAD.
    BindingMismatch,
    /// A sealed blob's framing was malformed (bad version, truncation,
    /// oversized length prefix, unexpected trailing bytes, ...).
    MalformedBlob(&'static str),
    /// AEAD authentication failed (tampered ciphertext, tag, header, AAD, or
    /// nonce).
    AuthenticationFailed,
    /// A domain identifier failed validation.
    InvalidId(InvalidIdError),
    /// An opaque blob name failed canonical parsing.
    InvalidBlobName(&'static str),
    /// The system RNG failed to supply entropy.
    RngFailure,
    /// A caller-supplied parameter or encoded structure exceeded a hard cap.
    CapExceeded(&'static str),
    /// A document metadata field failed validation.
    InvalidMetadata(&'static str),
    /// An X25519 peer public key yielded a non-contributory (low-order) point.
    LowOrderPublicKey,
    /// An ML-KEM-768 encapsulation key failed FIPS 203 validation.
    InvalidEncapsulationKey,
    /// The envelope's embedded ML-KEM encapsulation key does not match the
    /// recipient's locally derived key.
    RecipientKeyMismatch,
    /// A legacy classical envelope was rejected under `UnwrapPolicy::HybridOnly`.
    DowngradeRejected,
    /// A wrapped-key envelope was malformed.
    MalformedEnvelope(&'static str),
    /// HKDF expansion failed.
    KeyDerivationFailed,
    /// A workspace manifest path or graph structure failed validation.
    InvalidManifest(&'static str),
    /// A canonical signed statement or signature envelope was malformed.
    MalformedStatement(&'static str),
    /// A signature algorithm is unsupported for verification.
    UnsupportedAlgorithm,
    /// An Ed25519 signature failed strict verification.
    InvalidSignature,
    /// A non-Ed25519 `pq_signature` payload was present with `Ed25519`.
    UnexpectedPqSignature,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindingMismatch => {
                f.write_str("blob binding mismatch: workspace/resource binding not honored")
            }
            Self::MalformedBlob(reason) => write!(f, "malformed sealed blob: {reason}"),
            Self::AuthenticationFailed => {
                f.write_str("AEAD authentication failed: data was tampered with")
            }
            Self::InvalidId(err) => write!(f, "{err}"),
            Self::InvalidBlobName(reason) => write!(f, "invalid opaque blob name: {reason}"),
            Self::RngFailure => f.write_str("system randomness unavailable"),
            Self::CapExceeded(cap) => write!(f, "protocol cap exceeded: {cap}"),
            Self::InvalidMetadata(reason) => write!(f, "invalid document metadata: {reason}"),
            Self::LowOrderPublicKey => {
                f.write_str("non-contributory (low-order) X25519 public key rejected")
            }
            Self::InvalidEncapsulationKey => f.write_str("invalid ML-KEM-768 encapsulation key"),
            Self::RecipientKeyMismatch => {
                f.write_str("envelope ML-KEM encapsulation key does not match recipient")
            }
            Self::DowngradeRejected => {
                f.write_str("classical key-wrap envelope rejected by HybridOnly policy")
            }
            Self::MalformedEnvelope(reason) => write!(f, "malformed key-wrap envelope: {reason}"),
            Self::KeyDerivationFailed => f.write_str("HKDF key derivation failed"),
            Self::InvalidManifest(reason) => write!(f, "invalid workspace manifest: {reason}"),
            Self::MalformedStatement(reason) => write!(f, "malformed signed statement: {reason}"),
            Self::UnsupportedAlgorithm => f.write_str("unsupported signature algorithm"),
            Self::InvalidSignature => f.write_str("signature failed strict verification"),
            Self::UnexpectedPqSignature => {
                f.write_str("pq_signature slot must be empty when signature_algorithm is Ed25519")
            }
        }
    }
}

impl std::error::Error for CryptoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidId(err) => Some(err),
            _ => None,
        }
    }
}

impl From<InvalidIdError> for CryptoError {
    fn from(err: InvalidIdError) -> Self {
        Self::InvalidId(err)
    }
}
