//! Shared canonical-statement verification for KeyVault statements.
//!
//! Every backend (`InMemoryKeyVaultStore` and `PostgresKeyVaultStore`) MUST
//! route `WorkspaceAuthorityStatement` bytes through this single helper so
//! forged, truncated, trailing-byte, malleable, wrong-key, or unexpected
//! `pq_signature` statements fail closed identically on both backends.
//!
//! This module re-implements zero decoders: canonical decoding and strict
//! Ed25519 verification are delegated to `veil_crypto::signing` (which uses
//! `ed25519_dalek::VerifyingKey::verify_strict` internally).

use veil_crypto::signing::{SignedStatement, WorkspaceAuthorityStatement};

use crate::error::{ErrorCode, ServerError};

/// Verification failure helper: never carries raw statement bytes, SQL text,
/// or credentials.
fn verification_failed() -> ServerError {
    ServerError::new(ErrorCode::VerificationFailed)
}

/// Verify a canonical `WorkspaceAuthorityStatement` against the expected
/// signer public key using strict Ed25519 verification.
///
/// The statement is decoded through `veil_crypto::signing::SignedStatement`
/// (canonical, length-exact, zero trailing bytes, rejects unexpected
/// `pq_signature`) and the signature is checked with
/// `ed25519_dalek::VerifyingKey::verify_strict`.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, malleable, wrong-key, or non-canonical statements.
pub fn verify_workspace_authority_statement(
    raw: &[u8],
    expected_signer_pk: &[u8; 32],
) -> Result<WorkspaceAuthorityStatement, ServerError> {
    let signed: SignedStatement<WorkspaceAuthorityStatement> =
        SignedStatement::decode(raw).map_err(|_| verification_failed())?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(expected_signer_pk)
        .map_err(|_| verification_failed())?;
    signed
        .verify(&verifying_key)
        .map_err(|_| verification_failed())?;
    Ok(signed.statement)
}

#[cfg(test)]
mod tests {
    use super::verify_workspace_authority_statement;
    use crate::error::{ErrorCode, ServerError};
    use veil_core::WorkspaceId;
    use veil_crypto::signing::{
        CanonicalStatement, SignedStatement, WorkspaceAuthorityStatement, WorkspaceMember,
        WorkspaceRole,
    };

    fn test_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn test_workspace_id() -> Result<WorkspaceId, ServerError> {
        WorkspaceId::new("ws-verify-0001").map_err(|_| ServerError::new(ErrorCode::InvalidInput))
    }

    fn test_statement() -> Result<WorkspaceAuthorityStatement, ServerError> {
        let owner = veil_core::UserId::new("user-owner-1")
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
        Ok(WorkspaceAuthorityStatement {
            workspace_id: test_workspace_id()?,
            authority_seq: 1,
            genesis_wk_version: 1,
            members: vec![WorkspaceMember {
                user_id: owner,
                role: WorkspaceRole::Owner,
            }],
        })
    }

    fn signed_bytes(signing_key: &ed25519_dalek::SigningKey) -> Result<Vec<u8>, ServerError> {
        let signed = SignedStatement::sign(signing_key, test_statement()?)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))
    }

    #[test]
    fn accepts_canonical_strictly_signed_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_bytes(&signing_key)?;
        let pk = signing_key.verifying_key().to_bytes();
        let statement = verify_workspace_authority_statement(&raw, &pk)?;
        assert_eq!(statement.workspace_id, test_workspace_id()?);
        assert_eq!(statement.authority_seq, 1);
        Ok(())
    }

    #[test]
    fn rejects_truncated_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_bytes(&signing_key)?;
        let truncated = &raw[..raw.len() - 1];
        let pk = signing_key.verifying_key().to_bytes();
        let err = verify_workspace_authority_statement(truncated, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let mut raw = signed_bytes(&signing_key)?;
        raw.push(0x00);
        let pk = signing_key.verifying_key().to_bytes();
        let err = verify_workspace_authority_statement(&raw, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_wrong_signer_key() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let raw = signed_bytes(&signing_key)?;
        let err = verify_workspace_authority_statement(&raw, &other_key.verifying_key().to_bytes())
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_forged_signature_bytes() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let mut raw = signed_bytes(&signing_key)?;
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let pk = signing_key.verifying_key().to_bytes();
        let err = verify_workspace_authority_statement(&raw, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_empty_and_malformed_input() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let pk = signing_key.verifying_key().to_bytes();
        for raw in [vec![], vec![0u8], vec![0xff; 8]] {
            let err = verify_workspace_authority_statement(&raw, &pk)
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
            assert_eq!(err.code(), ErrorCode::VerificationFailed);
        }
        Ok(())
    }

    #[test]
    fn rejects_malleable_high_s_signature() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let signed = SignedStatement::sign(&signing_key, test_statement()?)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let mut raw = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // The Ed25519 signature occupies the final 64 bytes. Flip a high bit
        // in the S half (bytes 32..64): a malleable high-S signature must be
        // rejected by `verify_strict`.
        let sig_start = raw.len() - 64;
        raw[sig_start + 63] ^= 0x80;
        let pk = signing_key.verifying_key().to_bytes();
        let result = verify_workspace_authority_statement(&raw, &pk);
        assert!(result.is_err(), "malleable high-S signature was accepted");
        Ok(())
    }

    #[test]
    fn canonical_transcript_round_trips_through_shared_decoder() -> Result<(), ServerError> {
        let statement = test_statement()?;
        let transcript = statement
            .encode_canonical_transcript()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let decoded = WorkspaceAuthorityStatement::decode_canonical_transcript(&transcript)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(decoded.workspace_id, statement.workspace_id);
        assert_eq!(decoded.authority_seq, statement.authority_seq);
        Ok(())
    }

    #[test]
    fn verify_key_rejects_invalid_public_key_bytes() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_bytes(&signing_key)?;
        let bad_pk = [0u8; 32];
        let err = verify_workspace_authority_statement(&raw, &bad_pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }
}
