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

use subtle::ConstantTimeEq;
use veil_crypto::signing::{
    BlobFreshnessCommitment, DeviceRosterStatement, SignedStatement, WkekEpochCommitment,
    WorkspaceAuthorityStatement,
};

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

/// Decode a canonical signed `WorkspaceAuthorityStatement` WITHOUT verifying its
/// signature (framing/structure only) to read its `authority_seq`.
///
/// This is used solely to inspect the monotonic governance sequence of an
/// ALREADY-verified statement; callers must never persist bytes accepted by
/// this helper without strict signature verification.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, or non-canonical statements.
pub fn decode_authority_seq(raw: &[u8]) -> Result<u64, ServerError> {
    let signed: SignedStatement<WorkspaceAuthorityStatement> =
        SignedStatement::decode(raw).map_err(|_| verification_failed())?;
    Ok(signed.statement.authority_seq)
}

/// Decode a canonical signed `WkekEpochCommitment` WITHOUT verifying its
/// signature (framing/structure only) to read its `wk_version`.
///
/// This is used solely to order/index ALREADY-verified commitments; callers
/// must never persist bytes accepted by this helper without strict signature
/// verification.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, or non-canonical commitments.
pub fn decode_wkek_epoch_version(raw: &[u8]) -> Result<u64, ServerError> {
    let signed: SignedStatement<WkekEpochCommitment> =
        SignedStatement::decode(raw).map_err(|_| verification_failed())?;
    Ok(signed.statement.wk_version)
}

/// Verify a canonical `WkekEpochCommitment` against the expected signer public
/// key using strict Ed25519 verification, mirroring
/// [`verify_workspace_authority_statement`].
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, malleable, wrong-key, or non-canonical commitments.
pub fn verify_wkek_epoch_commitment(
    raw: &[u8],
    expected_signer_pk: &[u8; 32],
) -> Result<WkekEpochCommitment, ServerError> {
    let signed: SignedStatement<WkekEpochCommitment> =
        SignedStatement::decode(raw).map_err(|_| verification_failed())?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(expected_signer_pk)
        .map_err(|_| verification_failed())?;
    signed
        .verify(&verifying_key)
        .map_err(|_| verification_failed())?;
    Ok(signed.statement)
}

/// Verify a canonical `BlobFreshnessCommitment` against the expected signer
/// public key using strict Ed25519 verification, mirroring
/// [`verify_workspace_authority_statement`].
///
/// The commitment is decoded through `veil_crypto::signing::SignedStatement`
/// (canonical, length-exact, zero trailing bytes, rejects unexpected
/// `pq_signature`) and the signature is checked with
/// `ed25519_dalek::VerifyingKey::verify_strict`.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, malleable, wrong-key, or non-canonical commitments.
pub fn verify_blob_freshness_commitment(
    raw: &[u8],
    expected_signer_pk: &[u8; 32],
) -> Result<BlobFreshnessCommitment, ServerError> {
    let signed: SignedStatement<BlobFreshnessCommitment> =
        SignedStatement::decode(raw).map_err(|_| verification_failed())?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(expected_signer_pk)
        .map_err(|_| verification_failed())?;
    signed
        .verify(&verifying_key)
        .map_err(|_| verification_failed())?;
    Ok(signed.statement)
}

/// Verify a canonical `DeviceRosterStatement` against a pinned user identity
/// root public key (`RSK_u`) using strict Ed25519 verification, mirroring
/// [`verify_workspace_authority_statement`].
///
/// The statement is decoded through `veil_crypto::signing::SignedStatement`
/// (canonical, length-exact, zero trailing bytes, rejects unexpected
/// `pq_signature`) and the signature is checked with
/// `ed25519_dalek::VerifyingKey::verify_strict`. This helper re-implements zero
/// decoders.
///
/// Callers MUST invoke this strictly BEFORE acquiring any `RwLock` write guard
/// or beginning any SQLx transaction, so a forged, truncated, trailing-byte,
/// malleable, wrong-key, or unexpected `pq_signature` statement never mutates
/// store state.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed, truncated,
/// trailing-byte, malleable, wrong-key, or non-canonical statements.
pub fn verify_device_roster_statement(
    raw: &[u8],
    expected_root_pk: &[u8; 32],
) -> Result<DeviceRosterStatement, ServerError> {
    let signed: SignedStatement<DeviceRosterStatement> =
        SignedStatement::decode(raw).map_err(|_| verification_failed())?;
    let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(expected_root_pk)
        .map_err(|_| verification_failed())?;
    signed
        .verify(&verifying_key)
        .map_err(|_| verification_failed())?;
    Ok(signed.statement)
}

/// Compute the RFC 6238 TOTP code (HMAC-SHA1, 6 digits) for a seed at a given
/// Unix time using the shared [`crate::types::TOTP_PERIOD_SECONDS`] step.
///
/// Returns the 6-digit code as ASCII decimal bytes (e.g. `b"042193"`).
#[must_use]
pub fn compute_totp_code(seed: &[u8], time_seconds: u64) -> [u8; 6] {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;

    let counter = time_seconds / crate::types::TOTP_PERIOD_SECONDS;
    let mut mac = match Hmac::<Sha1>::new_from_slice(seed) {
        Ok(mac) => mac,
        Err(_) => return [0u8; 6],
    };
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    // RFC 4226 §5.3 dynamic truncation.
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let code = binary % 1_000_000;

    // Render exactly 6 ASCII decimal digits, least-significant first.
    let mut out = [b'0'; 6];
    let mut remaining = code;
    for slot in out.iter_mut().rev() {
        *slot = b'0' + (remaining % 10) as u8;
        remaining /= 10;
    }
    out
}

/// Verify a client-supplied 6-digit TOTP code against a seed, accepting the
/// current RFC 6238 window plus ±[`crate::types::TOTP_WINDOW_DRIFT`] steps.
///
/// The candidate must be exactly 6 ASCII digits (leading zeros included);
/// comparison against every accepted window code is constant-time via
/// [`subtle::ConstantTimeEq`], so malleable, non-numeric, over/under-length,
/// and out-of-window inputs all fail closed with the identical error.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] when the code does not match any
/// accepted window or violates the strict 6-ASCII-digit format.
pub fn verify_totp_code(seed: &[u8], code: &str, time_seconds: u64) -> Result<(), ServerError> {
    verify_totp_code_matched_step(seed, code, time_seconds).map(|_| ())
}

/// Verify a client-supplied 6-digit TOTP code and return the highest matched
/// RFC 6238 counter step, accepting the current window plus ±[`crate::types::TOTP_WINDOW_DRIFT`]
/// steps.
///
/// Identical format gate and constant-time comparison to [`verify_totp_code`],
/// but the matched window counter is recorded so callers can persist it as the
/// replay floor. Recording the wall-clock step (`time_seconds / period`) instead
/// would let a +1 drift-window code accepted at `t=59` be replayed at `t=60`,
/// because the floor would sit one step behind the code's real counter.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] when the code does not match any
/// accepted window or violates the strict 6-ASCII-digit format.
pub fn verify_totp_code_matched_step(
    seed: &[u8],
    code: &str,
    time_seconds: u64,
) -> Result<u64, ServerError> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(verification_failed());
    }
    let candidate = code.as_bytes();
    let counter = time_seconds / crate::types::TOTP_PERIOD_SECONDS;
    let mut matched_step: Option<u64> = None;
    for drift in -crate::types::TOTP_WINDOW_DRIFT..=crate::types::TOTP_WINDOW_DRIFT {
        // Saturating so the earliest accepted window never panics on wrap.
        let window = counter.saturating_add_signed(drift);
        let expected = compute_totp_code(seed, window * crate::types::TOTP_PERIOD_SECONDS);
        if candidate.ct_eq(&expected).into() {
            // Highest matched window wins, so the replay floor never trails the
            // code's real counter step.
            matched_step = Some(match matched_step {
                Some(prev) if prev >= window => prev,
                _ => window,
            });
        }
    }
    matched_step.ok_or_else(verification_failed)
}

/// Verify a DPoP proof signature with strict Ed25519 verification.
///
/// Delegates to `ed25519_dalek::VerifyingKey::verify_strict`, which rejects
/// malleable signatures (non-canonical `S` scalars) that plain `verify` would
/// accept. Callers MUST invoke this strictly BEFORE inserting the proof nonce
/// into the [`crate::store::DpopNonceStore`] (03 §2.4 critical order): a
/// failed proof must never consume or shadow a nonce.
///
/// # Errors
///
/// Returns [`ErrorCode::VerificationFailed`] for malformed keys, invalid
/// signatures, or malleable (high-`S`) signatures.
pub fn verify_dpop_proof_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), ServerError> {
    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(public_key).map_err(|_| verification_failed())?;
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| verification_failed())
}

#[cfg(test)]
mod tests {
    use super::verify_workspace_authority_statement;
    use crate::error::{ErrorCode, ServerError};
    use veil_core::WorkspaceId;
    use veil_crypto::signing::{
        CanonicalStatement, DeviceRosterStatement, SignedStatement, WorkspaceAuthorityStatement,
        WorkspaceMember, WorkspaceRole,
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
        let raw = signed_bytes(&signing_key)?;
        // Decode first, flip `ed25519_signature[0]`, re-encode (wire format
        // appends a trailing 1-byte `pq_flag` after the 64-byte signature).
        let mut signed: SignedStatement<WorkspaceAuthorityStatement> =
            SignedStatement::decode(&raw).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        signed.signature.ed25519_signature[0] ^= 0x01;
        let forged = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // Framing must still decode cleanly so we prove `verify_strict` rejected it.
        let _: SignedStatement<WorkspaceAuthorityStatement> =
            SignedStatement::decode(&forged).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let pk = signing_key.verifying_key().to_bytes();
        let err = verify_workspace_authority_statement(&forged, &pk)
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
        // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
        const ORDER_L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xef, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let signing_key = test_signing_key();
        let raw = signed_bytes(&signing_key)?;
        // Decode first so we mutate `ed25519_signature[32..64]` (the S scalar)
        // without hitting the trailing 1-byte `pq_flag`.
        let mut signed: SignedStatement<WorkspaceAuthorityStatement> =
            SignedStatement::decode(&raw).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let mut s_malleable = [0u8; 32];
        let mut carry = 0u16;
        for (i, out) in s_malleable.iter_mut().enumerate() {
            let sum = u16::from(signed.signature.ed25519_signature[32 + i])
                + u16::from(ORDER_L[i])
                + carry;
            *out = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
        let malleable = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // Framing must still decode cleanly so we prove `verify_strict` rejected it.
        let _: SignedStatement<WorkspaceAuthorityStatement> =
            SignedStatement::decode(&malleable)
                .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let pk = signing_key.verifying_key().to_bytes();
        let err = verify_workspace_authority_statement(&malleable, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_unexpected_pq_signature_slot() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_bytes(&signing_key)?;
        // `SignedStatement::encode` ends with a 1-byte `pq_flag` (`0` = None).
        // Replace it with `1` + length-prefixed PQ payload to simulate a
        // `pq_signature.is_some()` envelope under `SignatureAlgorithm::Ed25519`.
        let mut with_pq = raw[..raw.len() - 1].to_vec();
        with_pq.push(1u8);
        with_pq.extend_from_slice(&4u32.to_be_bytes());
        with_pq.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let pk = signing_key.verifying_key().to_bytes();
        let err = verify_workspace_authority_statement(&with_pq, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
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

    // ---- BlobFreshnessCommitment matrix (mirrors the above) ---------------

    fn test_freshness_commitment(
    ) -> Result<veil_crypto::signing::BlobFreshnessCommitment, ServerError> {
        use veil_core::{DeviceId, ResourceId, UserId};
        use veil_crypto::blob_stream::OpaqueBlobName;
        use veil_crypto::signing::BlobFreshnessCommitment;
        Ok(BlobFreshnessCommitment {
            workspace_id: test_workspace_id()?,
            resource_id: ResourceId::new("res-verify-0001")
                .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
            revision: 1,
            key_version: 3,
            opaque_blob_id: OpaqueBlobName::random()
                .map_err(|_| ServerError::new(ErrorCode::Internal))?,
            blob_sha256: [0xcc; 32],
            prev_blob_sha256: [0x00; 32],
            authority_seq: 2,
            signer_user_id: UserId::new("user-owner-1")
                .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
            signer_root_generation: 1,
            signer_roster_seq: 4,
            signer_device_id: DeviceId::new("dev-verify-0001")
                .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
        })
    }

    fn signed_freshness_bytes(
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<Vec<u8>, ServerError> {
        use veil_crypto::signing::SignedStatement;
        let signed = SignedStatement::sign(signing_key, test_freshness_commitment()?)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))
    }

    #[test]
    fn accepts_canonical_strictly_signed_freshness_commitment() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_freshness_bytes(&signing_key)?;
        let pk = signing_key.verifying_key().to_bytes();
        let commitment = super::verify_blob_freshness_commitment(&raw, &pk)?;
        assert_eq!(commitment.workspace_id, test_workspace_id()?);
        assert_eq!(commitment.revision, 1);
        assert_eq!(commitment.key_version, 3);
        assert_eq!(commitment.prev_blob_sha256, [0x00; 32]);
        Ok(())
    }

    #[test]
    fn rejects_forged_freshness_signature_bytes() -> Result<(), ServerError> {
        use veil_crypto::signing::{BlobFreshnessCommitment, SignedStatement};
        let signing_key = test_signing_key();
        let raw = signed_freshness_bytes(&signing_key)?;
        let mut signed: SignedStatement<BlobFreshnessCommitment> =
            SignedStatement::decode(&raw).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        signed.signature.ed25519_signature[0] ^= 0x01;
        let forged = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // Framing must still decode cleanly so we prove `verify_strict` rejected it.
        let _: SignedStatement<BlobFreshnessCommitment> =
            SignedStatement::decode(&forged).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_blob_freshness_commitment(&forged, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_truncated_freshness_commitment() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_freshness_bytes(&signing_key)?;
        let truncated = &raw[..raw.len() - 1];
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_blob_freshness_commitment(truncated, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_freshness_commitment() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let mut raw = signed_freshness_bytes(&signing_key)?;
        raw.push(0x00);
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_blob_freshness_commitment(&raw, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_malleable_high_s_freshness_signature() -> Result<(), ServerError> {
        use veil_crypto::signing::{BlobFreshnessCommitment, SignedStatement};
        // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
        const ORDER_L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xef, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let signing_key = test_signing_key();
        let raw = signed_freshness_bytes(&signing_key)?;
        let mut signed: SignedStatement<BlobFreshnessCommitment> =
            SignedStatement::decode(&raw).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let mut s_malleable = [0u8; 32];
        let mut carry = 0u16;
        for (i, out) in s_malleable.iter_mut().enumerate() {
            let sum = u16::from(signed.signature.ed25519_signature[32 + i])
                + u16::from(ORDER_L[i])
                + carry;
            *out = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
        let malleable = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let _: SignedStatement<BlobFreshnessCommitment> = SignedStatement::decode(&malleable)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_blob_freshness_commitment(&malleable, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_wrong_signer_key_freshness_commitment() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let raw = signed_freshness_bytes(&signing_key)?;
        let err =
            super::verify_blob_freshness_commitment(&raw, &other_key.verifying_key().to_bytes())
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_unexpected_pq_signature_slot_freshness_commitment() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_freshness_bytes(&signing_key)?;
        // `SignedStatement::encode` ends with a 1-byte `pq_flag` (`0` = None).
        // Replace it with `1` + length-prefixed PQ payload.
        let mut with_pq = raw[..raw.len() - 1].to_vec();
        with_pq.push(1u8);
        with_pq.extend_from_slice(&4u32.to_be_bytes());
        with_pq.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_blob_freshness_commitment(&with_pq, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_empty_and_malformed_freshness_input() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let pk = signing_key.verifying_key().to_bytes();
        for raw in [vec![], vec![0u8], vec![0xff; 8]] {
            let err = super::verify_blob_freshness_commitment(&raw, &pk)
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
            assert_eq!(err.code(), ErrorCode::VerificationFailed);
        }
        Ok(())
    }

    #[test]
    fn verify_key_rejects_invalid_public_key_bytes_freshness_commitment() -> Result<(), ServerError>
    {
        let signing_key = test_signing_key();
        let raw = signed_freshness_bytes(&signing_key)?;
        let bad_pk = [0u8; 32];
        let err = super::verify_blob_freshness_commitment(&raw, &bad_pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn freshness_canonical_transcript_round_trips_through_shared_decoder() -> Result<(), ServerError>
    {
        use veil_crypto::signing::{BlobFreshnessCommitment, CanonicalStatement};
        let commitment = test_freshness_commitment()?;
        let transcript = commitment
            .encode_canonical_transcript()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let decoded = BlobFreshnessCommitment::decode_canonical_transcript(&transcript)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(decoded.workspace_id, commitment.workspace_id);
        assert_eq!(decoded.resource_id, commitment.resource_id);
        assert_eq!(decoded.revision, commitment.revision);
        assert_eq!(decoded.opaque_blob_id, commitment.opaque_blob_id);
        Ok(())
    }

    // ---- DeviceRosterStatement matrix (mirrors the above) -----------------

    fn test_roster() -> Result<veil_crypto::signing::DeviceRosterStatement, ServerError> {
        use veil_core::{DeviceId, UserId};
        use veil_crypto::signing::{DeviceRecord, DeviceRosterStatement, DeviceStatus};
        Ok(DeviceRosterStatement {
            user_id: UserId::new("user-verify-0001")
                .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
            root_generation: 1,
            roster_seq: 4,
            devices: vec![DeviceRecord {
                device_id: DeviceId::new("dev-verify-0001")
                    .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
                x25519_pk: [0x11; 32],
                ml_kem_ek: [0x22; 1184],
                ed25519_dpk: [0x33; 32],
                status: DeviceStatus::Active,
            }],
        })
    }

    fn signed_roster_bytes(
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<Vec<u8>, ServerError> {
        let signed = SignedStatement::sign(signing_key, test_roster()?)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))
    }

    #[test]
    fn accepts_canonical_strictly_signed_roster_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_roster_bytes(&signing_key)?;
        let pk = signing_key.verifying_key().to_bytes();
        let roster = super::verify_device_roster_statement(&raw, &pk)?;
        assert_eq!(roster.user_id, test_roster()?.user_id);
        assert_eq!(roster.root_generation, 1);
        assert_eq!(roster.roster_seq, 4);
        assert_eq!(roster.devices.len(), 1);
        Ok(())
    }

    #[test]
    fn rejects_forged_roster_signature_bytes() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_roster_bytes(&signing_key)?;
        let mut signed: SignedStatement<DeviceRosterStatement> =
            SignedStatement::decode(&raw).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        signed.signature.ed25519_signature[0] ^= 0x01;
        let forged = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // Framing must still decode cleanly so we prove `verify_strict` rejected it.
        let _: SignedStatement<DeviceRosterStatement> =
            SignedStatement::decode(&forged).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_device_roster_statement(&forged, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_truncated_roster_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_roster_bytes(&signing_key)?;
        let truncated = &raw[..raw.len() - 1];
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_device_roster_statement(truncated, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_trailing_bytes_roster_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let mut raw = signed_roster_bytes(&signing_key)?;
        raw.push(0x00);
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_device_roster_statement(&raw, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_malleable_high_s_roster_signature() -> Result<(), ServerError> {
        // Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493.
        const ORDER_L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xef, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let signing_key = test_signing_key();
        let raw = signed_roster_bytes(&signing_key)?;
        let mut signed: SignedStatement<DeviceRosterStatement> =
            SignedStatement::decode(&raw).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let mut s_malleable = [0u8; 32];
        let mut carry = 0u16;
        for (i, out) in s_malleable.iter_mut().enumerate() {
            let sum = u16::from(signed.signature.ed25519_signature[32 + i])
                + u16::from(ORDER_L[i])
                + carry;
            *out = sum as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0);
        signed.signature.ed25519_signature[32..64].copy_from_slice(&s_malleable);
        let malleable = signed
            .encode()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // Framing must still decode cleanly so we prove `verify_strict` rejected it.
        let _: SignedStatement<DeviceRosterStatement> = SignedStatement::decode(&malleable)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_device_roster_statement(&malleable, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_wrong_signer_key_roster_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let raw = signed_roster_bytes(&signing_key)?;
        let err =
            super::verify_device_roster_statement(&raw, &other_key.verifying_key().to_bytes())
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_unexpected_pq_signature_slot_roster_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_roster_bytes(&signing_key)?;
        // `SignedStatement::encode` ends with a 1-byte `pq_flag` (`0` = None).
        // Replace it with `1` + length-prefixed PQ payload.
        let mut with_pq = raw[..raw.len() - 1].to_vec();
        with_pq.push(1u8);
        with_pq.extend_from_slice(&4u32.to_be_bytes());
        with_pq.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let pk = signing_key.verifying_key().to_bytes();
        let err = super::verify_device_roster_statement(&with_pq, &pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn rejects_empty_and_malformed_roster_input() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let pk = signing_key.verifying_key().to_bytes();
        for raw in [vec![], vec![0u8], vec![0xff; 8]] {
            let err = super::verify_device_roster_statement(&raw, &pk)
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
            assert_eq!(err.code(), ErrorCode::VerificationFailed);
        }
        Ok(())
    }

    #[test]
    fn verify_key_rejects_invalid_public_key_bytes_roster_statement() -> Result<(), ServerError> {
        let signing_key = test_signing_key();
        let raw = signed_roster_bytes(&signing_key)?;
        let bad_pk = [0u8; 32];
        let err = super::verify_device_roster_statement(&raw, &bad_pk)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn roster_canonical_transcript_round_trips_through_shared_decoder() -> Result<(), ServerError> {
        use veil_crypto::signing::CanonicalStatement;
        let roster = test_roster()?;
        let transcript = roster
            .encode_canonical_transcript()
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let decoded = DeviceRosterStatement::decode_canonical_transcript(&transcript)
            .map_err(|_| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(decoded.user_id, roster.user_id);
        assert_eq!(decoded.root_generation, roster.root_generation);
        assert_eq!(decoded.roster_seq, roster.roster_seq);
        assert_eq!(decoded.devices.len(), roster.devices.len());
        Ok(())
    }

    // ---- RFC 6238 TOTP verifiers -----------------------------------------

    /// RFC 6238 Appendix B test vector for SHA-1: seed "12345678901234567890"
    /// at T = 59 yields code 287082 (independently cross-verified against a
    /// reference HMAC-SHA1 implementation; 942870 is not the SHA-1 value).
    #[test]
    fn totp_matches_rfc6238_sha1_test_vector() -> Result<(), ServerError> {
        let seed = b"12345678901234567890";
        let code = super::compute_totp_code(seed, 59);
        assert_eq!(&code, b"287082");
        assert!(super::verify_totp_code(seed, "287082", 59).is_ok());
        Ok(())
    }

    #[test]
    fn totp_accepts_window_drift_and_rejects_out_of_window() -> Result<(), ServerError> {
        let seed = [0xabu8; 16];
        let t = 1_700_000_000u64;
        let code = super::compute_totp_code(&seed, t);
        let code_str =
            std::str::from_utf8(&code).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        // Current window and both ±1 drift windows accept.
        assert!(super::verify_totp_code(&seed, code_str, t).is_ok());
        assert!(super::verify_totp_code(&seed, code_str, t + 29).is_ok());
        // Two full periods away is outside the ±1 window.
        let err =
            super::verify_totp_code(&seed, code_str, t + 2 * crate::types::TOTP_PERIOD_SECONDS)
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    #[test]
    fn totp_rejects_malleable_and_malformed_codes() -> Result<(), ServerError> {
        let seed = [0x01u8; 32];
        let t = 1_700_000_000u64;
        let code = super::compute_totp_code(&seed, t);
        let code_str =
            std::str::from_utf8(&code).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        for bad in [
            "",
            "12345",
            "1234567",
            "abcdef",
            "12 456",
            "-12345",
            "１２３４５６", // fullwidth digits
            &format!(" {code_str}"),
        ] {
            let err = super::verify_totp_code(&seed, bad, t)
                .err()
                .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
            assert_eq!(err.code(), ErrorCode::VerificationFailed);
        }
        // One digit flipped is rejected.
        let mut flipped = code_str.as_bytes().to_vec();
        flipped[0] = if flipped[0] == b'0' { b'1' } else { b'0' };
        let flipped =
            std::str::from_utf8(&flipped).map_err(|_| ServerError::new(ErrorCode::Internal))?;
        let err = super::verify_totp_code(&seed, flipped, t)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }

    // ---- Strict Ed25519 DPoP proof verifier ---------------------------------

    #[test]
    fn dpop_proof_strict_accepts_valid_signature() -> Result<(), ServerError> {
        use ed25519_dalek::Signer as _;
        let signing_key = test_signing_key();
        let pk = signing_key.verifying_key().to_bytes();
        let message = b"dpop-proof-payload";
        let signature = signing_key
            .try_sign(message)
            .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;
        super::verify_dpop_proof_strict(&pk, message, &signature.to_bytes())?;
        Ok(())
    }

    #[test]
    fn dpop_proof_strict_rejects_forged_and_malleable_signatures() -> Result<(), ServerError> {
        use ed25519_dalek::Signer as _;
        let signing_key = test_signing_key();
        let pk = signing_key.verifying_key().to_bytes();
        let other_pk = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let message = b"dpop-proof-payload";
        let signature = signing_key
            .try_sign(message)
            .map_err(|_| ServerError::new(ErrorCode::VerificationFailed))?;

        // Wrong key.
        let err = super::verify_dpop_proof_strict(&other_pk, message, &signature.to_bytes())
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        // Tampered message.
        let err = super::verify_dpop_proof_strict(&pk, b"tampered", &signature.to_bytes())
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        // Flipped signature bit.
        let mut forged = signature.to_bytes();
        forged[0] ^= 0x01;
        let err = super::verify_dpop_proof_strict(&pk, message, &forged)
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);

        // Invalid verifying key bytes.
        let err = super::verify_dpop_proof_strict(&[0u8; 32], message, &signature.to_bytes())
            .err()
            .ok_or_else(|| ServerError::new(ErrorCode::Internal))?;
        assert_eq!(err.code(), ErrorCode::VerificationFailed);
        Ok(())
    }
}
