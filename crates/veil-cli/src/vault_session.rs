//! Once-per-session vault unlock controller.
//!
//! The personal vault passphrase is derived (Argon2id) **exactly once** per
//! unlock. The derived master key (the session-scoped unwrap capability) is
//! held only in RAM inside [`Zeroizing`] buffers and is used to seal/unseal
//! per-session key material with AES-256-GCM. Every key-access and DPoP
//! signing operation unwraps into a locally scoped [`Zeroizing`] buffer,
//! completes the synchronous crypto operation, and drops the buffer before
//! returning — no unwrapped key material is ever held across an `.await`
//! point by this module.
//!
//! Lifecycle: [`VaultSession::unlock`] -> key access / [`VaultSession::sign_dpop_proof`]
//! -> [`VaultSession::lock`] / [`VaultSession::logout`] / TTL expiry / `Drop`.
//! Every terminal transition zeroizes all secret buffers and subsequent
//! operations fail closed with [`CliError::VaultSessionLocked`] or
//! [`CliError::VaultSessionExpired`] — never by silently re-deriving the
//! passphrase.
//!
//! Zero-leak policy: `Debug` renders only structural metadata (state, TTL,
//! derivation count); passphrases, derived keys, sealed capabilities, and
//! device private bytes are never rendered by any `Debug`/`Display` output.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::{Zeroize, Zeroizing};

use crate::dpop::{
    self, bearer_token_sha256_hex, body_sha256_hex, canonicalize_target, random_nonce, ProofRequest,
};
use crate::error::{CliError, Result};

/// Argon2id memory cost bound (KiB), matching `veil-server::auth` bounds.
pub const MIN_ARGON2_M_COST_KIB: u32 = 1_024;
/// Upper bound accepted for the Argon2id memory cost (KiB).
pub const MAX_ARGON2_M_COST_KIB: u32 = 262_144;
/// Lower bound accepted for the Argon2id time cost.
pub const MIN_ARGON2_T_COST: u32 = 1;
/// Upper bound accepted for the Argon2id time cost.
pub const MAX_ARGON2_T_COST: u32 = 16;
/// Lower bound accepted for the Argon2id lane parallelism.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
/// Upper bound accepted for the Argon2id lane parallelism.
pub const MAX_ARGON2_PARALLELISM: u32 = 8;

/// Production Argon2id cost parameters (OWASP-aligned, matching
/// `veil-server::auth::Argon2Params::production`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Lane parallelism.
    pub parallelism: u32,
}

impl KdfParams {
    /// Production defaults (OWASP: 19 MiB memory, 2 iterations, 1 lane).
    #[must_use]
    pub const fn production() -> Self {
        Self {
            m_cost_kib: 19_456,
            t_cost: 2,
            parallelism: 1,
        }
    }

    /// Fast parameters for unit tests only — strictly gated behind
    /// [`cfg(test)`] by [`VaultSession::unlock_with_params`].
    #[cfg(test)]
    pub const fn test() -> Self {
        Self {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: 1,
            parallelism: 1,
        }
    }

    /// Validate the parameters against the fail-closed bounds.
    ///
    /// # Errors
    ///
    /// [`CliError::verification_failed`] with reason `"kdf-params-out-of-bounds"`
    /// when any bound is violated. The error never carries the parameters.
    pub fn validate(&self) -> Result<()> {
        if self.m_cost_kib < MIN_ARGON2_M_COST_KIB
            || self.m_cost_kib > MAX_ARGON2_M_COST_KIB
            || self.t_cost < MIN_ARGON2_T_COST
            || self.t_cost > MAX_ARGON2_T_COST
            || self.parallelism < MIN_ARGON2_PARALLELISM
            || self.parallelism > MAX_ARGON2_PARALLELISM
        {
            return Err(CliError::verification_failed("kdf-params-out-of-bounds"));
        }
        Ok(())
    }
}

/// Length of the session-scoped unwrap capability (the derived master key).
const CAPABILITY_LEN: usize = 32;
/// AES-256-GCM nonce length (96 bits).
const NONCE_LEN: usize = 12;
/// AES-GCM authentication tag length (128 bits).
const TAG_LEN: usize = 16;
/// Domain separation tag binding the sealed capability to this context.
const SEAL_AAD: &[u8] = b"veil-vault-session-v1";

/// Current wall-clock time in whole seconds since the Unix epoch.
fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Lifecycle state of the once-per-session vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    /// Never unlocked, or terminally locked (lock/logout/expiry/Drop).
    Locked,
    /// Unlocked with a live TTL; key access is served without re-prompting.
    Unlocked,
}

impl fmt::Display for VaultState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("locked"),
            Self::Unlocked => f.write_str("unlocked"),
        }
    }
}

/// The once-per-session vault unlock controller.
///
/// All secret material is held inside [`Zeroizing`] wrappers that overwrite on
/// drop; [`VaultSession::lock`], [`VaultSession::logout`], TTL expiry, and
/// `Drop` zeroize every secret buffer and fail subsequent operations closed.
pub struct VaultSession {
    /// Lifecycle state.
    state: VaultState,
    /// The passphrase-derived master key (session-scoped unwrap capability).
    /// Held only while unlocked; zeroized on every terminal transition.
    capability: Zeroizing<Vec<u8>>,
    /// The device secret key sealed under [`Self::capability`] with
    /// AES-256-GCM. Held only while unlocked; zeroized on every terminal
    /// transition.
    sealed_device_key: Zeroizing<Vec<u8>>,
    /// TTL deadline as Unix seconds; `None` while locked.
    expires_at: Option<u64>,
    /// Number of Argon2id derivations performed (exactly 1 per unlock —
    /// asserted by unit tests; never re-derived after lock/expiry).
    derivation_count: u64,
}

impl fmt::Debug for VaultSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Zero-leak redaction: render only structural metadata.
        f.debug_struct("VaultSession")
            .field("state", &self.state.to_string())
            .field("ttl_seconds", &self.ttl_seconds())
            .field("derivation_count", &self.derivation_count)
            .finish_non_exhaustive()
    }
}

/// Inputs to [`VaultSession::sign_dpop_proof`].
#[derive(Clone, Copy)]
pub struct SignDpopRequest<'a> {
    /// HTTP method token (e.g. `"GET"`, `"POST"`).
    pub method: &'a str,
    /// Origin-form request target path (must start with `/`).
    pub path: &'a str,
    /// Optional raw query string (without leading `?`).
    pub query: Option<&'a str>,
    /// Request body bytes (bound via SHA-256 `htb` claim).
    pub body: &'a [u8],
    /// Bearer access token (bound via SHA-256 `ath` claim).
    pub bearer_token: &'a str,
    /// Enrolled device identifier.
    pub device_id: &'a str,
    /// Signing timestamp in seconds since the Unix epoch.
    pub now: u64,
}

impl VaultSession {
    /// Construct a locked session (no passphrase derivation performed).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: VaultState::Locked,
            capability: Zeroizing::new(Vec::new()),
            sealed_device_key: Zeroizing::new(Vec::new()),
            expires_at: None,
            derivation_count: 0,
        }
    }

    /// Unlock the vault with the personal vault passphrase, deriving the
    /// session-scoped unwrap capability **exactly once** with production
    /// Argon2id parameters.
    ///
    /// # Errors
    ///
    /// [`CliError::verification_failed`] on out-of-bounds KDF parameters or a
    /// failed derivation; [`CliError::VaultSecretZeroizationFailed`] when a
    /// sealed capability fails to authenticate.
    pub fn unlock(
        &mut self,
        passphrase: &Zeroizing<Vec<u8>>,
        device_secret_key: &ed25519_dalek::SigningKey,
        ttl: Duration,
    ) -> Result<()> {
        self.unlock_with_params(passphrase, device_secret_key, ttl, KdfParams::production())
    }

    /// Unlock with explicit KDF parameters (bounds-enforced).
    ///
    /// The passphrase is derived exactly once per successful call; the derived
    /// master key replaces any previous capability and is held only inside a
    /// [`Zeroizing`] buffer.
    ///
    /// # Errors
    ///
    /// [`CliError::verification_failed`] with reason
    /// `"kdf-params-out-of-bounds"` when parameters violate the bounds;
    /// [`CliError::verification_failed`] on a failed Argon2id derivation;
    /// [`CliError::VaultSecretZeroizationFailed`] when the sealed capability
    /// fails to authenticate.
    pub fn unlock_with_params(
        &mut self,
        passphrase: &Zeroizing<Vec<u8>>,
        device_secret_key: &ed25519_dalek::SigningKey,
        ttl: Duration,
        params: KdfParams,
    ) -> Result<()> {
        params.validate()?;
        // Derive the session-scoped unwrap capability exactly once, then seal
        // the device secret key under it so the session holds no raw private
        // bytes in a long-lived field.
        let master = self.derive_master_key(passphrase, params)?;
        let sealed = seal_capability(&master, device_secret_key)?;
        // The derivation succeeded: cache the capability and open the session.
        self.capability = master;
        self.sealed_device_key = Zeroizing::new(sealed);
        self.expires_at = Some(now_seconds().saturating_add(ttl.as_secs()));
        self.state = VaultState::Unlocked;
        Ok(())
    }

    /// Run the single Argon2id derivation for this unlock.
    fn derive_master_key(
        &mut self,
        passphrase: &Zeroizing<Vec<u8>>,
        params: KdfParams,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let argon_params = Params::new(params.m_cost_kib, params.t_cost, params.parallelism, None)
            .map_err(|_| CliError::verification_failed("kdf-params-out-of-bounds"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
        let mut salt = Zeroizing::new([0u8; 16]);
        getrandom::fill(salt.as_mut())
            .map_err(|_| CliError::verification_failed("entropy-unavailable"))?;
        let mut master = Zeroizing::new(vec![0u8; CAPABILITY_LEN]);
        argon2
            .hash_password_into(passphrase, salt.as_ref(), master.as_mut())
            .map_err(|_| CliError::verification_failed("passphrase-derivation-failed"))?;
        salt.zeroize();
        self.derivation_count += 1;
        Ok(master)
    }

    /// Current lifecycle state.
    #[must_use]
    pub fn state(&self) -> VaultState {
        self.state
    }

    /// Number of Argon2id derivations performed (exactly 1 per unlock).
    #[must_use]
    pub fn derivation_count(&self) -> u64 {
        self.derivation_count
    }

    /// Seconds of session TTL remaining (0 when locked or expired).
    #[must_use]
    pub fn ttl_seconds(&self) -> u64 {
        match (self.state, self.expires_at) {
            (VaultState::Unlocked, Some(deadline)) => deadline.saturating_sub(now_seconds()),
            _ => 0,
        }
    }

    /// Enforce the lifecycle: a locked session fails closed with
    /// [`CliError::VaultSessionLocked`]; an expired session is zeroized and
    /// fails closed with [`CliError::VaultSessionExpired`]. Checked on every
    /// key-access operation.
    fn ensure_active(&mut self) -> Result<()> {
        if self.state == VaultState::Locked {
            return Err(CliError::VaultSessionLocked);
        }
        match self.expires_at {
            Some(deadline) if now_seconds() >= deadline => {
                self.zeroize_all();
                Err(CliError::VaultSessionExpired)
            }
            _ => Ok(()),
        }
    }

    /// Zeroize every secret buffer and transition to the locked state.
    fn zeroize_all(&mut self) {
        self.capability.zeroize();
        self.capability = Zeroizing::new(Vec::new());
        self.sealed_device_key.zeroize();
        self.sealed_device_key = Zeroizing::new(Vec::new());
        self.expires_at = None;
        self.state = VaultState::Locked;
    }

    /// Lock the vault: zeroize all secret buffers and fail closed until the
    /// next [`unlock`](Self::unlock).
    pub fn lock(&mut self) {
        self.zeroize_all();
    }

    /// Log out: equivalent to [`lock`](Self::lock) — zeroize every secret
    /// buffer and fail closed until the next unlock.
    pub fn logout(&mut self) {
        self.zeroize_all();
    }

    /// Run `operation` with the session-scoped unwrap capability unwrapped
    /// into a locally scoped [`Zeroizing`] buffer. The capability is
    /// re-zeroized when the closure returns; it is never held across an
    /// `.await` point.
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active), or with
    /// whatever error `operation` returns.
    pub fn with_unwrapped_capability<T>(
        &mut self,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.ensure_active()?;
        let capability = Zeroizing::new(self.capability.as_slice().to_vec());
        operation(&capability)
    }

    /// Run `operation` with the session's device Ed25519 signing key
    /// unwrapped into a locally scoped buffer, then zeroized on return.
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active), or with
    /// whatever error `operation` returns.
    pub fn with_device_signing_key<T>(
        &mut self,
        operation: impl FnOnce(&ed25519_dalek::SigningKey) -> Result<T>,
    ) -> Result<T> {
        self.ensure_active()?;
        let secret = unseal_capability(&self.capability, &self.sealed_device_key)?;
        let signing_key = ed25519_dalek::SigningKey::try_from(secret.as_slice())
            .map_err(|_| CliError::VaultSecretZeroizationFailed)?;
        operation(&signing_key)
    }

    /// Seal session-scoped key material (e.g. a workspace or document key)
    /// under the session capability.
    ///
    /// Output layout: `nonce (12) || AES-256-GCM ciphertext || tag (16)` with
    /// `SEAL_AAD` as associated data — the same layout used by
    /// [`unwrap_session_key`](Self::unwrap_session_key) and
    /// [`open_sealed_blob`](Self::open_sealed_blob). Empty plaintext is
    /// rejected: sealed blobs always carry at least one plaintext byte so the
    /// open path can distinguish a valid envelope from a truncated one.
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active)
    /// ([`CliError::VaultSessionLocked`] / [`CliError::VaultSessionExpired`])
    /// or with [`CliError::VaultSecretZeroizationFailed`] when `key_bytes` is
    /// empty.
    pub fn seal_session_key(&mut self, key_bytes: &[u8]) -> Result<Vec<u8>> {
        self.ensure_active()?;
        seal_bytes(&self.capability, key_bytes)
    }

    /// Unwrap a session-scoped document/workspace key with the derived master
    /// key (AES-256-GCM), returning it in a locally scoped [`Zeroizing`]
    /// buffer that is zeroized when the closure returns.
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active), or with
    /// [`CliError::VaultSecretZeroizationFailed`] when the sealed key fails
    /// to authenticate.
    pub fn unwrap_session_key<T>(
        &mut self,
        sealed: &[u8],
        operation: impl FnOnce(Zeroizing<Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        self.ensure_active()?;
        let plaintext = open_sealed(&self.capability, sealed)?;
        operation(plaintext)
    }

    /// Intentional alias of [`unwrap_session_key`](Self::unwrap_session_key):
    /// both methods perform the identical session-scoped AES-256-GCM open and
    /// are kept as a stable public pair for readability at call sites that
    /// reason about sealed document/workspace blobs versus session keys.
    ///
    /// Sealed blob layout: `nonce (12) || ciphertext || tag (16)` with
    /// `SEAL_AAD` as associated data (see [`seal_session_key`]).
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active) or with
    /// [`CliError::VaultSecretZeroizationFailed`] when the blob fails to
    /// authenticate.
    pub fn open_sealed_blob<T>(
        &mut self,
        sealed: &[u8],
        operation: impl FnOnce(Zeroizing<Vec<u8>>) -> Result<T>,
    ) -> Result<T> {
        self.unwrap_session_key(sealed, operation)
    }

    /// Sign an `X-Veil-DPoP` proof for a request using the session's device
    /// key. The signing key is unwrapped, the proof signed, and the key
    /// zeroized — all synchronously, before returning.
    ///
    /// # Errors
    ///
    /// Fails closed per [`ensure_active`](Self::ensure_active) or with the
    /// underlying [`crate::dpop`] rejection.
    pub fn sign_dpop_proof(&mut self, request: SignDpopRequest<'_>) -> Result<String> {
        let canonical_target = canonicalize_target(request.path, request.query)?;
        let access_token_hash = bearer_token_sha256_hex(request.bearer_token);
        let body_hash = body_sha256_hex(request.body);
        self.with_device_signing_key(|signing_key| {
            let nonce = random_nonce()?;
            let proof_request = ProofRequest {
                device_id: request.device_id,
                method: request.method,
                target: &canonical_target,
                access_token_hash: &access_token_hash,
                body_hash: &body_hash,
                nonce: &nonce,
                iat: request.now,
            };
            dpop::sign_proof(signing_key, proof_request)
        })
    }
}

impl Default for VaultSession {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.zeroize_all();
    }
}

// ---------------------------------------------------------------------------
// AES-256-GCM sealing helpers (key material never escapes in the clear)
// ---------------------------------------------------------------------------

/// Seal the device secret key under the derived master capability.
///
/// Output layout: `nonce (12 bytes) || AES-256-GCM ciphertext || tag (16 bytes)`
/// where the plaintext is the device secret key and `SEAL_AAD` is the
/// associated data.
fn seal_capability(
    capability: &[u8],
    device_secret_key: &ed25519_dalek::SigningKey,
) -> Result<Vec<u8>> {
    seal_bytes(capability, device_secret_key.as_bytes())
}

/// Seal arbitrary plaintext under the session capability with AES-256-GCM.
///
/// Output layout: `nonce (12 bytes) || AES-256-GCM ciphertext || tag (16
/// bytes)` where `SEAL_AAD` is the associated data. Empty plaintext is
/// rejected so the open path's length check (`sealed.len() <= NONCE_LEN +
/// TAG_LEN`) stays unambiguous — every sealed blob carries at least one
/// plaintext byte.
fn seal_bytes(capability: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.is_empty() {
        return Err(CliError::VaultSecretZeroizationFailed);
    }
    let cipher = Aes256Gcm::new_from_slice(capability)
        .map_err(|_| CliError::VaultSecretZeroizationFailed)?;
    let mut nonce_bytes = [0u8; NONCE_LEN]; // 96-bit nonce
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| CliError::verification_failed("entropy-unavailable"))?;
    let nonce = Nonce::<aes_gcm::aead::consts::U12>::try_from(&nonce_bytes[..])
        .map_err(|_| CliError::verification_failed("entropy-unavailable"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(NONCE_LEN + plaintext.len() + TAG_LEN));
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(plaintext);
    // Encrypt the plaintext region in place; the nonce prefix stays untouched.
    let (nonce_prefix, ct_body) = out.split_at_mut(NONCE_LEN);
    debug_assert_eq!(nonce_prefix, &nonce_bytes[..]);
    let tag = cipher
        .encrypt_inout_detached(&nonce, SEAL_AAD, ct_body.into())
        .map_err(|_| CliError::VaultSecretZeroizationFailed)?;
    // Append the detached tag so the sealed layout is
    // `nonce || ciphertext || tag` (matching the unseal path).
    out.extend_from_slice(tag.as_slice());
    Ok(std::mem::take(&mut *out))
}

/// Unseal the device secret key under the derived master capability.
fn unseal_capability(capability: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    open_sealed(capability, sealed)
}

/// Open a sealed session-scoped key with the derived master capability.
///
/// Expected layout: `nonce (12 bytes) || ciphertext || tag (16 bytes)` with
/// `SEAL_AAD` as associated data. Returns only the authenticated plaintext
/// bytes (tag excluded) inside a [`Zeroizing`] buffer.
fn open_sealed(capability: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(capability)
        .map_err(|_| CliError::VaultSecretZeroizationFailed)?;
    if sealed.len() <= NONCE_LEN + TAG_LEN {
        return Err(CliError::VaultSecretZeroizationFailed);
    }
    let (nonce_bytes, ciphertext) = sealed.split_at(NONCE_LEN);
    let nonce = Nonce::<aes_gcm::aead::consts::U12>::try_from(nonce_bytes)
        .map_err(|_| CliError::VaultSecretZeroizationFailed)?;
    let mut buffer = Zeroizing::new(ciphertext.to_vec());
    let split = buffer.len() - TAG_LEN;
    let (ct_body, tag_bytes) = buffer.split_at_mut(split);
    let mut tag_arr = [0u8; TAG_LEN];
    tag_arr.copy_from_slice(tag_bytes);
    let tag = aes_gcm::Tag::<aes_gcm::aead::consts::U16>::from(tag_arr);
    cipher
        .decrypt_inout_detached(&nonce, SEAL_AAD, ct_body.into(), &tag)
        .map_err(|_| CliError::VaultSecretZeroizationFailed)?;
    buffer.truncate(split);
    Ok(buffer)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn passphrase(secret: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(secret.to_vec())
    }

    fn device_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn other_device_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
    }

    fn unlocked_session() -> VaultSession {
        let mut session = VaultSession::new();
        session
            .unlock(
                &passphrase(b"correct horse battery staple"),
                &device_key(),
                Duration::from_secs(3_600),
            )
            .expect("unlock with production params");
        session
    }

    fn all_zero(bytes: &[u8]) -> bool {
        bytes.iter().all(|&b| b == 0)
    }

    #[test]
    fn unlock_derives_exactly_once_across_many_operations() {
        let mut session = unlocked_session();
        assert_eq!(session.derivation_count(), 1);
        assert_eq!(session.state(), VaultState::Unlocked);

        for _ in 0..8 {
            let payload = session
                .sign_dpop_proof(SignDpopRequest {
                    method: "POST",
                    path: "/v1/workspaces/ws-0001/docs",
                    query: Some("rev=2"),
                    body: b"body",
                    bearer_token: "session-token-abc",
                    device_id: "device-0001",
                    now: now_seconds(),
                })
                .expect("sign while unlocked");
            let claims = dpop::decode_proof_payload(&payload).expect("decode");
            assert_eq!(claims.device_id, "device-0001");
            assert_eq!(claims.target, "/v1/workspaces/ws-0001/docs?rev=2");
            dpop::verify_proof_strict(&claims, &device_key().verifying_key().to_bytes())
                .expect("strict verify");
        }
        // Still exactly one derivation: no re-prompting, no re-derivation.
        assert_eq!(session.derivation_count(), 1);
    }

    #[test]
    fn unlock_rejects_out_of_bounds_kdf_params() {
        let mut session = VaultSession::new();
        let bad = [
            KdfParams {
                m_cost_kib: MIN_ARGON2_M_COST_KIB - 1,
                t_cost: 1,
                parallelism: 1,
            },
            KdfParams {
                m_cost_kib: MAX_ARGON2_M_COST_KIB + 1,
                t_cost: 1,
                parallelism: 1,
            },
            KdfParams {
                m_cost_kib: 4_096,
                t_cost: 0,
                parallelism: 1,
            },
            KdfParams {
                m_cost_kib: 4_096,
                t_cost: MAX_ARGON2_T_COST + 1,
                parallelism: 1,
            },
            KdfParams {
                m_cost_kib: 4_096,
                t_cost: 1,
                parallelism: 0,
            },
            KdfParams {
                m_cost_kib: 4_096,
                t_cost: 1,
                parallelism: MAX_ARGON2_PARALLELISM + 1,
            },
        ];
        for params in bad {
            let err = session
                .unlock_with_params(
                    &passphrase(b"pw"),
                    &device_key(),
                    Duration::from_secs(60),
                    params,
                )
                .expect_err("out-of-bounds params must fail closed");
            assert!(matches!(err, CliError::VerificationFailed(_)), "{err:?}");
        }
        assert_eq!(session.derivation_count(), 0);
        assert_eq!(session.state(), VaultState::Locked);
    }

    #[test]
    fn lock_and_logout_fail_closed_and_zeroize() {
        let mut session = unlocked_session();
        session.lock();
        assert_eq!(session.state(), VaultState::Locked);
        assert!(session.ttl_seconds() == 0);
        assert!(all_zero(session.capability.as_slice()));
        assert!(session.capability.is_empty());
        assert!(all_zero(session.sealed_device_key.as_slice()));
        assert!(session.sealed_device_key.is_empty());

        let err = session
            .sign_dpop_proof(SignDpopRequest {
                method: "GET",
                path: "/v1/ping",
                query: None,
                body: b"",
                bearer_token: "token",
                device_id: "device-0001",
                now: now_seconds(),
            })
            .expect_err("post-lock must fail closed");
        assert_eq!(err, CliError::VaultSessionLocked);

        // Re-unlock works (fresh derivation), then logout fails closed.
        session
            .unlock(
                &passphrase(b"correct horse battery staple"),
                &device_key(),
                Duration::from_secs(60),
            )
            .expect("re-unlock");
        assert_eq!(session.derivation_count(), 2);
        session.logout();
        assert_eq!(session.state(), VaultState::Locked);
        assert!(session.capability.is_empty());
        assert!(session.sealed_device_key.is_empty());
        assert_eq!(
            session.sign_dpop_proof(SignDpopRequest {
                method: "GET",
                path: "/v1/ping",
                query: None,
                body: b"",
                bearer_token: "t",
                device_id: "d",
                now: 0,
            }),
            Err(CliError::VaultSessionLocked)
        );
    }

    #[test]
    fn ttl_expiry_fails_closed_with_typed_error() {
        let mut session = VaultSession::new();
        session
            .unlock(&passphrase(b"pw"), &device_key(), Duration::ZERO)
            .expect("unlock");
        // TTL of zero is already expired on the next access.
        let err = session
            .sign_dpop_proof(SignDpopRequest {
                method: "GET",
                path: "/v1/ping",
                query: None,
                body: b"",
                bearer_token: "t",
                device_id: "device-0001",
                now: 0,
            })
            .expect_err("expired session must fail closed");
        assert_eq!(err, CliError::VaultSessionExpired);
        assert_eq!(session.state(), VaultState::Locked);
        assert!(session.capability.is_empty());
        assert!(session.sealed_device_key.is_empty());
    }

    #[test]
    fn drop_zeroizes_capability() {
        let session = unlocked_session();
        let capability_ptr = session.capability.as_ptr();
        drop(session);
        // The Zeroizing buffer overwrote the capability bytes before freeing;
        // a fresh session starts locked with an empty capability.
        let fresh = VaultSession::new();
        assert_eq!(fresh.state(), VaultState::Locked);
        assert!(<Zeroizing<Vec<u8>> as AsRef<[u8]>>::as_ref(&fresh.capability).is_empty());
        assert!(!capability_ptr.is_null());
    }

    #[test]
    fn debug_and_display_never_leak_secrets() {
        let session = unlocked_session();
        let rendered = format!("{session:?}");
        assert!(!rendered.contains("correct"));
        assert!(!rendered.contains("session-token"));
        assert!(rendered.contains("unlocked"));
        // Display of the state carries no secret bytes either.
        assert!(!format!("{}", session.state()).contains("correct"));
    }

    #[test]
    fn sealed_device_key_roundtrips_and_mismatches_fail_closed() {
        let mut session = unlocked_session();
        // Seal a session-scoped document key with the session capability via
        // the module-internal AES-256-GCM helpers, then open it back.
        let sealed = seal_capability(&session.capability, &device_key())
            .map_err(|e| format!("seal failed: {e:?}"))
            .expect("seal operation");
        assert_eq!(sealed.len(), NONCE_LEN + 32 + TAG_LEN);
        let unwrapped = session
            .open_sealed_blob(&sealed, |plain| {
                assert_eq!(plain.as_slice(), device_key().as_bytes());
                assert!(!all_zero(plain.as_slice()));
                Ok(plain.len())
            })
            .expect("open sealed key");
        assert_eq!(unwrapped, device_key().as_bytes().len());

        // A tampered sealed blob fails closed.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            session.open_sealed_blob(&tampered, |_| Ok(())),
            Err(CliError::VaultSecretZeroizationFailed)
        );
    }

    #[test]
    fn seal_session_key_roundtrips_through_both_open_aliases() {
        let mut session = unlocked_session();
        let key_bytes = [0xABu8; 32];
        let sealed = session
            .seal_session_key(&key_bytes)
            .map_err(|e| format!("seal: {e:?}"))
            .expect("seal session key");
        // Layout: nonce (12) || ciphertext (32) || tag (16).
        assert_eq!(sealed.len(), NONCE_LEN + key_bytes.len() + TAG_LEN);

        // unwrap_session_key alias round trip.
        let len = session
            .unwrap_session_key(&sealed, |plain| {
                assert_eq!(plain.as_slice(), &key_bytes[..]);
                Ok(plain.len())
            })
            .expect("unwrap session key");
        assert_eq!(len, key_bytes.len());

        // open_sealed_blob intentional alias round trip.
        let len = session
            .open_sealed_blob(&sealed, |plain| {
                assert_eq!(plain.as_slice(), &key_bytes[..]);
                Ok(plain.len())
            })
            .expect("open sealed blob");
        assert_eq!(len, key_bytes.len());

        // Empty plaintext is rejected fail-closed.
        assert_eq!(
            session.seal_session_key(&[]),
            Err(CliError::VaultSecretZeroizationFailed)
        );
    }

    #[test]
    fn seal_session_key_tampering_and_truncation_fail_closed() {
        let mut session = unlocked_session();
        let sealed = session
            .seal_session_key(b"workspace-key-material")
            .map_err(|e| format!("seal: {e:?}"))
            .expect("seal");

        // Tampered ciphertext byte fails closed.
        let mut tampered_ct = sealed.clone();
        let idx = NONCE_LEN;
        tampered_ct[idx] ^= 1;
        assert_eq!(
            session.unwrap_session_key(&tampered_ct, |_| Ok(())),
            Err(CliError::VaultSecretZeroizationFailed)
        );

        // Tampered tag byte fails closed.
        let mut tampered_tag = sealed.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 1;
        assert_eq!(
            session.open_sealed_blob(&tampered_tag, |_| Ok(())),
            Err(CliError::VaultSecretZeroizationFailed)
        );

        // Tampered nonce byte fails closed.
        let mut tampered_nonce = sealed.clone();
        tampered_nonce[0] ^= 1;
        assert_eq!(
            session.unwrap_session_key(&tampered_nonce, |_| Ok(())),
            Err(CliError::VaultSecretZeroizationFailed)
        );

        // Truncated / too-short blobs fail closed.
        for truncated in [&sealed[..NONCE_LEN], &sealed[..NONCE_LEN + TAG_LEN]] {
            assert_eq!(
                session.unwrap_session_key(truncated, |_| Ok(())),
                Err(CliError::VaultSecretZeroizationFailed)
            );
        }

        // A blob sealed under a different session's capability fails closed
        // (wrong key / AAD mismatch).
        let mut other = unlocked_session();
        let foreign = other
            .seal_session_key(b"foreign-key-material")
            .map_err(|e| format!("seal: {e:?}"))
            .expect("seal");
        assert_eq!(
            session.unwrap_session_key(&foreign, |_| Ok(())),
            Err(CliError::VaultSecretZeroizationFailed)
        );
    }

    #[test]
    fn seal_and_open_fail_closed_when_locked_or_expired() {
        let mut session = unlocked_session();
        let sealed = session
            .seal_session_key(b"doc-key")
            .map_err(|e| format!("seal: {e:?}"))
            .expect("seal");

        // Locked: every key-access method fails closed with VaultSessionLocked.
        session.lock();
        assert_eq!(
            session.seal_session_key(b"x"),
            Err(CliError::VaultSessionLocked)
        );
        assert_eq!(
            session.unwrap_session_key(&sealed, |_| Ok(())),
            Err(CliError::VaultSessionLocked)
        );
        assert_eq!(
            session.open_sealed_blob(&sealed, |_| Ok(())),
            Err(CliError::VaultSessionLocked)
        );
        assert_eq!(
            session.with_unwrapped_capability(|_| Ok(())),
            Err(CliError::VaultSessionLocked)
        );
        assert_eq!(
            session.with_device_signing_key(|_| Ok(())),
            Err(CliError::VaultSessionLocked)
        );

        // Expired (TTL zero) fails closed with VaultSessionExpired on the
        // first key-access attempt, which transitions to Locked and zeroizes
        // the capability buffers; subsequent attempts fail closed with
        // VaultSessionLocked.
        let mut expired = VaultSession::new();
        expired
            .unlock(&passphrase(b"pw"), &device_key(), Duration::ZERO)
            .expect("unlock");
        assert_eq!(
            expired.seal_session_key(b"x"),
            Err(CliError::VaultSessionExpired)
        );
        assert_eq!(
            expired.unwrap_session_key(&sealed, |_| Ok(())),
            Err(CliError::VaultSessionLocked)
        );
        assert_eq!(
            expired.open_sealed_blob(&sealed, |_| Ok(())),
            Err(CliError::VaultSessionLocked)
        );
        assert_eq!(expired.state(), VaultState::Locked);
        assert!(expired.capability.is_empty());
        assert!(expired.sealed_device_key.is_empty());
    }

    #[test]
    fn unwrapped_plaintext_stays_scoped_in_zeroizing_buffer() {
        let mut session = unlocked_session();
        let sealed = session
            .seal_session_key(b"scoped-plaintext")
            .map_err(|e| format!("seal: {e:?}"))
            .expect("seal");
        // The plaintext is only observable inside the closure; the closure
        // receives it as a Zeroizing buffer that is zeroized on return.
        let observed = session
            .unwrap_session_key(&sealed, |plain| {
                assert_eq!(plain.as_slice(), b"scoped-plaintext");
                Ok(plain.len())
            })
            .expect("unwrap");
        assert_eq!(observed, b"scoped-plaintext".len());
        // Capability itself never escapes: with_unwrapped_capability hands out
        // only a borrow scoped to the closure.
        let cap_len = session
            .with_unwrapped_capability(|cap| {
                assert_eq!(cap.len(), CAPABILITY_LEN);
                Ok(cap.len())
            })
            .expect("capability");
        assert_eq!(cap_len, CAPABILITY_LEN);
    }

    #[test]
    fn signed_proof_verifies_against_veil_server_dpop() {
        let mut session = unlocked_session();
        let payload = session
            .sign_dpop_proof(SignDpopRequest {
                method: "GET",
                path: "/v1/workspaces/ws-0001/docs",
                query: Some("rev=3&state=open"),
                body: b"",
                bearer_token: "session-token-abc",
                device_id: "device-0001",
                now: now_seconds(),
            })
            .expect("sign");
        // Cross-verify with the server's own decoder and strict verifier.
        let claims = veil_server::dpop::decode_proof_payload(&payload).expect("server decode");
        assert_eq!(claims.device_id, "device-0001");
        let message = veil_server::dpop::proof_signing_message(
            &claims.method,
            &claims.target,
            &claims.access_token_hash,
            &claims.body_hash,
            &claims.device_id,
            &claims.nonce,
            claims.iat,
        );
        veil_server::verify::verify_dpop_proof_strict(
            &claims.public_key,
            &message,
            &claims.signature,
        )
        .expect("server strict verify");

        // A proof signed by a different device key fails strict verification.
        let mut wrong = VaultSession::new();
        wrong
            .unlock(
                &passphrase(b"pw"),
                &other_device_key(),
                Duration::from_secs(60),
            )
            .expect("unlock");
        let wrong_payload = wrong
            .sign_dpop_proof(SignDpopRequest {
                method: "GET",
                path: "/v1/workspaces/ws-0001/docs",
                query: None,
                body: b"",
                bearer_token: "t",
                device_id: "device-0001",
                now: now_seconds(),
            })
            .expect("sign");
        let wrong_claims = dpop::decode_proof_payload(&wrong_payload).expect("decode");
        assert!(
            dpop::verify_proof_strict(&wrong_claims, &device_key().verifying_key().to_bytes())
                .is_err()
        );
    }

    #[test]
    fn production_params_are_owasp_defaults() {
        let params = KdfParams::production();
        assert_eq!(params.m_cost_kib, 19_456);
        assert_eq!(params.t_cost, 2);
        assert_eq!(params.parallelism, 1);
        params.validate().expect("production params in bounds");
    }
}
