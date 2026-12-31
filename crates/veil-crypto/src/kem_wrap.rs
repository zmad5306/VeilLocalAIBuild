//! Hybrid post-quantum key wrapping (`X25519 + ML-KEM-768`).
//!
//! Security properties (`docs/architecture/02-cryptography-and-key-lifecycle.md` §3.2):
//! - Combines `X25519` (rejecting low-order points via `was_contributory()`)
//!   with FIPS 203 `ML-KEM-768` using domain-separated `HKDF-SHA256` -> `AES-256-GCM`.
//! - Defaults to [`UnwrapPolicy::HybridOnly`], rejecting legacy classical
//!   envelopes before any key derivation.
//! - During [`unwrap_key`], derives BOTH `recipient_x25519_pk` AND
//!   `recipient_ml_kem_ek` locally from the recipient secret keypair, verifies
//!   `envelope.ml_kem_ek` in constant time, and binds the locally derived
//!   `recipient_ml_kem_ek` into HKDF info and AEAD AAD.
//! - Uses fallible `getrandom::fill` exclusively (no panicking RNG wrappers).

use std::fmt;

use aes_gcm::aead::{array::Array, Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use hkdf::Hkdf;
use ml_kem::{
    array::Array as KemArray, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey,
    KeyExport, MlKem768, Seed, B32,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CryptoError, Result};

/// Domain separation label for hybrid `X25519 + ML-KEM-768` wrapping.
const DOMAIN_HYBRID: &[u8] = b"veil-hybrid-kem-x25519-mlkem768-v1";
/// Domain separation label for legacy classical `X25519` wrapping.
const DOMAIN_LEGACY: &[u8] = b"veil-legacy-kem-x25519-v1";

/// Envelope wire format version.
const ENVELOPE_VERSION: u8 = 1;
/// Wire tag identifying a hybrid `X25519 + ML-KEM-768` envelope.
const ENVELOPE_TAG_HYBRID: u8 = 0x01;
/// Wire tag identifying a legacy classical `X25519` envelope.
const ENVELOPE_TAG_LEGACY: u8 = 0x02;

/// Wrapped symmetric key length in bytes (256-bit).
pub const WRAPPED_KEY_LEN: usize = 32;
/// X25519 public/private key length in bytes.
pub const X25519_KEY_LEN: usize = 32;
/// FIPS 203 ML-KEM-768 encapsulation key length in bytes.
pub const ML_KEM_768_EK_LEN: usize = 1184;
/// FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const ML_KEM_768_CT_LEN: usize = 1088;
/// FIPS 203 ML-KEM-768 `(d || z)` seed length in bytes.
pub const ML_KEM_768_SEED_LEN: usize = 64;
/// AES-256-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;
/// AES-256-GCM tag length in bytes.
const TAG_LEN: usize = 16;
/// Ciphertext length for a wrapped 32-byte key (`32 + 16`).
const KEY_CT_LEN: usize = WRAPPED_KEY_LEN + TAG_LEN;

/// Policy controlling whether legacy classical envelopes are accepted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum UnwrapPolicy {
    /// Reject any non-hybrid envelope before key derivation (default).
    #[default]
    HybridOnly,
    /// Permit legacy classical X25519 envelopes (explicit migration opt-in only).
    AllowLegacyClassical,
}

/// Recipient hybrid public key (`X25519` + `ML-KEM-768`).
#[derive(Clone, PartialEq, Eq)]
pub struct HybridRecipientPublicKey {
    /// X25519 public key bytes.
    pub x25519_pk: [u8; X25519_KEY_LEN],
    /// FIPS 203 ML-KEM-768 encapsulation key bytes.
    pub ml_kem_ek: [u8; ML_KEM_768_EK_LEN],
}

impl fmt::Debug for HybridRecipientPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridRecipientPublicKey")
            .field("x25519_pk_len", &self.x25519_pk.len())
            .field("ml_kem_ek_len", &self.ml_kem_ek.len())
            .finish()
    }
}

/// Recipient hybrid secret keypair stored in zeroizing buffers.
///
/// `Debug` is redacted and never prints secret material.
pub struct HybridRecipientKeypair {
    x25519_sk: Zeroizing<[u8; X25519_KEY_LEN]>,
    ml_kem_seed: Zeroizing<[u8; ML_KEM_768_SEED_LEN]>,
}

impl fmt::Debug for HybridRecipientKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridRecipientKeypair")
            .field("x25519_sk", &"[REDACTED]")
            .field("ml_kem_seed", &"[REDACTED]")
            .finish()
    }
}

impl HybridRecipientKeypair {
    /// Generate a fresh hybrid keypair using fallible `getrandom::fill`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::RngFailure`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self> {
        let mut x25519_sk = Zeroizing::new([0u8; X25519_KEY_LEN]);
        let mut ml_kem_seed = Zeroizing::new([0u8; ML_KEM_768_SEED_LEN]);
        getrandom::fill(x25519_sk.as_mut()).map_err(|_| CryptoError::RngFailure)?;
        getrandom::fill(ml_kem_seed.as_mut()).map_err(|_| CryptoError::RngFailure)?;
        Ok(Self {
            x25519_sk,
            ml_kem_seed,
        })
    }

    /// Reconstruct a hybrid keypair from raw X25519 scalar and ML-KEM-768 seed.
    #[must_use]
    pub fn from_seeds(
        x25519_sk: [u8; X25519_KEY_LEN],
        ml_kem_seed: [u8; ML_KEM_768_SEED_LEN],
    ) -> Self {
        Self {
            x25519_sk: Zeroizing::new(x25519_sk),
            ml_kem_seed: Zeroizing::new(ml_kem_seed),
        }
    }

    /// Derive BOTH recipient public keys (`x25519_pk` and `ml_kem_ek`) locally
    /// from the stored secret material.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidEncapsulationKey`] if key encoding length
    /// does not match the ML-KEM-768 constant.
    pub fn public_key(&self) -> Result<HybridRecipientPublicKey> {
        let x25519_sk = X25519StaticSecret::from(*self.x25519_sk);
        let x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();

        let mut seed = Seed::from(*self.ml_kem_seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        // `Seed` is a `Copy` type that does NOT implement `Zeroize`; scrub the
        // stack copy immediately so no unzeroized ML-KEM seed remnant survives.
        seed.as_mut_slice().zeroize();
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let ml_kem_ek: [u8; ML_KEM_768_EK_LEN] = ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidEncapsulationKey)?;

        Ok(HybridRecipientPublicKey {
            x25519_pk,
            ml_kem_ek,
        })
    }
}

/// Key-wrap envelope isolating hybrid PQ and legacy classical modes by tag,
/// domain separation, and wire length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrapEnvelope {
    /// Hybrid `X25519 + ML-KEM-768` envelope.
    Hybrid {
        /// Wire version (`1`).
        version: u8,
        /// Sender ephemeral X25519 public key.
        eph_x25519_pk: [u8; X25519_KEY_LEN],
        /// Recipient ML-KEM-768 encapsulation key bound at wrap time (always
        /// verified in constant time against locally derived key on unwrap).
        ml_kem_ek: Box<[u8; ML_KEM_768_EK_LEN]>,
        /// ML-KEM-768 ciphertext.
        ml_kem_ct: Box<[u8; ML_KEM_768_CT_LEN]>,
        /// AES-256-GCM nonce.
        nonce: [u8; NONCE_LEN],
        /// AES-256-GCM ciphertext of the 32-byte key + 16-byte tag.
        ciphertext: [u8; KEY_CT_LEN],
    },
    /// Legacy classical `X25519` envelope (rejected under `HybridOnly`).
    LegacyClassical {
        /// Wire version (`1`).
        version: u8,
        /// Sender ephemeral X25519 public key.
        eph_x25519_pk: [u8; X25519_KEY_LEN],
        /// AES-256-GCM nonce.
        nonce: [u8; NONCE_LEN],
        /// AES-256-GCM ciphertext of the 32-byte key + 16-byte tag.
        ciphertext: [u8; KEY_CT_LEN],
    },
}

const HYBRID_WIRE_LEN: usize =
    1 + 1 + X25519_KEY_LEN + ML_KEM_768_EK_LEN + ML_KEM_768_CT_LEN + NONCE_LEN + KEY_CT_LEN;
const LEGACY_WIRE_LEN: usize = 1 + 1 + X25519_KEY_LEN + NONCE_LEN + KEY_CT_LEN;

impl WrapEnvelope {
    /// Encode this envelope into its canonical fixed-length wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Hybrid {
                version,
                eph_x25519_pk,
                ml_kem_ek,
                ml_kem_ct,
                nonce,
                ciphertext,
            } => {
                let mut out = Vec::with_capacity(HYBRID_WIRE_LEN);
                out.push(ENVELOPE_TAG_HYBRID);
                out.push(*version);
                out.extend_from_slice(eph_x25519_pk);
                out.extend_from_slice(ml_kem_ek.as_slice());
                out.extend_from_slice(ml_kem_ct.as_slice());
                out.extend_from_slice(nonce);
                out.extend_from_slice(ciphertext);
                out
            }
            Self::LegacyClassical {
                version,
                eph_x25519_pk,
                nonce,
                ciphertext,
            } => {
                let mut out = Vec::with_capacity(LEGACY_WIRE_LEN);
                out.push(ENVELOPE_TAG_LEGACY);
                out.push(*version);
                out.extend_from_slice(eph_x25519_pk);
                out.extend_from_slice(nonce);
                out.extend_from_slice(ciphertext);
                out
            }
        }
    }

    /// Decode an envelope strictly enforcing tag, version, and exact length.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::MalformedEnvelope`] on unknown tags, wrong
    /// versions, truncation, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 2 {
            return Err(CryptoError::MalformedEnvelope("truncated header"));
        }
        let tag = bytes[0];
        let version = bytes[1];
        if version != ENVELOPE_VERSION {
            return Err(CryptoError::MalformedEnvelope("unsupported version"));
        }
        match tag {
            ENVELOPE_TAG_HYBRID => {
                if bytes.len() != HYBRID_WIRE_LEN {
                    return Err(CryptoError::MalformedEnvelope("invalid hybrid length"));
                }
                let mut cursor = &bytes[2..];
                let eph_x25519_pk = take_arr::<X25519_KEY_LEN>(&mut cursor)?;
                let ml_kem_ek = Box::new(take_arr::<ML_KEM_768_EK_LEN>(&mut cursor)?);
                let ml_kem_ct = Box::new(take_arr::<ML_KEM_768_CT_LEN>(&mut cursor)?);
                let nonce = take_arr::<NONCE_LEN>(&mut cursor)?;
                let ciphertext = take_arr::<KEY_CT_LEN>(&mut cursor)?;
                Ok(Self::Hybrid {
                    version,
                    eph_x25519_pk,
                    ml_kem_ek,
                    ml_kem_ct,
                    nonce,
                    ciphertext,
                })
            }
            ENVELOPE_TAG_LEGACY => {
                if bytes.len() != LEGACY_WIRE_LEN {
                    return Err(CryptoError::MalformedEnvelope("invalid legacy length"));
                }
                let mut cursor = &bytes[2..];
                let eph_x25519_pk = take_arr::<X25519_KEY_LEN>(&mut cursor)?;
                let nonce = take_arr::<NONCE_LEN>(&mut cursor)?;
                let ciphertext = take_arr::<KEY_CT_LEN>(&mut cursor)?;
                Ok(Self::LegacyClassical {
                    version,
                    eph_x25519_pk,
                    nonce,
                    ciphertext,
                })
            }
            _ => Err(CryptoError::MalformedEnvelope("unknown envelope tag")),
        }
    }
}

fn take_arr<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N]> {
    if cursor.len() < N {
        return Err(CryptoError::MalformedEnvelope("truncated field"));
    }
    let (head, tail) = cursor.split_at(N);
    *cursor = tail;
    head.try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("field width mismatch"))
}

fn derive_hybrid_kek(
    shared_x: &[u8; X25519_KEY_LEN],
    shared_pq: &[u8; 32],
    eph_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_ml_kem_ek: &[u8; ML_KEM_768_EK_LEN],
    ml_kem_ct: &[u8; ML_KEM_768_CT_LEN],
    context_aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(DOMAIN_HYBRID);
    let ctx_len = u32::try_from(context_aad.len())
        .map_err(|_| CryptoError::CapExceeded("context_aad length"))?;
    salt_hasher.update(ctx_len.to_be_bytes());
    salt_hasher.update(context_aad);
    let salt = salt_hasher.finalize();

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(shared_x);
    ikm[32..].copy_from_slice(shared_pq);

    let hk = Hkdf::<Sha256>::new(Some(&salt), ikm.as_slice());

    let mut info = Vec::with_capacity(
        DOMAIN_HYBRID.len() + X25519_KEY_LEN * 2 + ML_KEM_768_EK_LEN + ML_KEM_768_CT_LEN,
    );
    info.extend_from_slice(DOMAIN_HYBRID);
    info.extend_from_slice(eph_x25519_pk);
    info.extend_from_slice(recipient_x25519_pk);
    info.extend_from_slice(recipient_ml_kem_ek);
    info.extend_from_slice(ml_kem_ct);

    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, kek.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(kek)
}

fn build_hybrid_aad(
    version: u8,
    eph_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_ml_kem_ek: &[u8; ML_KEM_768_EK_LEN],
    ml_kem_ct: &[u8; ML_KEM_768_CT_LEN],
    context_aad: &[u8],
) -> Result<Vec<u8>> {
    let ctx_len = u32::try_from(context_aad.len())
        .map_err(|_| CryptoError::CapExceeded("context_aad length"))?;
    let mut aad = Vec::with_capacity(
        DOMAIN_HYBRID.len()
            + 2
            + X25519_KEY_LEN * 2
            + ML_KEM_768_EK_LEN
            + ML_KEM_768_CT_LEN
            + 4
            + context_aad.len(),
    );
    aad.extend_from_slice(DOMAIN_HYBRID);
    aad.push(ENVELOPE_TAG_HYBRID);
    aad.push(version);
    aad.extend_from_slice(eph_x25519_pk);
    aad.extend_from_slice(recipient_x25519_pk);
    aad.extend_from_slice(recipient_ml_kem_ek);
    aad.extend_from_slice(ml_kem_ct);
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(context_aad);
    Ok(aad)
}

fn derive_legacy_kek(
    shared_x: &[u8; X25519_KEY_LEN],
    eph_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    context_aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(DOMAIN_LEGACY);
    let ctx_len = u32::try_from(context_aad.len())
        .map_err(|_| CryptoError::CapExceeded("context_aad length"))?;
    salt_hasher.update(ctx_len.to_be_bytes());
    salt_hasher.update(context_aad);
    let salt = salt_hasher.finalize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_x);
    let mut info = Vec::with_capacity(DOMAIN_LEGACY.len() + X25519_KEY_LEN * 2);
    info.extend_from_slice(DOMAIN_LEGACY);
    info.extend_from_slice(eph_x25519_pk);
    info.extend_from_slice(recipient_x25519_pk);

    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, kek.as_mut())
        .map_err(|_| CryptoError::KeyDerivationFailed)?;
    Ok(kek)
}

fn build_legacy_aad(
    version: u8,
    eph_x25519_pk: &[u8; X25519_KEY_LEN],
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    context_aad: &[u8],
) -> Result<Vec<u8>> {
    let ctx_len = u32::try_from(context_aad.len())
        .map_err(|_| CryptoError::CapExceeded("context_aad length"))?;
    let mut aad =
        Vec::with_capacity(DOMAIN_LEGACY.len() + 2 + X25519_KEY_LEN * 2 + 4 + context_aad.len());
    aad.extend_from_slice(DOMAIN_LEGACY);
    aad.push(ENVELOPE_TAG_LEGACY);
    aad.push(version);
    aad.extend_from_slice(eph_x25519_pk);
    aad.extend_from_slice(recipient_x25519_pk);
    aad.extend_from_slice(&ctx_len.to_be_bytes());
    aad.extend_from_slice(context_aad);
    Ok(aad)
}

/// Wrap a 32-byte key to `recipient` using hybrid `X25519 + ML-KEM-768`.
///
/// Rejects low-order X25519 public keys via `was_contributory()` and invalid
/// ML-KEM-768 encapsulation keys. Uses fallible `getrandom::fill` exclusively.
///
/// # Errors
///
/// Returns an error if the OS CSPRNG fails, the X25519 public key is low-order,
/// or the ML-KEM-768 encapsulation key is invalid.
pub fn wrap_key(
    recipient: &HybridRecipientPublicKey,
    key: &[u8; WRAPPED_KEY_LEN],
    context_aad: &[u8],
) -> Result<WrapEnvelope> {
    let mut eph_sk_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
    getrandom::fill(eph_sk_bytes.as_mut()).map_err(|_| CryptoError::RngFailure)?;
    let eph_sk = X25519StaticSecret::from(*eph_sk_bytes);
    let eph_x25519_pk = X25519PublicKey::from(&eph_sk).to_bytes();

    let peer_x25519 = X25519PublicKey::from(recipient.x25519_pk);
    let shared_x = eph_sk.diffie_hellman(&peer_x25519);
    if !shared_x.was_contributory() {
        return Err(CryptoError::LowOrderPublicKey);
    }
    let shared_x_bytes = Zeroizing::new(shared_x.to_bytes());

    let ek_arr = KemArray::from(recipient.ml_kem_ek);
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
        .map_err(|_| CryptoError::InvalidEncapsulationKey)?;

    let mut ml_kem_rand = Zeroizing::new([0u8; 32]);
    getrandom::fill(ml_kem_rand.as_mut()).map_err(|_| CryptoError::RngFailure)?;
    let mut m: B32 = KemArray::from(*ml_kem_rand);
    let (ct, mut shared_pq_arr) = ek.encapsulate_deterministic(&m);
    // Scrub the deterministic-KEM randomness and the shared secret stack copy
    // immediately: both are `Copy` types without `Zeroize` implementations.
    m.as_mut_slice().zeroize();

    let ml_kem_ct: [u8; ML_KEM_768_CT_LEN] = ct
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("ML-KEM ciphertext width mismatch"))?;
    let mut shared_pq = Zeroizing::new([0u8; 32]);
    shared_pq.copy_from_slice(shared_pq_arr.as_slice());
    shared_pq_arr.as_mut_slice().zeroize();

    let kek = derive_hybrid_kek(
        &shared_x_bytes,
        &shared_pq,
        &eph_x25519_pk,
        &recipient.x25519_pk,
        &recipient.ml_kem_ek,
        &ml_kem_ct,
        context_aad,
    )?;
    let aad = build_hybrid_aad(
        ENVELOPE_VERSION,
        &eph_x25519_pk,
        &recipient.x25519_pk,
        &recipient.ml_kem_ek,
        &ml_kem_ct,
        context_aad,
    )?;

    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::RngFailure)?;

    // Derive the AEAD cipher directly from the key slice so no `Array`
    // stack copy of the KEK is materialized.
    let cipher =
        Aes256Gcm::new_from_slice(kek.as_slice()).map_err(|_| CryptoError::KeyDerivationFailed)?;
    let ct_vec = cipher
        .encrypt(
            &Array::from(nonce),
            Payload {
                msg: key.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let ciphertext: [u8; KEY_CT_LEN] = ct_vec
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("wrapped ciphertext width mismatch"))?;

    Ok(WrapEnvelope::Hybrid {
        version: ENVELOPE_VERSION,
        eph_x25519_pk,
        ml_kem_ek: Box::new(recipient.ml_kem_ek),
        ml_kem_ct: Box::new(ml_kem_ct),
        nonce,
        ciphertext,
    })
}

/// Unwrap a 32-byte key using `recipient` under the specified [`UnwrapPolicy`].
///
/// Defaults to `UnwrapPolicy::HybridOnly`: pass `UnwrapPolicy::default()` in
/// production paths. Both `recipient_x25519_pk` and `recipient_ml_kem_ek` are
/// derived locally from `recipient`; `envelope.ml_kem_ek` is verified in
/// constant time before any HKDF or AEAD operation, and the locally derived
/// public keys are bound into HKDF info and AEAD AAD.
///
/// # Errors
///
/// Fails closed on downgrade attempts, mismatched recipient keys, low-order
/// X25519 points, malformed envelopes, or AEAD authentication failure.
pub fn unwrap_key(
    recipient: &HybridRecipientKeypair,
    envelope: &WrapEnvelope,
    context_aad: &[u8],
    policy: UnwrapPolicy,
) -> Result<Zeroizing<[u8; WRAPPED_KEY_LEN]>> {
    match envelope {
        WrapEnvelope::LegacyClassical {
            version,
            eph_x25519_pk,
            nonce,
            ciphertext,
        } => {
            if policy == UnwrapPolicy::HybridOnly {
                return Err(CryptoError::DowngradeRejected);
            }
            if *version != ENVELOPE_VERSION {
                return Err(CryptoError::MalformedEnvelope("unsupported legacy version"));
            }
            let x25519_sk = X25519StaticSecret::from(*recipient.x25519_sk);
            let local_x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();
            let eph_pk = X25519PublicKey::from(*eph_x25519_pk);
            let shared_x = x25519_sk.diffie_hellman(&eph_pk);
            if !shared_x.was_contributory() {
                return Err(CryptoError::LowOrderPublicKey);
            }
            let shared_x_bytes = Zeroizing::new(shared_x.to_bytes());
            let kek = derive_legacy_kek(
                &shared_x_bytes,
                eph_x25519_pk,
                &local_x25519_pk,
                context_aad,
            )?;
            let aad = build_legacy_aad(*version, eph_x25519_pk, &local_x25519_pk, context_aad)?;
            // Derive the AEAD cipher directly from the key slice (no `Array`
            // stack copy of the KEK).
            let cipher = Aes256Gcm::new_from_slice(kek.as_slice())
                .map_err(|_| CryptoError::KeyDerivationFailed)?;
            let mut plain = Zeroizing::new(
                cipher
                    .decrypt(
                        &Array::from(*nonce),
                        Payload {
                            msg: ciphertext.as_slice(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| CryptoError::AuthenticationFailed)?,
            );
            let out: [u8; WRAPPED_KEY_LEN] = plain
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope("unwrapped key width mismatch"))?;
            plain.zeroize();
            Ok(Zeroizing::new(out))
        }
        WrapEnvelope::Hybrid {
            version,
            eph_x25519_pk,
            ml_kem_ek,
            ml_kem_ct,
            nonce,
            ciphertext,
        } => {
            if *version != ENVELOPE_VERSION {
                return Err(CryptoError::MalformedEnvelope("unsupported hybrid version"));
            }
            // Derive BOTH recipient public keys locally from the secret keypair.
            let x25519_sk = X25519StaticSecret::from(*recipient.x25519_sk);
            let local_x25519_pk = X25519PublicKey::from(&x25519_sk).to_bytes();

            let mut seed = Seed::from(*recipient.ml_kem_seed);
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
            // `Seed` is a `Copy` type that does NOT implement `Zeroize`; scrub
            // the stack copy immediately (see `public_key`).
            seed.as_mut_slice().zeroize();
            let local_ek_bytes = dk.encapsulation_key().to_bytes();
            let local_ml_kem_ek: [u8; ML_KEM_768_EK_LEN] = local_ek_bytes
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidEncapsulationKey)?;

            // Constant-time verification of envelope.ml_kem_ek against local key.
            if !bool::from(ml_kem_ek.as_slice().ct_eq(&local_ml_kem_ek)) {
                return Err(CryptoError::RecipientKeyMismatch);
            }

            let eph_pk = X25519PublicKey::from(*eph_x25519_pk);
            let shared_x = x25519_sk.diffie_hellman(&eph_pk);
            if !shared_x.was_contributory() {
                return Err(CryptoError::LowOrderPublicKey);
            }
            let shared_x_bytes = Zeroizing::new(shared_x.to_bytes());

            let ct_arr: Ciphertext<MlKem768> = KemArray::from(**ml_kem_ct);
            let mut shared_pq_arr = dk.decapsulate(&ct_arr);
            let mut shared_pq = Zeroizing::new([0u8; 32]);
            shared_pq.copy_from_slice(shared_pq_arr.as_slice());
            // Scrub the shared-secret stack copy returned by `decapsulate`
            // (a `Copy` type without `Zeroize`).
            shared_pq_arr.as_mut_slice().zeroize();

            // Bind the LOCALLY DERIVED recipient_ml_kem_ek into HKDF info and AEAD AAD.
            let kek = derive_hybrid_kek(
                &shared_x_bytes,
                &shared_pq,
                eph_x25519_pk,
                &local_x25519_pk,
                &local_ml_kem_ek,
                ml_kem_ct,
                context_aad,
            )?;
            let aad = build_hybrid_aad(
                *version,
                eph_x25519_pk,
                &local_x25519_pk,
                &local_ml_kem_ek,
                ml_kem_ct,
                context_aad,
            )?;

            // Derive the AEAD cipher directly from the key slice (no `Array`
            // stack copy of the KEK).
            let cipher = Aes256Gcm::new_from_slice(kek.as_slice())
                .map_err(|_| CryptoError::KeyDerivationFailed)?;
            let mut plain = Zeroizing::new(
                cipher
                    .decrypt(
                        &Array::from(*nonce),
                        Payload {
                            msg: ciphertext.as_slice(),
                            aad: &aad,
                        },
                    )
                    .map_err(|_| CryptoError::AuthenticationFailed)?,
            );
            let out: [u8; WRAPPED_KEY_LEN] = plain
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope("unwrapped key width mismatch"))?;
            plain.zeroize();
            Ok(Zeroizing::new(out))
        }
    }
}

/// Construct a legacy classical X25519 envelope (for migration testing and
/// anti-downgrade verification).
///
/// # Errors
///
/// Returns an error if OS randomness fails or the X25519 public key is low-order.
pub fn wrap_key_legacy_classical(
    recipient_x25519_pk: &[u8; X25519_KEY_LEN],
    key: &[u8; WRAPPED_KEY_LEN],
    context_aad: &[u8],
) -> Result<WrapEnvelope> {
    let mut eph_sk_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
    getrandom::fill(eph_sk_bytes.as_mut()).map_err(|_| CryptoError::RngFailure)?;
    let eph_sk = X25519StaticSecret::from(*eph_sk_bytes);
    let eph_x25519_pk = X25519PublicKey::from(&eph_sk).to_bytes();

    let peer_x25519 = X25519PublicKey::from(*recipient_x25519_pk);
    let shared_x = eph_sk.diffie_hellman(&peer_x25519);
    if !shared_x.was_contributory() {
        return Err(CryptoError::LowOrderPublicKey);
    }
    let shared_x_bytes = Zeroizing::new(shared_x.to_bytes());
    let kek = derive_legacy_kek(
        &shared_x_bytes,
        &eph_x25519_pk,
        recipient_x25519_pk,
        context_aad,
    )?;
    let aad = build_legacy_aad(
        ENVELOPE_VERSION,
        &eph_x25519_pk,
        recipient_x25519_pk,
        context_aad,
    )?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::RngFailure)?;

    // Derive the AEAD cipher directly from the key slice (no `Array` stack
    // copy of the KEK).
    let cipher =
        Aes256Gcm::new_from_slice(kek.as_slice()).map_err(|_| CryptoError::KeyDerivationFailed)?;
    let ct_vec = cipher
        .encrypt(
            &Array::from(nonce),
            Payload {
                msg: key.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let ciphertext: [u8; KEY_CT_LEN] = ct_vec
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::MalformedEnvelope("legacy ciphertext width mismatch"))?;

    Ok(WrapEnvelope::LegacyClassical {
        version: ENVELOPE_VERSION,
        eph_x25519_pk,
        nonce,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_wrap_unwrap_and_wire_round_trip() -> Result<()> {
        let kp = HybridRecipientKeypair::generate()?;
        let pk = kp.public_key()?;
        let secret = [0x5au8; WRAPPED_KEY_LEN];
        let ctx = b"ws-1:wkek-v3";

        let env = wrap_key(&pk, &secret, ctx)?;
        let encoded = env.encode();
        let decoded = WrapEnvelope::decode(&encoded)?;
        assert_eq!(env, decoded);

        let unwrapped = unwrap_key(&kp, &decoded, ctx, UnwrapPolicy::default())?;
        assert_eq!(unwrapped.as_slice(), secret.as_slice());

        // Wrong context AAD must fail closed.
        assert!(unwrap_key(&kp, &decoded, b"ws-2:wkek-v3", UnwrapPolicy::HybridOnly).is_err());
        Ok(())
    }

    #[test]
    fn rejects_low_order_x25519_points() -> Result<()> {
        let kp = HybridRecipientKeypair::generate()?;
        let mut pk = kp.public_key()?;
        let all_zero = [0u8; X25519_KEY_LEN];
        let low_order_one = {
            let mut a = [0u8; X25519_KEY_LEN];
            a[0] = 1;
            a
        };

        for bad in [all_zero, low_order_one] {
            pk.x25519_pk = bad;
            assert_eq!(
                wrap_key(&pk, &[0x11u8; WRAPPED_KEY_LEN], b"ctx"),
                Err(CryptoError::LowOrderPublicKey)
            );
        }

        // Low-order ephemeral X25519 public key rejected on unwrap.
        let good_pk = kp.public_key()?;
        let mut env = wrap_key(&good_pk, &[0x22u8; WRAPPED_KEY_LEN], b"ctx")?;
        if let WrapEnvelope::Hybrid { eph_x25519_pk, .. } = &mut env {
            *eph_x25519_pk = all_zero;
        }
        assert_eq!(
            unwrap_key(&kp, &env, b"ctx", UnwrapPolicy::HybridOnly),
            Err(CryptoError::LowOrderPublicKey)
        );
        Ok(())
    }

    #[test]
    fn rejects_mismatched_envelope_ml_kem_ek() -> Result<()> {
        let alice = HybridRecipientKeypair::generate()?;
        let bob = HybridRecipientKeypair::generate()?;
        let alice_pk = alice.public_key()?;
        let bob_pk = bob.public_key()?;

        let mut env = wrap_key(&alice_pk, &[0x33u8; WRAPPED_KEY_LEN], b"ctx")?;
        if let WrapEnvelope::Hybrid { ml_kem_ek, .. } = &mut env {
            **ml_kem_ek = bob_pk.ml_kem_ek;
        }
        assert_eq!(
            unwrap_key(&alice, &env, b"ctx", UnwrapPolicy::HybridOnly),
            Err(CryptoError::RecipientKeyMismatch)
        );
        Ok(())
    }

    #[test]
    fn hybrid_only_policy_rejects_classical_downgrade() -> Result<()> {
        assert_eq!(UnwrapPolicy::default(), UnwrapPolicy::HybridOnly);
        let kp = HybridRecipientKeypair::generate()?;
        let pk = kp.public_key()?;
        let secret = [0x77u8; WRAPPED_KEY_LEN];

        let legacy = wrap_key_legacy_classical(&pk.x25519_pk, &secret, b"ctx")?;
        let wire = legacy.encode();
        let decoded = WrapEnvelope::decode(&wire)?;

        assert_eq!(
            unwrap_key(&kp, &decoded, b"ctx", UnwrapPolicy::HybridOnly),
            Err(CryptoError::DowngradeRejected)
        );
        let allowed = unwrap_key(&kp, &decoded, b"ctx", UnwrapPolicy::AllowLegacyClassical)?;
        assert_eq!(allowed.as_slice(), secret.as_slice());
        Ok(())
    }

    #[test]
    fn single_byte_ciphertext_tamper_fails() -> Result<()> {
        let kp = HybridRecipientKeypair::generate()?;
        let pk = kp.public_key()?;
        let mut env = wrap_key(&pk, &[0x88u8; WRAPPED_KEY_LEN], b"ctx")?;
        if let WrapEnvelope::Hybrid { ciphertext, .. } = &mut env {
            ciphertext[0] ^= 0x01;
        }
        assert_eq!(
            unwrap_key(&kp, &env, b"ctx", UnwrapPolicy::HybridOnly),
            Err(CryptoError::AuthenticationFailed)
        );
        Ok(())
    }

    #[test]
    fn debug_redacts_secret_material() -> Result<()> {
        let kp = HybridRecipientKeypair::generate()?;
        let dbg = format!("{kp:?}");
        assert!(dbg.contains("REDACTED"));
        Ok(())
    }
}
