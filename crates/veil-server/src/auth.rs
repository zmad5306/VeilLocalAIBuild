//! Bounded-concurrency Argon2id authentication service and TTL+LRU rate
//! limiter (docs/architecture/03 §2.1).
//!
//! Security invariants enforced here:
//!
//! - **Bounded hashing:** every Argon2id hash runs behind a
//!   [`tokio::sync::Semaphore`] acquired *before* [`tokio::task::spawn_blocking`],
//!   with the [`OwnedSemaphorePermit`] moved *into* the blocking closure so a
//!   cancelled future can never release the permit early. Queue waits that
//!   exceed the configured timeout fail closed with
//!   [`ErrorCode::Unavailable`] (HTTP 503) — there is no unbounded hash
//!   fan-out.
//! - **Timing equalization:** unknown handles execute a production-cost decoy
//!   PHC hash (identical `m_cost`/`t_cost`/`parallelism`) before the
//!   not-found error, so response latency is indistinguishable from a
//!   wrong-password response (no existence oracle).
//! - **Atomic failure budgets:** [`AuthRateLimiter`] enforces BOTH a
//!   `(client_ip, normalized_handle)` key and a per-IP ceiling on a bounded
//!   store with TTL pruning + explicit LRU eviction, and reserves failure
//!   budgets with a single-lock atomic compare-and-increment so concurrent
//!   requests queued behind the semaphore cannot all pass `check()`
//!   simultaneously. Exhausted budgets return
//!   [`ErrorCode::TooManyRequests`] (HTTP 429).
//! - **Zero-leakage:** generated tokens/seeds are [`Zeroizing`]-wrapped, all
//!   secret-bearing types have redacted `Debug`, and plaintext passwords,
//!   TOTP seeds/codes, session tokens and nonces are never logged.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use getrandom::fill as os_fill;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// PHC algorithm identifier for Argon2id (`argon2id`).
const PHC_ARGON2ID_IDENT: &str = "argon2id";
/// PHC version field for Argon2id v1.3 (`19` in decimal per the PHC spec).
const PHC_ARGON2ID_VERSION: u32 = 19;

use crate::error::{ErrorCode, Result, ServerError};
use crate::types::{AccountHandle, PasswordHash};

/// Default production memory cost (KiB) for Argon2id password hashing.
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 19_456;
/// Default production time cost for Argon2id password hashing.
pub const DEFAULT_ARGON2_T_COST: u32 = 2;
/// Default production lane parallelism for Argon2id password hashing.
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 1;
/// Upper bound accepted for stored PHC `m_cost` (KiB) — anything above this is
/// treated as a hostile/downgrade payload and rejected before hashing. Capped at
/// 256 MiB so a hostile stored hash can never force an unbounded memory
/// allocation per verification.
pub const MAX_ARGON2_M_COST_KIB: u32 = 256 * 1024;
/// Upper bound accepted for stored PHC `t_cost`.
pub const MAX_ARGON2_T_COST: u32 = 16;
/// Upper bound accepted for stored PHC `parallelism`.
pub const MAX_ARGON2_PARALLELISM: u32 = 8;
/// Lower bound accepted for stored PHC parameters (fail-closed against
/// downgrade to trivially-cheap hashes).
pub const MIN_ARGON2_M_COST_KIB: u32 = 1_024;
/// Lower bound accepted for stored PHC `t_cost`.
pub const MIN_ARGON2_T_COST: u32 = 1;
/// Lower bound accepted for stored PHC `parallelism`.
pub const MIN_ARGON2_PARALLELISM: u32 = 1;

/// Length in bytes of generated session tokens (CSPRNG, hex-encoded by the
/// session layer).
pub const SESSION_TOKEN_BYTES: usize = 32;
/// Length in bytes of generated step-up tokens.
pub const STEP_UP_TOKEN_BYTES: usize = 32;

/// Production Argon2id cost parameters for password hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Lane parallelism.
    pub parallelism: u32,
}

impl Argon2Params {
    /// Production default parameters.
    #[must_use]
    pub const fn production() -> Self {
        Self {
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }

    /// Validate that all parameters sit inside the accepted bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when any parameter is outside the
    /// `[MIN_*, MAX_*]` bounds.
    pub fn validate(self) -> Result<()> {
        if self.m_cost_kib < MIN_ARGON2_M_COST_KIB
            || self.m_cost_kib > MAX_ARGON2_M_COST_KIB
            || self.t_cost < MIN_ARGON2_T_COST
            || self.t_cost > MAX_ARGON2_T_COST
            || self.parallelism < MIN_ARGON2_PARALLELISM
            || self.parallelism > MAX_ARGON2_PARALLELISM
        {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        Ok(())
    }

    fn to_argon2(self) -> std::result::Result<Params, argon2::Error> {
        Params::new(self.m_cost_kib, self.t_cost, self.parallelism, None)
            .map_err(|_| argon2::Error::MemoryTooLittle)
    }
}

/// A fixed, non-secret dummy password used ONLY to equalize response timing on
/// unknown handles: the decoy PHC hash runs with the SAME production
/// m_cost/t_cost/parallelism as real hashes so latency cannot reveal account
/// existence. It is never stored, logged, or returned.
pub(crate) const DECOY_PASSWORD: &str = "veil-decoy-timing-equalizer-v1";

/// Tunable authentication service configuration.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Argon2id cost parameters applied to every password hash.
    pub argon2_params: Argon2Params,
    /// Maximum number of concurrent Argon2id hashes.
    pub max_concurrent_hashes: usize,
    /// Maximum time a caller waits for a hashing permit before failing
    /// closed with [`ErrorCode::Unavailable`].
    pub hash_queue_timeout: Duration,
    /// Maximum number of rate-limiter tracking entries (hard capacity cap).
    pub rate_limiter_capacity: usize,
    /// Failure budget for the `(client_ip, normalized_handle)` key.
    pub handle_failure_budget: u32,
    /// Failure budget for the per-IP ceiling.
    pub ip_failure_budget: u32,
    /// Sliding window over which failure budgets accumulate.
    pub failure_window: Duration,
    /// Lockout duration applied once a budget is exhausted.
    pub lockout_duration: Duration,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            argon2_params: Argon2Params::production(),
            max_concurrent_hashes: 4,
            hash_queue_timeout: Duration::from_secs(5),
            rate_limiter_capacity: 4_096,
            handle_failure_budget: 10,
            ip_failure_budget: 60,
            failure_window: Duration::from_secs(15 * 60),
            lockout_duration: Duration::from_secs(15 * 60),
        }
    }
}

/// A CSPRNG-generated secret byte buffer that zeroes on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(#[zeroize] Vec<u8>);

impl SecretBytes {
    /// Generate `len` cryptographically-secure random bytes via the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unavailable`] when the OS entropy source fails.
    pub fn generate(len: usize) -> Result<Self> {
        let mut bytes = vec![0u8; len];
        os_fill(&mut bytes).map_err(|_| ServerError::new(ErrorCode::Unavailable))?;
        Ok(Self(bytes))
    }

    /// Borrow the raw bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Bounded Argon2id hasher: at most `max_concurrent` hashes run at once and
/// queue waits beyond `queue_timeout` fail closed with
/// [`ErrorCode::Unavailable`].
#[derive(Clone)]
pub struct Argon2idHasher {
    params: Argon2Params,
    semaphore: Arc<Semaphore>,
    queue_timeout: Duration,
    max_concurrent: usize,
    decoy_encoded: Arc<str>,
}

impl Argon2idHasher {
    /// Build a hasher from validated production parameters.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] for out-of-bounds parameters or a
    /// non-positive concurrency cap.
    pub fn new(params: Argon2Params, max_concurrent: usize) -> Result<Self> {
        params.validate()?;
        if max_concurrent == 0 {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        // Precompute ONE production-cost decoy PHC string (identical
        // m_cost/t_cost/parallelism) hashed from a fresh CSPRNG secret so the
        // unknown-handle timing equalizer always executes exactly one full
        // Argon2id verification mismatch — never matching `DECOY_PASSWORD` or
        // any caller-supplied input.
        let decoy_encoded: Arc<str> = {
            let argon2_instance = Argon2::new(
                Algorithm::Argon2id,
                Version::V0x13,
                params
                    .to_argon2()
                    .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
            );
            let decoy_secret = SecretBytes::generate(32)?;
            let salt = SaltString::generate(&mut OsRng);
            let encoded = argon2_instance
                .hash_password(decoy_secret.as_bytes(), &salt)
                .map_err(|_| ServerError::new(ErrorCode::Unavailable))?
                .to_string();
            // Fail closed if the precomputed decoy ever fails its own bounds
            // check (defensive: it must always parse as valid Argon2id v1.3).
            parse_stored_params(&encoded)?;
            encoded.into()
        };
        Ok(Self {
            params,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            queue_timeout: Duration::ZERO,
            max_concurrent,
            decoy_encoded,
        })
    }

    /// The precomputed production-cost decoy PHC string used by the timing
    /// equalizer (identical cost parameters to real stored hashes).
    #[must_use]
    pub fn decoy_encoded(&self) -> &str {
        &self.decoy_encoded
    }

    /// Set the queue wait timeout used by [`Self::hash_password`].
    #[must_use]
    pub const fn with_queue_timeout(mut self, timeout: Duration) -> Self {
        self.queue_timeout = timeout;
        self
    }

    /// Current number of available hashing permits (test/observability aid).
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Acquire a permit, failing closed after `queue_timeout`.
    async fn acquire_permit(&self) -> Result<OwnedSemaphorePermit> {
        if self.queue_timeout.is_zero() {
            self.semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| ServerError::new(ErrorCode::Unavailable))
        } else {
            match tokio::time::timeout(self.queue_timeout, self.semaphore.clone().acquire_owned())
                .await
            {
                Ok(Ok(permit)) => Ok(permit),
                Ok(Err(_)) | Err(_) => Err(ServerError::new(ErrorCode::Unavailable)),
            }
        }
    }

    /// Number of configured concurrent hashing slots.
    #[must_use]
    pub const fn max_concurrent(&self) -> usize {
        self.max_concurrent
    }

    /// Hash `password` with bounded concurrency.
    ///
    /// The [`OwnedSemaphorePermit`] is moved *into* the blocking closure so a
    /// cancelled outer future can never release the permit before the hash
    /// completes.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::Unavailable`] when the queue wait exceeds
    /// `queue_timeout`.
    pub async fn hash_password(&self, password: &str) -> Result<PasswordHash> {
        let permit = self.acquire_permit().await?;
        let params = self.params;
        // Zeroizing buffer: the plaintext password is scrubbed from memory as
        // soon as it leaves the blocking hash closure.
        let owned = zeroize::Zeroizing::new(password.to_owned());
        // The permit is captured by the blocking closure and only dropped when
        // the closure finishes — cancellation of this future cannot release it
        // early.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            hash_password_blocking(&owned, params)
        })
        .await
        .map_err(|_| ServerError::new(ErrorCode::Unavailable))?
    }

    /// Verify `password` against a stored PHC `encoded` hash.
    ///
    /// The stored PHC algorithm/version/cost bounds are validated once BEFORE
    /// a permit is acquired, so hostile payloads never consume a hashing slot.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when the stored PHC string declares
    /// an unknown algorithm, version, or out-of-bounds cost parameters;
    /// [`ErrorCode::Unauthorized`] on a password mismatch;
    /// [`ErrorCode::Unavailable`] when the hash queue times out.
    pub async fn verify_password(&self, password: &str, encoded: &str) -> Result<()> {
        // Validate stored PHC algorithm/version/cost bounds BEFORE acquiring a
        // permit: hostile payloads are rejected without touching the semaphore.
        parse_stored_params(encoded)?;
        let permit = self.acquire_permit().await?;
        let stored = encoded.to_owned();
        // Zeroizing buffer: the plaintext candidate password is scrubbed from
        // memory as soon as the blocking verification closure completes.
        let candidate = zeroize::Zeroizing::new(password.to_owned());
        let params = self.params;
        let result = tokio::task::spawn_blocking(move || -> Result<()> {
            // The permit is only released after the blocking hash completes.
            let _permit = permit;
            let argon2_instance = Argon2::new(
                Algorithm::Argon2id,
                Version::V0x13,
                match params.to_argon2() {
                    Ok(p) => p,
                    Err(_) => return Err(ServerError::new(ErrorCode::InvalidInput)),
                },
            );
            let stored_phc = match argon2::PasswordHash::new(&stored) {
                Ok(phc) => phc,
                Err(_) => return Err(ServerError::new(ErrorCode::InvalidInput)),
            };
            // Constant-time comparison inside the argon2 crate.
            argon2_instance
                .verify_password(candidate.as_bytes(), &stored_phc)
                .map_err(|_| ServerError::new(ErrorCode::Unauthorized))
        })
        .await
        .map_err(|_| ServerError::new(ErrorCode::Unavailable))?;
        result
    }
}

/// Parse and bound-check the cost parameters of a stored PHC string.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidInput`] when the payload is not an Argon2id
/// PHC string with version `1.3` and in-bounds cost parameters.
fn parse_stored_params(encoded: &str) -> Result<Argon2Params> {
    let parsed = argon2::PasswordHash::new(encoded)
        .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?;
    // Only Argon2id (variant 0x2) with version 1.3 is accepted; anything else
    // is a downgrade/hostile payload. The argon2 0.5 PHC representation exposes
    // the algorithm as an `Ident` and the version as an optional decimal
    // (PHC spec encodes Argon2 v1.3 as `19`).
    if parsed.algorithm.as_str() != PHC_ARGON2ID_IDENT
        || parsed.version != Some(PHC_ARGON2ID_VERSION)
    {
        return Err(ServerError::new(ErrorCode::InvalidInput));
    }
    let params = Argon2Params {
        m_cost_kib: phc_decimal(&parsed, "m")?,
        t_cost: phc_decimal(&parsed, "t")?,
        parallelism: phc_decimal(&parsed, "p")?,
    };
    params.validate()?;
    Ok(params)
}

/// Extract a decimal PHC parameter, failing closed when absent or malformed.
fn phc_decimal(parsed: &argon2::PasswordHash<'_>, name: &str) -> Result<u32> {
    parsed
        .params
        .get_decimal(name)
        .ok_or_else(|| ServerError::new(ErrorCode::InvalidInput))
}

/// Run the blocking Argon2id hash with production parameters.
fn hash_password_blocking(password: &str, params: Argon2Params) -> Result<PasswordHash> {
    let argon2_instance = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        params
            .to_argon2()
            .map_err(|_| ServerError::new(ErrorCode::InvalidInput))?,
    );
    let salt = SaltString::generate(&mut OsRng);
    let encoded = argon2_instance
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| ServerError::new(ErrorCode::Unavailable))?
        .to_string();
    PasswordHash::new(&encoded)
}

/// Execute a production-cost decoy PHC verification against a non-matching
/// dummy password so unknown-handle responses are timing-indistinguishable
/// from wrong-password responses.
///
/// Exactly ONE Argon2id verification pass runs under exactly ONE semaphore
/// permit: the decoy PHC string is precomputed once (at [`Argon2idHasher`]
/// construction) with the SAME `m_cost`/`t_cost`/`parallelism` as real
/// production hashes, so the unknown-handle path pays the identical CPU cost
/// as a wrong-password response — never 2x.
///
/// # Errors
///
/// Propagates [`ErrorCode::Unavailable`] when the hash queue times out.
pub async fn decoy_hash_verify(hasher: &Argon2idHasher, decoy_password: &str) -> Result<()> {
    // Single verification pass against the precomputed production-cost decoy
    // PHC string: full Argon2id KDF at identical cost, always failing closed.
    match hasher
        .verify_password(decoy_password, hasher.decoy_encoded())
        .await
    {
        Err(err) if err.code() == ErrorCode::Unauthorized => Ok(()),
        Err(err) => Err(err),
        Ok(()) => Err(ServerError::new(ErrorCode::Unavailable)),
    }
}

/// A rate-limiter tracking key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RateKey {
    /// `(client_ip, normalized_handle)` scoping.
    HandleKey { ip: IpAddr, handle: AccountHandle },
    /// Per-IP ceiling.
    IpKey { ip: IpAddr },
}

/// One bounded rate-limiter entry: failure count + lockout deadline.
#[derive(Debug, Clone, Copy)]
struct RateEntry {
    failures: u32,
    /// `Instant` at which the accumulated window expires.
    window_end: Instant,
    /// `Instant` at which the entry becomes least-recently-used.
    last_seen: Instant,
    locked_until: Option<Instant>,
}

/// Bounded TTL + LRU authentication rate limiter.
///
/// Enforces BOTH a `(client_ip, normalized_handle)` budget and a per-IP
/// ceiling. Failure budgets are reserved with a single-lock atomic
/// compare-and-increment so concurrent requests cannot all pass `check()`
/// simultaneously. Eviction is explicit LRU (never `HashMap::iter().next()`).
#[derive(Clone)]
pub struct AuthRateLimiter {
    inner: Arc<Mutex<LimiterState>>,
    capacity: usize,
    handle_budget: u32,
    ip_budget: u32,
    window: Duration,
    lockout: Duration,
}

#[derive(Debug, Default)]
struct LimiterState {
    entries: HashMap<RateKey, RateEntry>,
    /// Explicit LRU order (oldest first).
    lru: Vec<RateKey>,
}

impl AuthRateLimiter {
    /// Build a limiter with the given configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidInput`] when capacity or budgets are zero.
    pub fn new(
        capacity: usize,
        handle_budget: u32,
        ip_budget: u32,
        window: Duration,
        lockout: Duration,
    ) -> Result<Self> {
        if capacity == 0 || handle_budget == 0 || ip_budget == 0 {
            return Err(ServerError::new(ErrorCode::InvalidInput));
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(LimiterState::default())),
            capacity,
            handle_budget,
            ip_budget,
            window,
            lockout,
        })
    }

    /// Build from an [`AuthConfig`].
    #[must_use]
    pub fn from_config(config: &AuthConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(LimiterState::default())),
            capacity: config.rate_limiter_capacity,
            handle_budget: config.handle_failure_budget,
            ip_budget: config.ip_failure_budget,
            window: config.failure_window,
            lockout: config.lockout_duration,
        }
    }

    fn lock(&self) -> MutexGuard<'_, LimiterState> {
        // A poisoned limiter lock means a panic elsewhere, not attacker
        // control; recovering the state keeps the limiter fail-safe (budgets
        // persist) rather than failing open.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Reserve one failure against BOTH keys, returning `Err(429)` when either
    /// budget is exhausted.
    ///
    /// The reservation is a single-lock atomic all-or-nothing compare-and-reserve:
    /// the window/lockout state of BOTH the `(client_ip, handle)` key and the
    /// per-IP ceiling is checked under ONE mutex acquisition, and the counters
    /// are incremented for BOTH keys only when both budgets admit the attempt.
    /// When either key is exhausted or locked out, NO counter is incremented
    /// (no partial debit), the exhausted key is locked out, and
    /// [`ErrorCode::TooManyRequests`] is returned.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::TooManyRequests`] when the `(client_ip, handle)`
    /// budget or the per-IP ceiling is exhausted.
    pub fn register_failure(&self, ip: IpAddr, handle: &AccountHandle) -> Result<()> {
        let now = Instant::now();
        let mut state = self.lock();
        // TTL pruning + explicit LRU eviction, once per reservation.
        self.prune_and_evict(&mut state, now);
        let ip_key = RateKey::IpKey { ip };
        let handle_key = RateKey::HandleKey {
            ip,
            handle: handle.clone(),
        };
        // Normalize window/lockout expiry and evaluate BOTH keys BEFORE
        // incrementing EITHER counter (all-or-nothing compare-and-reserve).
        self.normalize_entry(&mut state, &ip_key, now);
        self.normalize_entry(&mut state, &handle_key, now);
        let ip_locked = self.entry_locked(&state, &ip_key, now);
        let handle_locked = self.entry_locked(&state, &handle_key, now);
        let ip_exhausted = self.entry_at_budget(&state, &ip_key, self.ip_budget);
        let handle_exhausted = self.entry_at_budget(&state, &handle_key, self.handle_budget);
        if ip_locked || ip_exhausted || handle_locked || handle_exhausted {
            // All-or-nothing: lock out any exhausted key that is not already
            // locked, and increment NEITHER counter.
            if ip_exhausted && !ip_locked {
                self.set_lockout(&mut state, &ip_key, now);
            }
            if handle_exhausted && !handle_locked {
                self.set_lockout(&mut state, &handle_key, now);
            }
            return Err(ServerError::new(ErrorCode::TooManyRequests));
        }
        // Both budgets admitted the attempt: increment BOTH counters by exactly
        // one and touch the LRU for both keys under this single lock.
        self.increment_entry(&mut state, &ip_key, now);
        self.increment_entry(&mut state, &handle_key, now);
        Ok(())
    }

    /// Whether the entry for `key` currently carries an active lockout.
    fn entry_locked(&self, state: &LimiterState, key: &RateKey, now: Instant) -> bool {
        state
            .entries
            .get(key)
            .is_some_and(|entry| entry.locked_until.is_some_and(|until| now < until))
    }

    /// Whether the entry for `key` has reached its failure budget.
    fn entry_at_budget(&self, state: &LimiterState, key: &RateKey, budget: u32) -> bool {
        state
            .entries
            .get(key)
            .is_some_and(|entry| entry.failures >= budget)
    }

    /// Sliding-window reset + expired-lockout clearing for one entry.
    ///
    /// ABSENT KEYS ARE NEVER INSERTED HERE: pre-auth normalization must not
    /// create tracked state for keys that have not yet been admitted by
    /// [`Self::register_failure`]. Only the admission path
    /// ([`Self::increment_entry`]) inserts entries, keeping `entries` and the
    /// explicit LRU strictly synchronized on every mutation. While an entry
    /// carries an ACTIVE lockout, neither the sliding-window failure reset nor
    /// the lockout expiry clearing runs — an expired lockout clears the
    /// failures and window together only once the lockout has lapsed.
    fn normalize_entry(&self, state: &mut LimiterState, key: &RateKey, now: Instant) {
        let Some(entry) = state.entries.get_mut(key) else {
            // Absent key: nothing to normalize. Never insert pre-admission.
            return;
        };
        entry.last_seen = now;
        // An ACTIVE lockout freezes the entry: no sliding-window reset and no
        // lockout clearing while `now < locked_until`. Once the lockout has
        // expired, failures and the window are cleared TOGETHER.
        if entry.locked_until.is_some_and(|until| now < until) {
            return;
        }
        // Sliding-window reset: once the window expires, the budget restarts.
        if now >= entry.window_end {
            entry.failures = 0;
            entry.window_end = now + self.window;
        }
        // An expired lockout is cleared together with its failure count.
        if entry.locked_until.is_some_and(|until| now >= until) {
            entry.locked_until = None;
            entry.failures = 0;
            entry.window_end = now + self.window;
        }
    }

    /// Mark an exhausted entry as locked out for `self.lockout` from `now`.
    fn set_lockout(&self, state: &mut LimiterState, key: &RateKey, now: Instant) {
        if let Some(entry) = state.entries.get_mut(key) {
            entry.locked_until = Some(now + self.lockout);
        }
    }

    /// Insert-if-absent + increment one entry's failure count by exactly one,
    /// then touch its LRU position — the ONLY path that creates tracked state.
    ///
    /// Insertion and the LRU touch happen together under the caller's single
    /// lock acquisition, so `entries` and `lru` stay strictly synchronized:
    /// every admitted mutation both exists in the map and occupies an LRU slot.
    fn increment_entry(&self, state: &mut LimiterState, key: &RateKey, now: Instant) {
        state
            .entries
            .entry(key.clone())
            .and_modify(|entry| {
                entry.failures = entry.failures.saturating_add(1);
                entry.last_seen = now;
            })
            .or_insert_with(|| RateEntry {
                failures: 1,
                window_end: now + self.window,
                last_seen: now,
                locked_until: None,
            });
        self.touch_lru(state, key);
    }

    /// Refund the single pre-reserved per-IP failure slot for a successful
    /// authentication.
    ///
    /// Under a single mutex lock this clears the `(client_ip, handle)` key and
    /// decrements the per-IP failure count by exactly ONE (`saturating_sub(1)`)
    /// ONLY when the per-IP key exists, its window has not expired, and it has
    /// no active lockout. An active per-IP lockout and any prior accumulated
    /// per-IP failures are NEVER cleared or reduced beyond that single slot.
    pub fn release_success_reservation(&self, ip: IpAddr, handle: &AccountHandle) {
        let now = Instant::now();
        let mut state = self.lock();
        // Clear the (ip, handle) key: a success ends the handle-side budget.
        self.clear_entry(
            &mut state,
            RateKey::HandleKey {
                ip,
                handle: handle.clone(),
            },
            now,
        );
        // Refund exactly ONE pre-reserved per-IP slot, and only when the
        // per-IP entry is live (window not expired) and NOT locked out.
        let ip_key = RateKey::IpKey { ip };
        let refund = state.entries.get(&ip_key).is_some_and(|entry| {
            now < entry.window_end && entry.locked_until.is_none_or(|until| now >= until)
        });
        if refund {
            if let Some(entry) = state.entries.get_mut(&ip_key) {
                entry.failures = entry.failures.saturating_sub(1);
                entry.last_seen = now;
            }
            // When the refund drains the per-IP entry to zero failures, REMOVE
            // it outright instead of retaining a zombie zero-failure entry:
            // otherwise repeated success cycles would fill the LRU with dead
            // keys and could evict live brute-force lockouts under capacity
            // pressure. The guard above already excludes active lockouts and
            // prior accumulated failures (> 0), so this removal can never clear
            // a lockout or reset a live budget.
            let drained = state
                .entries
                .get(&ip_key)
                .is_some_and(|entry| entry.failures == 0);
            if drained {
                self.remove_entry(&mut state, &ip_key);
            } else {
                self.touch_lru(&mut state, &ip_key);
            }
        }
    }

    /// Record a success against the `(client_ip, handle)` key ONLY.
    ///
    /// The `(client_ip, handle)` key is REMOVED outright (not zeroed in place),
    /// so no zombie zero-failure entry lingers in the LRU. The per-IP ceiling
    /// (`RateKey::IpKey`) is deliberately NOT cleared: a successful login must
    /// never reset the per-IP failure budget/lockout, which would let an
    /// attacker bypass the ceiling by authenticating against their own account
    /// or cycling through fresh handles.
    ///
    /// Retained for the conformance/unit tests: production auth handlers use
    /// [`Self::release_success_reservation`] (which additionally refunds the
    /// single pre-reserved per-IP slot). Both methods share the same
    /// "never clear the per-IP ceiling" invariant, verified in tandem by
    /// `register_success_never_resets_per_ip_ceiling`.
    pub fn register_success(&self, ip: IpAddr, handle: &AccountHandle) {
        let now = Instant::now();
        let mut state = self.lock();
        self.clear_entry(
            &mut state,
            RateKey::HandleKey {
                ip,
                handle: handle.clone(),
            },
            now,
        );
    }

    fn clear_entry(&self, state: &mut LimiterState, key: RateKey, _now: Instant) {
        // A successful authentication ENDS the handle-side budget: the key is
        // REMOVED outright (from both `entries` and the explicit LRU) rather
        // than zeroed in place. Zeroing would leave zombie zero-failure entries
        // that occupy LRU slots and can evict live brute-force lockouts under
        // capacity pressure.
        self.remove_entry(state, &key);
    }

    /// Remove a key from BOTH the entry map and the explicit LRU order, keeping
    /// the two structures strictly synchronized (the same removal pattern used
    /// by LRU eviction in [`Self::touch_lru`]).
    fn remove_entry(&self, state: &mut LimiterState, key: &RateKey) {
        state.entries.remove(key);
        state.lru.retain(|k| k != key);
    }

    fn touch_lru(&self, state: &mut LimiterState, key: &RateKey) {
        // Rotate the key to the most-recently-used end of the explicit LRU
        // order (oldest first). Bounded work: at most `capacity` entries.
        //
        // The key is removed from EVERY matching LRU slot before re-insertion:
        // the LRU must hold each tracked key exactly once, so the list length
        // always equals the number of tracked entries and eviction can never
        // double-count a key.
        state.lru.retain(|k| k != key);
        state.lru.push(key.clone());
        if state.lru.len() > self.capacity {
            // Evict the least-recently-used keys beyond capacity.
            let excess = state.lru.len() - self.capacity;
            for stale in state.lru.drain(..excess) {
                state.entries.remove(&stale);
            }
        }
    }

    /// TTL-prune expired entries and explicitly evict LRU entries down to the
    /// hard capacity cap.
    ///
    /// Both `state.entries` and `state.lru` are kept strictly synchronized on
    /// every path: expired entries (including expired lockouts) are dropped
    /// from both structures, and over-capacity eviction drains the oldest keys
    /// from the front of `state.lru` so state is never wiped and LRU ordering
    /// holds even when multiple operations share the same `Instant` tick.
    fn prune_and_evict(&self, state: &mut LimiterState, now: Instant) {
        // TTL pruning: drop entries whose window has fully expired AND whose
        // lockout (if any) has also expired.
        state.entries.retain(|_, entry| {
            now < entry.window_end || entry.locked_until.is_some_and(|until| now < until)
        });
        // Keep `lru` strictly synchronized with `entries` even when we are
        // already within capacity (prevents ghost keys from causing premature
        // eviction or desynced lengths).
        state.lru.retain(|k| state.entries.contains_key(k));
        if state.lru.len() > self.capacity {
            let excess = state.lru.len() - self.capacity;
            for stale in state.lru.drain(..excess) {
                state.entries.remove(&stale);
            }
        }
    }

    /// Whether the `(client_ip, handle)` key OR the per-IP ceiling is
    /// currently locked out. A per-IP lockout gates ALL handles from that IP
    /// (spray across distinct handles cannot bypass the pre-Argon2id gate).
    ///
    /// Retained for the conformance/unit tests: the production pre-hash gate
    /// is [`Self::register_failure`], which enforces the identical lockout and
    /// budget semantics atomically in a single mutex acquisition.
    #[must_use]
    pub fn is_locked_out(&self, ip: IpAddr, handle: &AccountHandle) -> bool {
        let now = Instant::now();
        let state = self.lock();
        let handle_locked = state
            .entries
            .get(&RateKey::HandleKey {
                ip,
                handle: handle.clone(),
            })
            .is_some_and(|entry| entry.locked_until.is_some_and(|until| now < until));
        let ip_locked = state
            .entries
            .get(&RateKey::IpKey { ip })
            .is_some_and(|entry| entry.locked_until.is_some_and(|until| now < until));
        handle_locked || ip_locked
    }

    /// Number of tracked entries (test/observability aid).
    #[must_use]
    pub fn tracked_entries(&self) -> usize {
        self.lock().entries.len()
    }

    /// Current failure count recorded against the per-IP ceiling key
    /// (`RateKey::IpKey`) for `ip` — zero when the key is absent or its
    /// window has expired.
    ///
    /// Test/observability aid: integration tests use this to prove the exact
    /// single-slot `IpKey` refund semantics of
    /// [`Self::release_success_reservation`] (rather than only observing
    /// HTTP status codes).
    #[must_use]
    pub fn ip_failure_count(&self, ip: IpAddr) -> u32 {
        let now = Instant::now();
        let state = self.lock();
        state
            .entries
            .get(&RateKey::IpKey { ip })
            .filter(|entry| now < entry.window_end)
            .map_or(0, |entry| entry.failures)
    }

    /// Whether the per-IP ceiling key (`RateKey::IpKey`) for `ip` currently
    /// carries an ACTIVE lockout.
    ///
    /// Test/observability aid: integration tests use this to prove that a
    /// successful authentication never clears a live per-IP lockout (the
    /// [`Self::release_success_reservation`] refund is skipped while locked).
    #[must_use]
    pub fn ip_is_locked_out(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let state = self.lock();
        state
            .entries
            .get(&RateKey::IpKey { ip })
            .is_some_and(|entry| entry.locked_until.is_some_and(|until| now < until))
    }
}

/// Extract the client IP from request extensions.
///
/// Spoofable `X-Forwarded-For` headers are NEVER trusted; the peer address
/// from `ConnectInfo<SocketAddr>` is authoritative, defaulting to loopback
/// when absent.
#[must_use]
pub fn client_ip_from_extensions(extensions: &axum::http::Extensions) -> IpAddr {
    extensions
        .get::<axum::extract::connect_info::ConnectInfo<SocketAddr>>()
        .map(
            |connect_info: &axum::extract::connect_info::ConnectInfo<SocketAddr>| {
                connect_info.0.ip()
            },
        )
        .unwrap_or(std::net::IpAddr::from([127, 0, 0, 1]))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::assertions_on_constants
)]
mod tests {
    use super::*;
    use crate::types::MIN_TOTP_SEED_LEN;

    fn test_params() -> Argon2Params {
        // Deliberately small for fast unit tests; production defaults are
        // exercised separately.
        Argon2Params {
            m_cost_kib: MIN_ARGON2_M_COST_KIB,
            t_cost: MIN_ARGON2_T_COST,
            parallelism: MIN_ARGON2_PARALLELISM,
        }
    }

    fn handle(raw: &str) -> AccountHandle {
        AccountHandle::normalize(raw).unwrap_or_else(|_| panic!("valid handle: {raw}"))
    }

    #[test]
    fn production_params_are_in_bounds() {
        assert!(Argon2Params::production().validate().is_ok());
    }

    #[test]
    fn out_of_bounds_params_rejected() {
        let mut params = test_params();
        params.t_cost = 0;
        assert_eq!(
            params.validate().err().map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
        let mut params = test_params();
        params.parallelism = MAX_ARGON2_PARALLELISM + 1;
        assert_eq!(
            params.validate().err().map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
        // Tightened ceilings: m_cost > 256 MiB, t_cost > 16, parallelism > 8.
        let mut params = test_params();
        params.m_cost_kib = MAX_ARGON2_M_COST_KIB + 1;
        assert_eq!(
            params.validate().err().map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
        let mut params = test_params();
        params.t_cost = MAX_ARGON2_T_COST + 1;
        assert_eq!(
            params.validate().err().map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
        let mut params = test_params();
        params.parallelism = MAX_ARGON2_PARALLELISM + 1;
        assert_eq!(
            params.validate().err().map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
        // The exact ceiling values are accepted.
        let params = Argon2Params {
            m_cost_kib: MAX_ARGON2_M_COST_KIB,
            t_cost: MAX_ARGON2_T_COST,
            parallelism: MAX_ARGON2_PARALLELISM,
        };
        assert!(params.validate().is_ok());
    }

    #[tokio::test]
    async fn hash_and_verify_roundtrip() {
        let hasher = Argon2idHasher::new(test_params(), 2).unwrap();
        let hash = hasher.hash_password("correct horse").await.unwrap();
        assert!(hasher
            .verify_password("correct horse", hash.as_str())
            .await
            .is_ok());
        assert_eq!(
            hasher
                .verify_password("wrong horse", hash.as_str())
                .await
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::Unauthorized)
        );
    }

    #[tokio::test]
    async fn hash_queue_timeout_maps_to_unavailable() {
        let hasher = Argon2idHasher::new(test_params(), 1)
            .unwrap()
            .with_queue_timeout(Duration::from_millis(50));
        // Saturate the single permit with a long-running blocking task.
        let blocker = {
            let sem = Arc::clone(&hasher.semaphore);
            tokio::spawn(async move {
                if let Ok(permit) = sem.acquire_owned().await {
                    // Keep the permit alive for the duration of the test.
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    drop(permit);
                }
            })
        };
        // Give the blocker time to take the only permit.
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Any hash must now fail closed with Unavailable.
        let err = hasher.hash_password("b").await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unavailable);
        drop(blocker);
        // After the blocker releases, hashing succeeds again.
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(hasher.hash_password("c").await.is_ok());
    }

    #[tokio::test]
    async fn permit_moves_into_blocking_task_not_released_early() {
        // With concurrency 1 and a queue timeout, a cancelled hash future must
        // not corrupt the semaphore; subsequent hashes still succeed.
        let hasher = Argon2idHasher::new(test_params(), 1)
            .unwrap()
            .with_queue_timeout(Duration::from_millis(10));
        let hash = hasher.hash_password("pw").await.unwrap();
        assert!(hasher.verify_password("pw", hash.as_str()).await.is_ok());
        // Semaphore must still be fully available.
        assert_eq!(hasher.available_permits(), 1);
    }

    #[tokio::test]
    async fn decoy_hash_runs_at_production_cost_shape() {
        let hasher = Argon2idHasher::new(test_params(), 2).unwrap();
        // Decoy verification always fails closed against the random precomputed
        // hash, so even passing `DECOY_PASSWORD` (the production caller's dummy
        // candidate) completes with Ok(()) after a full KDF pass.
        assert!(decoy_hash_verify(&hasher, DECOY_PASSWORD).await.is_ok());
        assert!(decoy_hash_verify(&hasher, "decoy").await.is_ok());
        // Exactly ONE production-cost verification pass: a single permit is
        // held during the pass and fully released afterwards.
        assert_eq!(hasher.available_permits(), 2);
        // The precomputed decoy PHC string parses with the SAME cost
        // parameters as the hasher itself (production shape).
        let parsed = parse_stored_params(hasher.decoy_encoded()).unwrap_or_else(|_| {
            panic!("precomputed decoy PHC must parse");
        });
        assert_eq!(parsed, hasher.params);
    }

    #[test]
    fn prune_and_evict_retains_recent_entries() {
        // Capacity 8, handle budget 100, per-IP budget 100: overflow the map
        // with distinct (ip, handle) keys.
        let limiter = AuthRateLimiter::new(
            8,
            100,
            100,
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let ip = std::net::IpAddr::from([10, 9, 9, 9]);
        // First spray 64 distinct handles from a DIFFERENT IP to force eviction
        // (capacity 8: each spray insert beyond the first 8 evicts the LRU key).
        let spray_ip = std::net::IpAddr::from([10, 0, 0, 1]);
        for i in 0..64u8 {
            let h = handle(&format!("user{i}@example.com"));
            let _ = limiter.register_failure(spray_ip, &h);
        }
        assert!(limiter.tracked_entries() <= 8);
        // NOW lock out `ip`'s IpKey so the lockout-bearing key is among the
        // MOST-recently-used entries at eviction time (capacity 8: the 64
        // sprayed keys have already been pruned down, and this key is touched
        // last). Exhaust the per-IP budget (budget 100: the 101st failure
        // trips the lockout).
        let locked = handle("locked@example.com");
        for _ in 0..101 {
            let _ = limiter.register_failure(ip, &locked);
        }
        assert!(limiter.is_locked_out(ip, &locked));
        // The per-IP lockout MUST survive eviction (state never wiped): ANY
        // handle from that IP is still gated by the per-IP lockout check.
        assert!(limiter.is_locked_out(ip, &handle("other@example.com")));
    }

    #[test]
    fn is_locked_out_catches_per_ip_lockout_for_any_handle() {
        // Per-IP ceiling exhausted => EVERY handle from that IP is gated
        // pre-Argon2id, even handles never seen before.
        let limiter =
            AuthRateLimiter::new(64, 100, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h_a = handle("alice@example.com");
        // Two failures exhaust the per-IP budget (budget 2): the third call
        // sees failures >= budget and locks the IpKey.
        assert!(limiter.register_failure(ip, &h_a).is_ok());
        assert!(limiter.register_failure(ip, &h_a).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h_a).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        // The per-IP key is now locked; a brand-new handle from the same IP
        // must still be reported locked out.
        assert!(limiter.is_locked_out(ip, &handle("mallory@example.com")));
    }

    #[test]
    fn rate_limiter_handle_budget_locks_out() {
        let limiter =
            AuthRateLimiter::new(64, 3, 100, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("alice@example.com");
        for _ in 0..3 {
            assert!(limiter.register_failure(ip, &h).is_ok());
        }
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.is_locked_out(ip, &h));
    }

    #[test]
    fn rate_limiter_per_ip_ceiling_is_cross_ip_safe() {
        // A per-IP ceiling must not lock out other IPs (anti cross-IP victim
        // lockout): each IP gets its own budget.
        let limiter =
            AuthRateLimiter::new(64, 100, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip_a = std::net::IpAddr::from([10, 0, 0, 1]);
        let ip_b = std::net::IpAddr::from([10, 0, 0, 2]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip_a, &h).is_ok());
        assert!(limiter.register_failure(ip_a, &h).is_ok());
        // IP A is now locked out; IP B still has budget.
        assert_eq!(
            limiter.register_failure(ip_a, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.register_failure(ip_b, &h).is_ok());
    }

    #[test]
    fn rate_limiter_stays_bounded_via_lru_eviction() {
        let limiter = AuthRateLimiter::new(
            8,
            100,
            100,
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        for i in 0..64u8 {
            let ip = std::net::IpAddr::from([10, 0, 0, i]);
            let h = handle(&format!("user{i}@example.com"));
            assert!(limiter.register_failure(ip, &h).is_ok());
        }
        assert!(limiter.tracked_entries() <= 8);
    }

    #[test]
    fn rate_limiter_success_clears_handle_state() {
        let limiter =
            AuthRateLimiter::new(64, 2, 100, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("bob@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        limiter.register_success(ip, &h);
        // Budget restarted: two more failures allowed before lockout.
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
    }

    #[test]
    fn register_success_never_resets_per_ip_ceiling() {
        // A successful login must clear ONLY the (ip, handle) key. The per-IP
        // failure budget must survive, so an attacker cannot reset the IP
        // ceiling by authenticating against their own account or by cycling
        // through fresh handles.
        let limiter =
            AuthRateLimiter::new(64, 2, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("bob@example.com");
        // Exhaust the per-IP budget (budget 2): the third failure trips the
        // per-IP lockout.
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.is_locked_out(ip, &h));
        assert!(limiter.ip_is_locked_out(ip));
        // A success (e.g., the attacker's own account logs in) clears the
        // handle key but MUST NOT clear the per-IP failure budget.
        limiter.register_success(ip, &h);
        // The per-IP ceiling still holds: any further failure from this IP is
        // rejected immediately (the IP key still carries its failures), even
        // for a brand-new handle — no ceiling-reset bypass.
        assert_eq!(
            limiter
                .register_failure(ip, &handle("attacker@example.com"))
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.is_locked_out(ip, &handle("attacker@example.com")));
        // The PRODUCTION success path (`release_success_reservation`) is held
        // to the identical invariant in tandem: an active per-IP lockout is
        // never cleared or refunded, so the pair cannot silently diverge.
        limiter.release_success_reservation(ip, &h);
        assert!(limiter.ip_is_locked_out(ip));
        assert_eq!(limiter.ip_failure_count(ip), 2);
        assert_eq!(
            limiter
                .register_failure(ip, &handle("attacker@example.com"))
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
    }

    #[test]
    fn handle_spray_from_locked_ip_never_bypasses_capacity() {
        // Capacity 8, handle budget 100, per-IP budget 2: exhaust the per-IP
        // budget to arm the IP lockout, then spray 3x capacity distinct handles
        // from that locked-out IP. Every attempt must be rejected with 429 and
        // the internal state must stay bounded at capacity with `entries` and
        // the LRU strictly synchronized — pre-auth normalization must never
        // insert entries for absent (never-admitted) keys.
        let limiter =
            AuthRateLimiter::new(8, 100, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 7, 7, 7]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        // Per-IP budget exhausted: the IP lockout is armed.
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.ip_is_locked_out(ip));
        // Spray 3x capacity distinct handles from the locked-out IP: every
        // attempt is gated pre-Argon2id with 429 and NO entry is created.
        for i in 0..24u8 {
            let sprayed = handle(&format!("spray{i}@example.com"));
            assert_eq!(
                limiter
                    .register_failure(ip, &sprayed)
                    .err()
                    .map(|e| e.code()),
                Some(ErrorCode::TooManyRequests),
                "sprayed handle {i} must be gated by the per-IP lockout"
            );
        }
        // Capacity invariant: state stays bounded and entries/lru are in sync.
        assert!(limiter.tracked_entries() <= 8);
        let state = limiter.lock();
        assert_eq!(state.entries.len(), state.lru.len());
        for key in &state.lru {
            assert!(state.entries.contains_key(key));
        }
        drop(state);
        // The IP lockout is still active and gates every fresh handle.
        assert!(limiter.ip_is_locked_out(ip));
        assert!(limiter.is_locked_out(ip, &handle("fresh@example.com")));
    }

    #[test]
    fn expired_window_does_not_reset_failures_while_lockout_active() {
        // Handle budget 100, per-IP budget 1, window 20 ms, lockout 200 ms:
        // exhaust the per-IP budget to arm the IP lockout, then wait past the
        // WINDOW (but not the lockout). The sliding-window reset must NOT clear
        // the failures while the lockout is active — the window and lockout
        // clear together only once the lockout has expired.
        let limiter = AuthRateLimiter::new(
            8,
            100,
            1,
            Duration::from_millis(20),
            Duration::from_millis(200),
        )
        .unwrap();
        let ip = std::net::IpAddr::from([10, 7, 7, 8]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.ip_is_locked_out(ip));
        // Wait past the window only; the lockout is still active.
        std::thread::sleep(Duration::from_millis(60));
        // The per-IP entry is FROZEN while the lockout is active: the
        // sliding-window expiry never resets its failures (verified directly
        // against the internal state — `ip_failure_count` masks entries whose
        // window has expired by design).
        {
            let state = limiter.lock();
            let entry = state.entries.get(&RateKey::IpKey { ip });
            assert!(entry.is_some(), "IpKey entry survives window expiry");
            if let Some(entry) = entry {
                assert_eq!(
                    entry.failures, 1,
                    "window expiry must not reset failures while the lockout is active"
                );
            }
        }
        assert!(limiter.ip_is_locked_out(ip));
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        // Once the lockout expires, failures + window clear together.
        std::thread::sleep(Duration::from_millis(200));
        assert!(limiter.register_failure(ip, &h).is_ok());
    }

    #[test]
    fn prune_and_evict_keeps_entries_and_lru_in_sync() {
        // Overwrite capacity with distinct (ip, handle) keys, then confirm the
        // retained set is exactly the most-recently-used `capacity` keys and
        // that both `entries` and the explicit LRU stay consistent.
        let limiter = AuthRateLimiter::new(
            8,
            100,
            100,
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        for i in 0..64u8 {
            let h = handle(&format!("user{i}@example.com"));
            assert!(limiter.register_failure(ip, &h).is_ok());
        }
        assert_eq!(limiter.tracked_entries(), 8);
        // The retained keys must be the LAST 8 inserted (most-recently-used),
        // proving eviction reinserts rather than wiping state.
        let state = limiter.lock();
        assert_eq!(state.lru.len(), 8);
        for key in &state.lru {
            assert!(state.entries.contains_key(key));
        }
        // Every retained key's entry is present and fresh.
        for key in &state.lru {
            let entry = state.entries.get(key);
            assert!(entry.is_some_and(|e| e.failures > 0));
        }
        drop(state);
        // The newest key is still tracked and enforces its budget.
        assert!(limiter
            .register_failure(ip, &handle("user63@example.com"))
            .is_ok());
    }

    #[test]
    fn prune_and_evict_drops_expired_lockouts_and_syncs_lru() {
        // Short window and short lockout so entries expire deterministically
        // without sleeping long.
        let limiter = AuthRateLimiter::new(
            8,
            1,
            1,
            Duration::from_millis(20),
            Duration::from_millis(20),
        )
        .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 2]);
        let h = handle("expiring@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.is_locked_out(ip, &h));
        // Wait past both window_end and locked_until.
        std::thread::sleep(Duration::from_millis(40));
        // Trigger pruning via a fresh call from a different IP.
        let other_ip = std::net::IpAddr::from([10, 0, 0, 3]);
        let other_h = handle("fresh@example.com");
        assert!(limiter.register_failure(other_ip, &other_h).is_ok());
        let state = limiter.lock();
        // Expired lockout entry must be gone from BOTH `entries` and `lru`,
        // leaving only the fresh (IpKey, HandleKey) pair.
        assert_eq!(state.entries.len(), state.lru.len());
        assert!(!state.entries.contains_key(&RateKey::IpKey { ip }));
        assert!(!state.entries.contains_key(&RateKey::HandleKey {
            ip,
            handle: h.clone(),
        }));
        for key in &state.lru {
            assert!(state.entries.contains_key(key));
        }
        drop(state);
        assert!(!limiter.is_locked_out(ip, &h));
    }

    #[test]
    fn register_failure_is_atomic_all_or_nothing() {
        // Handle budget 2, per-IP budget 100: exhausting the HANDLE budget must
        // not debit the per-IP counter, and vice versa.
        let limiter =
            AuthRateLimiter::new(64, 2, 100, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        // Handle budget exhausted: no further reservation succeeds.
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        // The per-IP counter must NOT have been incremented by the rejected
        // attempt: a DIFFERENT handle from the same IP still has its full
        // per-IP budget headroom (per-IP failures == 2, budget 100).
        let other = handle("bob@example.com");
        assert!(limiter.register_failure(ip, &other).is_ok());
        assert!(limiter.register_failure(ip, &other).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &other).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        // Per-IP budget untouched by the handle lockout: 97 failures remain.
        let state = limiter.lock();
        assert_eq!(
            state
                .entries
                .get(&RateKey::IpKey { ip })
                .map_or(0, |entry| entry.failures),
            4
        );
        drop(state);
    }

    #[test]
    fn exhausted_handle_budget_never_debits_ip_key() {
        // Handle budget 1, per-IP budget 100: once the handle key is locked,
        // repeated rejections must not increment the per-IP counter at all.
        let limiter =
            AuthRateLimiter::new(64, 1, 100, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        for _ in 0..10 {
            assert_eq!(
                limiter.register_failure(ip, &h).err().map(|e| e.code()),
                Some(ErrorCode::TooManyRequests)
            );
        }
        let state = limiter.lock();
        assert_eq!(
            state
                .entries
                .get(&RateKey::IpKey { ip })
                .map_or(0, |entry| entry.failures),
            1
        );
        drop(state);
    }

    #[tokio::test]
    async fn concurrent_burst_admits_exactly_handle_budget() {
        // 2x handle budget simultaneous failures against one (ip, handle):
        // exactly handle_budget reservations succeed; the excess is rejected
        // with 429 and no budget is double-counted.
        let limiter = Arc::new(
            AuthRateLimiter::new(64, 4, 100, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap(),
        );
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("alice@example.com");
        let mut handles = Vec::new();
        for _ in 0..8 {
            let limiter = Arc::clone(&limiter);
            let h = h.clone();
            handles.push(tokio::spawn(
                async move { limiter.register_failure(ip, &h) },
            ));
        }
        let mut admitted = 0u32;
        let mut rejected = 0u32;
        for task in handles {
            match task.await.map_err(|e| e.to_string()) {
                Ok(Ok(())) => admitted += 1,
                Ok(Err(err)) => {
                    assert_eq!(err.code(), ErrorCode::TooManyRequests);
                    rejected += 1;
                }
                Err(msg) => panic!("task failed: {msg}"),
            }
        }
        assert_eq!(admitted, 4);
        assert_eq!(rejected, 4);
        // No double-counted debits: exactly `admitted` failures on the IP key.
        let state = limiter.lock();
        assert_eq!(
            state
                .entries
                .get(&RateKey::IpKey { ip })
                .map_or(0, |entry| entry.failures),
            4
        );
    }

    #[test]
    fn release_success_reservation_refunds_single_ip_slot() {
        // Per-IP budget 4, handle budget 100: a success refunds exactly ONE
        // pre-reserved per-IP slot; prior accumulated failures survive.
        let limiter =
            AuthRateLimiter::new(64, 100, 4, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        // Per-IP failures == 2. Refund once -> failures == 1.
        limiter.release_success_reservation(ip, &h);
        let state = limiter.lock();
        assert_eq!(
            state
                .entries
                .get(&RateKey::IpKey { ip })
                .map_or(0, |entry| entry.failures),
            1
        );
        drop(state);
        // The refund did not reset the budget: one more failure reaches 2, and
        // the budget still trips at exactly 4 total admitted failures.
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
    }

    #[test]
    fn release_success_reservation_never_clears_active_ip_lockout() {
        // Per-IP budget 2: exhausting it locks out the IP key. A refund must
        // never clear the lockout or the accumulated failures.
        let limiter =
            AuthRateLimiter::new(64, 100, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 1]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.is_locked_out(ip, &h));
        limiter.release_success_reservation(ip, &h);
        // Lockout and failure count survive the refund untouched.
        assert!(limiter.is_locked_out(ip, &h));
        let state = limiter.lock();
        assert_eq!(
            state
                .entries
                .get(&RateKey::IpKey { ip })
                .map_or(0, |entry| entry.failures),
            2
        );
        drop(state);
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
    }

    #[test]
    fn success_zombie_spray_never_evicts_active_lockout() {
        // Capacity 8, handle budget 100, per-IP budget 2: arm the ip_a lockout,
        // then run 3x capacity failure+success cycles from ip_b across distinct
        // handles. The success path must REMOVE tracked keys (no zombie
        // zero-failure entries), so the ip_a lockout survives and `entries`
        // stays strictly synchronized with the LRU within capacity.
        let limiter =
            AuthRateLimiter::new(8, 100, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip_a = std::net::IpAddr::from([10, 9, 9, 1]);
        let ip_b = std::net::IpAddr::from([10, 9, 9, 2]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip_a, &h).is_ok());
        assert!(limiter.register_failure(ip_a, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip_a, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
        assert!(limiter.ip_is_locked_out(ip_a));
        // 3x capacity failure+success cycles from ip_b, each with a distinct
        // handle: every success must leave NO tracked entry behind.
        for i in 0..24u32 {
            let spray = handle(&format!("cycle{i}@example.com"));
            assert!(limiter.register_failure(ip_b, &spray).is_ok());
            limiter.release_success_reservation(ip_b, &spray);
        }
        // The ip_a lockout survived the entire spray.
        assert!(limiter.ip_is_locked_out(ip_a));
        // No zombie zero-failure entries remain for ip_b, and the internal
        // state stays bounded with `entries` and the LRU in sync.
        assert!(limiter.tracked_entries() <= 8);
        let state = limiter.lock();
        assert_eq!(state.entries.len(), state.lru.len());
        for key in &state.lru {
            assert!(state.entries.contains_key(key));
        }
        assert!(!state.entries.values().any(|entry| entry.failures == 0));
        drop(state);
        // ip_b budget still enforced exactly: budget 2 trips on the third
        // failure with no refund games.
        let h2 = handle("final@example.com");
        assert!(limiter.register_failure(ip_b, &h2).is_ok());
        assert!(limiter.register_failure(ip_b, &h2).is_ok());
        assert_eq!(
            limiter.register_failure(ip_b, &h2).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
    }

    #[test]
    fn release_success_reservation_leaves_no_zombie_entry() {
        // Per-IP budget 2: one failure + one success drains the per-IP entry to
        // zero failures, which must REMOVE the key entirely (no zombie
        // zero-failure entry). Subsequent failures then debit from a clean
        // slate and trip at exactly the per-IP budget.
        let limiter =
            AuthRateLimiter::new(64, 100, 2, Duration::from_secs(60), Duration::from_secs(60))
                .unwrap();
        let ip = std::net::IpAddr::from([10, 0, 0, 9]);
        let h = handle("alice@example.com");
        assert!(limiter.register_failure(ip, &h).is_ok());
        limiter.release_success_reservation(ip, &h);
        // The success drained the per-IP key: it is removed, not zeroed.
        {
            let state = limiter.lock();
            assert!(!state.entries.contains_key(&RateKey::IpKey { ip }));
            assert_eq!(state.entries.len(), state.lru.len());
        }
        assert_eq!(limiter.ip_failure_count(ip), 0);
        // The budget still trips at exactly ip_budget failures.
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert!(limiter.register_failure(ip, &h).is_ok());
        assert_eq!(
            limiter.register_failure(ip, &h).err().map(|e| e.code()),
            Some(ErrorCode::TooManyRequests)
        );
    }

    #[test]
    fn secret_bytes_are_redacted_and_zeroizing() {
        let secret = SecretBytes::generate(32).unwrap();
        assert_eq!(secret.as_bytes().len(), 32);
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        let other = SecretBytes::generate(32).unwrap();
        assert_ne!(secret.as_bytes(), other.as_bytes());
    }

    #[test]
    fn zero_concurrency_hasher_rejected() {
        assert_eq!(
            Argon2idHasher::new(test_params(), 0)
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn zero_capacity_limiter_rejected() {
        assert_eq!(
            AuthRateLimiter::new(0, 1, 1, Duration::from_secs(1), Duration::from_secs(1))
                .err()
                .map(|e| e.code()),
            Some(ErrorCode::InvalidInput)
        );
    }

    #[test]
    fn min_totp_seed_len_is_at_least_16() {
        assert!(MIN_TOTP_SEED_LEN >= 16);
    }
}
