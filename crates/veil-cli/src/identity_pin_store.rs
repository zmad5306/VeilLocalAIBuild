//! [`IdentityPinStore`] — client-side TOFU trust pin store for peer
//! identity root keys (`rpk_u`), root generations, and roster sequence pins.
//!
//! Security contract (fail-closed everywhere):
//!
//! - **TOFU on first verified encounter:** the first time a user's identity is
//!   verified, its root public key is pinned. Every subsequent encounter must
//!   match the pin in **constant time** ([`subtle::ConstantTimeEq`]); a silent
//!   root-key swap fails closed with [`CliError::PinRollbackDetected`].
//! - **Monotonicity:** `root_generation` and `highest_roster_seq` may never
//!   regress; a rollback fails closed.
//! - **Zero-knowledge persistence:** only public keys, hashes, and monotonic
//!   counters are persisted. No plaintext, DEK/WKEK, original filename, folder
//!   path, or key material ever reaches this store.
//! - **Hard caps:** the number of pinned users is bounded; exceeding the bound
//!   fails closed with [`CliError::PinCapExceeded`] — never evicts or truncates.
//!   Serialized files additionally respect the hard 4 MiB ceiling enforced by
//!   [`crate::pin_file`].
//! - **Fail-closed I/O:** all reads/writes flow through the hardened
//!   [`crate::pin_file`] layer (`0o600`, `O_NOFOLLOW`, exclusive OS lockfile,
//!   bounded reads, corrupt JSON rejected).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use veil_core::UserId;

use crate::error::{CliError, PinCapKind, Result};
use crate::pin_file::{self, PinFileLock, LOCK_TIMEOUT};

/// Default maximum number of distinct pinned user identities.
pub const DEFAULT_MAX_PINNED_USERS: usize = 64;

/// Default exclusive lockfile contention budget.
pub const DEFAULT_LOCK_TIMEOUT: Duration = LOCK_TIMEOUT;

/// Persisted trust pin for one user identity: the pinned root public key
/// (`rpk_u`), its root generation, and the highest observed roster sequence.
///
/// Contains ONLY a public key and monotonic counters — zero secret material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityPin {
    /// Pinned root public key of the user (`rpk_u`, raw bytes).
    pub rpk_u: Vec<u8>,
    /// Root key generation observed at pin time.
    pub root_generation: u64,
    /// Highest roster sequence number observed for this user.
    pub highest_roster_seq: u64,
}

/// On-disk JSON shape of the identity pin store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct IdentityPinFile {
    /// Schema version (bump on incompatible format changes).
    version: u32,
    /// Pinned identities keyed by validated user id.
    pins: BTreeMap<String, IdentityPin>,
}

/// Client-side TOFU trust pin store for user identity root keys.
///
/// All mutations are guarded by the exclusive OS lockfile from
/// [`crate::pin_file::PinFileLock`] and persisted atomically with mode
/// `0o600` and `O_NOFOLLOW`.
#[derive(Debug)]
pub struct IdentityPinStore {
    path: PathBuf,
    max_pinned_users: usize,
    lock_timeout: Duration,
}

impl IdentityPinStore {
    /// Open (creating on first use) the identity pin store at `path`.
    ///
    /// # Errors
    ///
    /// - [`CliError::SymlinkOrTraversal`] when `path` is empty or carries a
    ///   traversal/NUL/control-character component.
    /// - [`CliError::PinCapExceeded`] when an existing store exceeds the hard
    ///   4 MiB ceiling.
    /// - [`CliError::PinFileCorrupt`] when an existing store is not canonical
    ///   JSON (fail-closed — never silently resets).
    /// - [`CliError::Io`] for any other I/O failure.
    pub fn open(path: &Path) -> Result<Self> {
        Self::with_limits(path, DEFAULT_MAX_PINNED_USERS, DEFAULT_LOCK_TIMEOUT)
    }

    /// Open the identity pin store with explicit bounds.
    ///
    /// # Errors
    ///
    /// Same as [`IdentityPinStore::open`].
    pub fn with_limits(
        path: &Path,
        max_pinned_users: usize,
        lock_timeout: Duration,
    ) -> Result<Self> {
        // `pin_file::validate_path` is private to that module; the public
        // `PinFileLock::acquire` below performs the identical validation
        // (empty/traversal/NUL/control rejection) before any I/O.
        let store = Self {
            path: path.to_path_buf(),
            max_pinned_users,
            lock_timeout,
        };
        // Initialize an empty store file ONLY while holding the exclusive OS
        // lockfile, and only on NotFound: concurrent `open()` calls can never
        // observe a missing path and wipe a populated store (TOCTOU eliminated).
        // Any existing file is validated (corrupt/oversized/symlink fail closed)
        // by `load()` below — never silently reset.
        let _lock = PinFileLock::acquire(path, lock_timeout)?;
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                // Force structural validation of the existing file before
                // returning the store.
                store.load()?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                store.persist(&IdentityPinFile {
                    version: 1,
                    pins: BTreeMap::new(),
                })?;
            }
            Err(err) => return Err(CliError::from(err)),
        }
        Ok(store)
    }

    /// Verify an observed identity against the pinned trust state and advance
    /// the pins (TOFU on first verified encounter).
    ///
    /// Fails closed when:
    /// - the user is not yet pinned and the pin count cap is reached,
    /// - the observed `rpk_u` differs from the pinned key (silent root-key
    ///   swap; comparison is constant-time via [`subtle::ConstantTimeEq`]),
    /// - `root_generation` regresses below the pinned generation,
    /// - `roster_seq` regresses below the highest observed sequence.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::PinCapExceeded`] or
    /// [`CliError::PinRollbackDetected`] on any fail-closed condition, plus
    /// I/O errors from the hardened pin-file layer.
    pub fn verify_and_advance(
        &self,
        user: &UserId,
        rpk_u: &[u8],
        root_generation: u64,
        roster_seq: u64,
    ) -> Result<()> {
        if rpk_u.is_empty() {
            return Err(CliError::verification_failed("empty-rpk"));
        }
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let mut file = self.load()?;
        let key = user.as_str().to_owned();
        match file.pins.get(&key) {
            None => {
                if file.pins.len() >= self.max_pinned_users {
                    return Err(CliError::pin_cap_exceeded(
                        PinCapKind::Count,
                        self.max_pinned_users,
                    ));
                }
                file.pins.insert(
                    key,
                    IdentityPin {
                        rpk_u: rpk_u.to_vec(),
                        root_generation,
                        highest_roster_seq: roster_seq,
                    },
                );
            }
            Some(pin) => {
                // Constant-time comparison of the root public key: a silent
                // root-key swap must never be observable via timing.
                if pin.rpk_u.len() != rpk_u.len() || !bool::from(pin.rpk_u.as_slice().ct_eq(rpk_u))
                {
                    return Err(CliError::PinRollbackDetected);
                }
                if root_generation < pin.root_generation {
                    return Err(CliError::PinRollbackDetected);
                }
                if roster_seq < pin.highest_roster_seq {
                    return Err(CliError::PinRollbackDetected);
                }
                let entry = file
                    .pins
                    .get_mut(&key)
                    .ok_or(CliError::PinRollbackDetected)?;
                entry.root_generation = entry.root_generation.max(root_generation);
                entry.highest_roster_seq = entry.highest_roster_seq.max(roster_seq);
            }
        }
        self.persist(&file)
    }

    /// TOFU-pin a user's identity root key WITHOUT advancing any counters.
    ///
    /// Semantics:
    /// - **Absent pin:** the user is inserted with a fresh
    ///   `(root_generation = 0, highest_roster_seq = 0)` pin — the counters
    ///   are seeded at zero because this entry is NOT derived from any roster
    ///   statement; it exists solely to bind the identity to its root key. The
    ///   hard `max_pinned_users` cap is enforced before insertion.
    /// - **Present pin:** the observed `rpk_u` is constant-time verified
    ///   (length check + [`subtle::ConstantTimeEq`]) against the pinned key;
    ///   a mismatch fails closed with [`CliError::PinRollbackDetected`]. The
    ///   existing `root_generation` / `highest_roster_seq` counters are NEVER
    ///   read-modified by this method — they can only regress via
    ///   [`IdentityPinStore::verify_and_advance`] driven by a genuine roster
    ///   statement for this user's own identity.
    ///
    /// This keeps a distinct Workspace Owner's IdentityPin counters independent
    /// of any writer's roster lineage (no Owner lockout from cross-writer
    /// sequence numbers).
    ///
    /// # Errors
    ///
    /// - [`CliError::VerificationFailed`] when `rpk_u` is empty.
    /// - [`CliError::PinCapExceeded`] when the user is absent and the pin
    ///   count cap is reached.
    /// - [`CliError::PinRollbackDetected`] when the user is already pinned
    ///   under a different root key.
    /// - I/O errors from the hardened pin-file layer.
    pub fn pin_root_key_if_absent(&self, user: &UserId, rpk_u: &[u8]) -> Result<()> {
        if rpk_u.is_empty() {
            return Err(CliError::verification_failed("empty-rpk"));
        }
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let mut file = self.load()?;
        let key = user.as_str().to_owned();
        match file.pins.get(&key) {
            None => {
                if file.pins.len() >= self.max_pinned_users {
                    return Err(CliError::pin_cap_exceeded(
                        PinCapKind::Count,
                        self.max_pinned_users,
                    ));
                }
                file.pins.insert(
                    key,
                    IdentityPin {
                        rpk_u: rpk_u.to_vec(),
                        root_generation: 0,
                        highest_roster_seq: 0,
                    },
                );
            }
            Some(pin) => {
                // Constant-time comparison: a silent root-key swap must never
                // be observable via timing. Counters are left untouched.
                if pin.rpk_u.len() != rpk_u.len() || !bool::from(pin.rpk_u.as_slice().ct_eq(rpk_u))
                {
                    return Err(CliError::PinRollbackDetected);
                }
            }
        }
        self.persist(&file)
    }

    /// Look up the current pin for `user`, if any.
    ///
    /// # Errors
    ///
    /// Propagates load errors (corrupt/truncated pin files fail closed).
    pub fn pin(&self, user: &UserId) -> Result<Option<IdentityPin>> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let file = self.load()?;
        Ok(file.pins.get(user.as_str()).cloned())
    }

    /// Number of currently pinned identities.
    ///
    /// # Errors
    ///
    /// Propagates load errors.
    pub fn pinned_count(&self) -> Result<usize> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        Ok(self.load()?.pins.len())
    }

    /// Read-only capacity pre-check: verify the pin file has room for all
    /// `new_users` identities BEFORE any store mutation.
    ///
    /// Loads the pin file under the [`PinFileLock`] and counts only users not
    /// already pinned; returns [`CliError::PinCapExceeded`] when
    /// `pins.len() + distinct_new_users > max_pinned_users`. Duplicate user
    /// ids within `new_users` are counted once.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::PinCapExceeded`] when the cap would be exceeded,
    /// plus load/I-O errors from the hardened pin-file layer.
    pub fn can_fit_new_users(&self, new_users: &[&UserId]) -> Result<()> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let file = self.load()?;
        let distinct_new: std::collections::BTreeSet<&str> =
            new_users.iter().map(|u| u.as_str()).collect();
        let added = distinct_new.len().saturating_sub(
            file.pins
                .keys()
                .filter(|k| distinct_new.contains(k.as_str()))
                .count(),
        );
        if file.pins.len() + added > self.max_pinned_users {
            return Err(CliError::pin_cap_exceeded(
                PinCapKind::Count,
                self.max_pinned_users,
            ));
        }
        Ok(())
    }

    /// Load and structurally validate the on-disk pin file.
    fn load(&self) -> Result<IdentityPinFile> {
        let file: IdentityPinFile = pin_file::read_pin_json(&self.path)?;
        if file.version != 1 {
            return Err(CliError::PinFileCorrupt);
        }
        Ok(file)
    }

    /// Persist the pin file atomically through the hardened writer.
    fn persist(&self, file: &IdentityPinFile) -> Result<()> {
        pin_file::write_pin_json_atomic(&self.path, file)
    }
}

#[cfg(test)]
// Tests intentionally exercise failure paths with panics/asserts; the
// production lint policy (unwrap/expect/panic deny) applies to production
// code only.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use veil_core::UserId;

    use super::*;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-cli-identity-pin-test-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        dir.join("identity-pins.json")
    }

    fn user(name: &str) -> UserId {
        UserId::new(name).unwrap()
    }

    #[test]
    fn tofu_first_encounter_pins_root_key() {
        let path = temp_path("tofu");
        let store = IdentityPinStore::open(&path).unwrap();
        assert_eq!(store.pinned_count().unwrap(), 0);

        store
            .verify_and_advance(&user("alice"), &[1u8; 32], 1, 0)
            .unwrap();
        let pin = store.pin(&user("alice")).unwrap().unwrap();
        assert_eq!(pin.rpk_u, vec![1u8; 32]);
        assert_eq!(pin.root_generation, 1);
        assert_eq!(pin.highest_roster_seq, 0);

        // Re-encounter with identical key and non-decreasing counters is fine.
        store
            .verify_and_advance(&user("alice"), &[1u8; 32], 1, 5)
            .unwrap();
        let pin = store.pin(&user("alice")).unwrap().unwrap();
        assert_eq!(pin.highest_roster_seq, 5);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn silent_root_key_swap_fails_closed() {
        let path = temp_path("swap");
        let store = IdentityPinStore::open(&path).unwrap();
        store
            .verify_and_advance(&user("alice"), &[1u8; 32], 1, 0)
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance(&user("alice"), &[2u8; 32], 1, 0)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Different length also fails closed.
        assert_eq!(
            store
                .verify_and_advance(&user("alice"), &[1u8; 31], 1, 0)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // The pin never changed.
        let pin = store.pin(&user("alice")).unwrap().unwrap();
        assert_eq!(pin.rpk_u, vec![1u8; 32]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn root_generation_and_roster_seq_rollbacks_fail_closed() {
        let path = temp_path("rollback");
        let store = IdentityPinStore::open(&path).unwrap();
        store
            .verify_and_advance(&user("bob"), &[7u8; 32], 5, 10)
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance(&user("bob"), &[7u8; 32], 4, 10)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance(&user("bob"), &[7u8; 32], 5, 9)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Forward progress is accepted and persisted.
        store
            .verify_and_advance(&user("bob"), &[7u8; 32], 6, 11)
            .unwrap();
        let pin = store.pin(&user("bob")).unwrap().unwrap();
        assert_eq!(pin.root_generation, 6);
        assert_eq!(pin.highest_roster_seq, 11);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn pin_count_cap_fails_closed_without_eviction() {
        let path = temp_path("cap");
        let store = IdentityPinStore::with_limits(&path, 2, LOCK_TIMEOUT).unwrap();
        store
            .verify_and_advance(&user("u1"), &[1u8; 32], 1, 0)
            .unwrap();
        store
            .verify_and_advance(&user("u2"), &[2u8; 32], 1, 0)
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance(&user("u3"), &[3u8; 32], 1, 0)
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 2))
        );
        // Existing pins are untouched (no eviction).
        assert_eq!(store.pinned_count().unwrap(), 2);
        assert!(store.pin(&user("u3")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn empty_rpk_is_rejected() {
        let path = temp_path("empty-rpk");
        let store = IdentityPinStore::open(&path).unwrap();
        assert!(store.verify_and_advance(&user("alice"), &[], 1, 0).is_err());
        assert_eq!(store.pinned_count().unwrap(), 0);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn corrupt_pin_file_fails_closed_never_resets() {
        let path = temp_path("corrupt");
        let store = IdentityPinStore::open(&path).unwrap();
        store
            .verify_and_advance(&user("alice"), &[1u8; 32], 1, 0)
            .unwrap();
        // Truncate the file: reads must fail closed, not reset.
        let _ = std::fs::write(&path, br#"{"version":1,"pins":{"alice"#);
        assert_eq!(
            store.pin(&user("alice")).err(),
            Some(CliError::PinFileCorrupt)
        );
        assert!(store
            .verify_and_advance(&user("alice"), &[1u8; 32], 1, 0)
            .is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn persisted_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        let store = IdentityPinStore::open(&path).unwrap();
        store
            .verify_and_advance(&user("alice"), &[1u8; 32], 1, 0)
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn zero_knowledge_only_public_pins_persisted() {
        let path = temp_path("zk");
        let store = IdentityPinStore::open(&path).unwrap();
        store
            .verify_and_advance(&user("alice"), &[9u8; 32], 3, 42)
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        // Only the public key, generation, and counters appear — no plaintext
        // document material of any kind is representable in this schema.
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let pins = parsed.get("pins").and_then(|v| v.as_object()).unwrap();
        assert_eq!(pins.len(), 1);
        let entry = pins.get("alice").unwrap();
        assert!(entry.get("root_generation").is_some());
        assert!(entry.get("highest_roster_seq").is_some());
        assert!(entry.get("rpk_u").is_some());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn pin_root_key_if_absent_tofu_inserts_zero_counters_never_regresses() {
        let path = temp_path("pin-if-absent");
        let store = IdentityPinStore::open(&path).unwrap();

        // Absent: TOFU insert of (rpk, 0, 0).
        store
            .pin_root_key_if_absent(&user("owner"), &[5u8; 32])
            .unwrap();
        let pin = store.pin(&user("owner")).unwrap().unwrap();
        assert_eq!(pin.rpk_u, vec![5u8; 32]);
        assert_eq!(pin.root_generation, 0);
        assert_eq!(pin.highest_roster_seq, 0);

        // Present-same: idempotent no-op, counters untouched.
        store
            .pin_root_key_if_absent(&user("owner"), &[5u8; 32])
            .unwrap();
        let pin = store.pin(&user("owner")).unwrap().unwrap();
        assert_eq!(pin.rpk_u, vec![5u8; 32]);
        assert_eq!(pin.root_generation, 0);
        assert_eq!(pin.highest_roster_seq, 0);

        // Counters advanced by a genuine roster lineage are never lowered by
        // pin_root_key_if_absent.
        store
            .verify_and_advance(&user("owner"), &[5u8; 32], 3, 42)
            .unwrap();
        store
            .pin_root_key_if_absent(&user("owner"), &[5u8; 32])
            .unwrap();
        let pin = store.pin(&user("owner")).unwrap().unwrap();
        assert_eq!(pin.root_generation, 3);
        assert_eq!(pin.highest_roster_seq, 42);

        // Present-mismatch: constant-time ct_eq rejection (same and different
        // length both fail closed with PinRollbackDetected); pin unchanged.
        assert_eq!(
            store
                .pin_root_key_if_absent(&user("owner"), &[6u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .pin_root_key_if_absent(&user("owner"), &[5u8; 31])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        let pin = store.pin(&user("owner")).unwrap().unwrap();
        assert_eq!(pin.rpk_u, vec![5u8; 32]);

        // Empty rpk rejected; no pin created for a new user.
        assert!(store.pin_root_key_if_absent(&user("owner"), &[]).is_err());
        assert!(store
            .pin_root_key_if_absent(&user("new-user"), &[])
            .is_err());
        assert!(store.pin(&user("new-user")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn pin_root_key_if_absent_cap_enforced_only_for_absent_users() {
        let path = temp_path("pin-if-absent-cap");
        let store = IdentityPinStore::with_limits(&path, 2, LOCK_TIMEOUT).unwrap();
        store
            .pin_root_key_if_absent(&user("u1"), &[1u8; 32])
            .unwrap();
        store
            .pin_root_key_if_absent(&user("u2"), &[2u8; 32])
            .unwrap();
        // At cap: an absent user fails closed with the standard count-cap error.
        assert_eq!(
            store.pin_root_key_if_absent(&user("u3"), &[3u8; 32]).err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 2))
        );
        assert_eq!(store.pinned_count().unwrap(), 2);
        assert!(store.pin(&user("u3")).unwrap().is_none());
        // An already-pinned user with a matching key still verifies at cap.
        store
            .pin_root_key_if_absent(&user("u1"), &[1u8; 32])
            .unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn pin_root_key_if_absent_concurrent_never_regresses_counters() {
        // Concurrent pin_root_key_if_absent calls for the same user must all
        // observe a consistent (rpk, 0, 0) pin and never regress counters that
        // a concurrent verify_and_advance lineage has advanced.
        let path = temp_path("pin-if-absent-concurrent");
        {
            let store = IdentityPinStore::open(&path).unwrap();
            store
                .verify_and_advance(&user("owner"), &[7u8; 32], 3, 42)
                .unwrap();
        }
        let handles: Vec<std::thread::JoinHandle<()>> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    // Zero timeout: contention must fail closed, never reset.
                    let result =
                        IdentityPinStore::with_limits(&path, 64, std::time::Duration::ZERO);
                    if let Ok(store) = result {
                        // Matching key: idempotent no-op, counters untouched.
                        store
                            .pin_root_key_if_absent(&user("owner"), &[7u8; 32])
                            .unwrap();
                        let pin = store.pin(&user("owner")).unwrap().unwrap();
                        assert_eq!(pin.rpk_u, vec![7u8; 32]);
                        assert_eq!(pin.root_generation, 3);
                        assert_eq!(pin.highest_roster_seq, 42);
                        // Mismatching key: fails closed, never overwrites.
                        assert_eq!(
                            store
                                .pin_root_key_if_absent(&user("owner"), &[8u8; 32])
                                .err(),
                            Some(CliError::PinRollbackDetected)
                        );
                    } else {
                        assert!(
                            matches!(
                                &result,
                                Err(CliError::Io(err))
                                    if err.kind() == std::io::ErrorKind::AlreadyExists
                            ),
                            "unexpected error from zero-timeout open: {result:?}"
                        );
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let store = IdentityPinStore::open(&path).unwrap();
        let pin = store.pin(&user("owner")).unwrap().unwrap();
        assert_eq!(pin.root_generation, 3);
        assert_eq!(pin.highest_roster_seq, 42);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn concurrent_open_never_wipes_populated_pins() {
        // Locked init: many concurrent opens of an existing store must all
        // observe the same populated pins — never a TOCTOU wipe back to empty.
        let path = temp_path("concurrent-open");
        {
            let store = IdentityPinStore::open(&path).unwrap();
            store
                .verify_and_advance(&user("alice"), &[1u8; 32], 1, 0)
                .unwrap();
        }
        let handles: Vec<std::thread::JoinHandle<()>> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    // Zero timeout: contention must fail closed, never reset.
                    // Tolerate only the expected zero-timeout lock contention
                    // (CliError::Io(AlreadyExists)); any other error fails.
                    let result =
                        IdentityPinStore::with_limits(&path, 64, std::time::Duration::ZERO);
                    match result {
                        Ok(store) => {
                            // Every zero-timeout read must either return the
                            // exact expected value or fail ONLY with the
                            // expected AlreadyExists contention error.
                            match store.pinned_count() {
                                Ok(count) => assert_eq!(count, 1),
                                Err(err) => assert!(
                                    matches!(&err, CliError::Io(e)
                                        if e.kind() == std::io::ErrorKind::AlreadyExists),
                                    "unexpected error from zero-timeout pinned_count: {err:?}"
                                ),
                            }
                            match store.pin(&user("alice")) {
                                Ok(pin) => assert!(pin.is_some()),
                                Err(err) => assert!(
                                    matches!(&err, CliError::Io(e)
                                        if e.kind() == std::io::ErrorKind::AlreadyExists),
                                    "unexpected error from zero-timeout pin: {err:?}"
                                ),
                            }
                        }
                        Err(err) => assert!(
                            matches!(&err, CliError::Io(e)
                                if e.kind() == std::io::ErrorKind::AlreadyExists),
                            "unexpected error from zero-timeout open: {err:?}"
                        ),
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let store = IdentityPinStore::open(&path).unwrap();
        assert_eq!(store.pinned_count().unwrap(), 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
