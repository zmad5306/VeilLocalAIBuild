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
pub(crate) struct IdentityPinFile {
    /// Schema version (bump on incompatible format changes).
    version: u32,
    /// Pinned identities keyed by validated user id.
    pub(crate) pins: BTreeMap<String, IdentityPin>,
}

/// One identity update request for [`IdentityPinStore::verify_and_advance_batch`].
///
/// Duplicate `user` entries within a single batch are coalesced by
/// `max(root_generation)` / `max(roster_seq)` before validation, so a caller
/// that simultaneously acts as writer and rotator for the same identity never
/// observes a false [`CliError::PinRollbackDetected`].
#[derive(Debug, Clone, Copy)]
pub enum IdentityUpdate<'a> {
    /// Verify and advance the monotonic counters for `user`.
    Advance {
        /// Validated user identity.
        user: &'a UserId,
        /// Observed root public key (`rpk_u`, raw bytes); must be non-empty.
        rpk_u: &'a [u8],
        /// Observed root key generation.
        root_generation: u64,
        /// Observed roster sequence number.
        roster_seq: u64,
    },
    /// TOFU-pin `user`'s root key WITHOUT advancing any counters.
    PinIfAbsent {
        /// Validated user identity.
        user: &'a UserId,
        /// Observed root public key (`rpk_u`, raw bytes); must be non-empty.
        rpk_u: &'a [u8],
    },
}

impl IdentityUpdate<'_> {
    /// The validated user identity this update targets.
    #[must_use]
    pub fn user(&self) -> &UserId {
        match self {
            Self::Advance { user, .. } | Self::PinIfAbsent { user, .. } => user,
        }
    }

    /// The observed root public key (`rpk_u`) carried by this update.
    #[must_use]
    pub fn rpk_u(&self) -> &[u8] {
        match self {
            Self::Advance { rpk_u, .. } | Self::PinIfAbsent { rpk_u, .. } => rpk_u,
        }
    }
}

/// Intra-batch coalesced view of one user's updates (private helper).
#[derive(Debug)]
struct BatchEntry {
    /// The (constant-time verified identical) root public key for this user.
    rpk_u: Vec<u8>,
    /// Coalesced `max(root_generation)` across all `Advance` entries.
    root_generation: u64,
    /// Coalesced `max(roster_seq)` across all `Advance` entries.
    roster_seq: u64,
    /// Whether at least one `Advance` entry targeted this user (only `Advance`
    /// entries participate in monotonicity checks against pre-existing pins).
    has_advance: bool,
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

    /// Verify and advance a batch of identity updates in ONE locked,
    /// load-once, persist-at-most-once transaction.
    ///
    /// Semantics (all fail-closed with ZERO on-disk mutation on any error):
    /// - Empty `rpk_u` is rejected with
    ///   [`CliError::VerificationFailed`] before any lock is taken.
    /// - Duplicate `user` entries within one batch are coalesced by
    ///   `max(root_generation)` / `max(roster_seq)` (and constant-time
    ///   verified to share one root key) BEFORE validation, so a caller that
    ///   is simultaneously writer and rotator for the same identity never
    ///   observes a false [`CliError::PinRollbackDetected`].
    /// - Any `rpk_u` mismatch against a pre-existing pin, or between
    ///   duplicate entries of the same user, fails closed with
    ///   [`CliError::PinRollbackDetected`] (constant-time via
    ///   [`subtle::ConstantTimeEq`]).
    /// - Any `root_generation` or `roster_seq` below its pre-existing pinned
    ///   value rejects the ENTIRE batch with [`CliError::PinRollbackDetected`].
    /// - The `max_pinned_users` cap is enforced against distinct NEW user
    ///   entries under the same [`PinFileLock`]; exceeding it fails closed
    ///   with [`CliError::PinCapExceeded`].
    ///
    /// # Errors
    ///
    /// [`CliError::VerificationFailed`], [`CliError::PinCapExceeded`],
    /// [`CliError::PinRollbackDetected`], or I/O errors from the hardened
    /// pin-file layer — always with zero persisted mutation.
    pub fn verify_and_advance_batch(&self, updates: &[IdentityUpdate<'_>]) -> Result<()> {
        // Reject empty root keys BEFORE any lock is taken (documented contract).
        for update in updates {
            if update.rpk_u().is_empty() {
                return Err(CliError::verification_failed("empty-rpk"));
            }
        }
        // ONE lock acquisition for the whole transaction.
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        // ONE load for the whole transaction.
        let mut file = self.load()?;
        // Shared validation core (constant-time rpk checks, per-entry
        // monotonicity against pre-existing pins, intra-batch max coalescing,
        // atomic cap enforcement): identical logic drives the pre-decrypt
        // gate's two-phase Step 7.
        self.validate_batch_in_memory(&mut file, updates)?;
        // ---- persist AT MOST ONCE ----
        self.persist(&file)
    }

    /// Load and structurally validate the on-disk pin file.
    pub(crate) fn load(&self) -> Result<IdentityPinFile> {
        let file: IdentityPinFile = pin_file::read_pin_json(&self.path)?;
        if file.version != 1 {
            return Err(CliError::PinFileCorrupt);
        }
        Ok(file)
    }

    /// Persist the pin file atomically through the hardened writer.
    pub(crate) fn persist(&self, file: &IdentityPinFile) -> Result<()> {
        pin_file::write_pin_json_atomic(&self.path, file)
    }

    /// The on-disk path of this store's pin file.
    ///
    /// Exposed crate-internally so the pre-decrypt gate can hold this store's
    /// exclusive lockfile directly while it performs its two-phase commit.
    #[must_use]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The configured exclusive lockfile contention budget.
    #[must_use]
    pub(crate) fn lock_timeout(&self) -> Duration {
        self.lock_timeout
    }

    /// Validate a batch of identity updates ENTIRELY IN MEMORY against `file`,
    /// mutating it only when every check passes.
    ///
    /// This is the shared validation core of
    /// [`IdentityPinStore::verify_and_advance_batch`] and the pre-decrypt
    /// gate's two-phase Step 7 commit (which drives this store and
    /// [`crate::workspace_state_store::WorkspaceStateStore`] under ONE fixed
    /// lock ordering, persisting each file at most once and restoring the
    /// first file's prior bytes if the second persist fails). It performs NO
    /// I/O and acquires NO lock, so callers hold whatever locks they need.
    ///
    /// # Errors
    ///
    /// - [`CliError::verification_failed`] (`"empty-rpk"`) when any update
    ///   carries an empty `rpk_u`.
    /// - [`CliError::PinRollbackDetected`] when an update's `rpk_u` differs
    ///   (constant-time, [`subtle::ConstantTimeEq`]) from the coalesced batch
    ///   key for the same user, mismatches a pre-existing pin, or an `Advance`
    ///   entry regresses `root_generation`/`roster_seq` below the pinned value.
    /// - [`CliError::PinCapExceeded`] when the distinct NEW user entries would
    ///   push the store past `max_pinned_users`.
    ///
    /// No mutation occurs on any error.
    pub(crate) fn validate_batch_in_memory(
        &self,
        file: &mut IdentityPinFile,
        updates: &[IdentityUpdate<'_>],
    ) -> Result<()> {
        // Reject empty root keys before any in-memory mutation.
        for update in updates {
            if update.rpk_u().is_empty() {
                return Err(CliError::verification_failed("empty-rpk"));
            }
        }

        // ---- Phase 1: validate everything in memory, then mutate ----
        // Coalesce duplicate user entries by max counters, constant-time
        // verifying that every entry for a user carries the SAME root key.
        let mut coalesced: BTreeMap<&str, BatchEntry> = BTreeMap::new();
        for update in updates {
            let key: &str = update.user().as_str();
            let rpk = update.rpk_u();
            match coalesced.entry(key) {
                std::collections::btree_map::Entry::Vacant(vacant) => {
                    vacant.insert(BatchEntry {
                        rpk_u: rpk.to_vec(),
                        root_generation: 0,
                        roster_seq: 0,
                        has_advance: false,
                    });
                }
                std::collections::btree_map::Entry::Occupied(occupied) => {
                    // Constant-time check: every entry for one user must carry
                    // the identical root public key (no byte-wise `==`).
                    let entry = occupied.into_mut();
                    if entry.rpk_u.len() != rpk.len()
                        || !bool::from(entry.rpk_u.as_slice().ct_eq(rpk))
                    {
                        return Err(CliError::PinRollbackDetected);
                    }
                }
            }
        }
        // Validate EVERY Advance entry's counters against the pre-existing pin
        // BEFORE any max() coalescing: a rolled-back entry (even one paired
        // with a higher entry for the same user) rejects the ENTIRE batch.
        for update in updates {
            if let IdentityUpdate::Advance {
                user,
                root_generation,
                roster_seq,
                ..
            } = *update
            {
                if let Some(pin) = file.pins.get(user.as_str()) {
                    if root_generation < pin.root_generation {
                        return Err(CliError::PinRollbackDetected);
                    }
                    if roster_seq < pin.highest_roster_seq {
                        return Err(CliError::PinRollbackDetected);
                    }
                }
            }
        }
        // Apply Advance counters (max coalescing) and validate against the
        // pre-existing pins.
        for update in updates {
            let key: &str = update.user().as_str();
            let entry = coalesced
                .get_mut(key)
                .ok_or(CliError::PinRollbackDetected)?;
            if let IdentityUpdate::Advance {
                root_generation,
                roster_seq,
                ..
            } = *update
            {
                entry.root_generation = entry.root_generation.max(root_generation);
                entry.roster_seq = entry.roster_seq.max(roster_seq);
                entry.has_advance = true;
            }
        }
        for (key, entry) in &coalesced {
            // Constant-time check against the pre-existing pin: a silent
            // root-key swap must never be observable via timing.
            if let Some(pin) = file.pins.get(*key) {
                if pin.rpk_u.len() != entry.rpk_u.len()
                    || !bool::from(pin.rpk_u.as_slice().ct_eq(entry.rpk_u.as_slice()))
                {
                    return Err(CliError::PinRollbackDetected);
                }
            }
        }
        // Cap enforcement: count only distinct NEW user entries.
        let added = coalesced
            .keys()
            .filter(|key| !file.pins.contains_key(**key))
            .count();
        if file.pins.len() + added > self.max_pinned_users {
            return Err(CliError::pin_cap_exceeded(
                PinCapKind::Count,
                self.max_pinned_users,
            ));
        }
        // ---- Phase 2: mutate in memory ONLY after ALL validation passed ----
        for (key, entry) in coalesced {
            match file.pins.get(key) {
                None => {
                    file.pins.insert(
                        key.to_owned(),
                        IdentityPin {
                            rpk_u: entry.rpk_u,
                            root_generation: entry.root_generation,
                            highest_roster_seq: entry.roster_seq,
                        },
                    );
                }
                Some(_) => {
                    let pin_entry = file
                        .pins
                        .get_mut(key)
                        .ok_or(CliError::PinRollbackDetected)?;
                    if entry.has_advance {
                        pin_entry.root_generation =
                            pin_entry.root_generation.max(entry.root_generation);
                        pin_entry.highest_roster_seq =
                            pin_entry.highest_roster_seq.max(entry.roster_seq);
                    }
                }
            }
        }
        Ok(())
    }

    /// Restore a previously loaded pin file's exact on-disk bytes.
    ///
    /// Used by the pre-decrypt gate's two-phase Step 7 commit to roll back the
    /// identity pin file when the SECOND persist (the workspace state file)
    /// fails with an I/O error, so no partial commit is ever observable.
    ///
    /// # Errors
    ///
    /// I/O errors from the hardened pin-file writer.
    pub(crate) fn restore_from_file(&self, file: &IdentityPinFile) -> Result<()> {
        self.persist(file)
    }
}

#[cfg(test)]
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

    fn user(name: &str) -> crate::error::Result<UserId> {
        Ok(UserId::new(name)?)
    }

    /// Unwrap a `Result<Option<IdentityPin>>` into the pin, failing the test
    /// with a typed error when absent (expect-free helper).
    fn expect_pin(pin: Option<IdentityPin>) -> crate::error::Result<IdentityPin> {
        pin.ok_or(CliError::PinFileCorrupt)
    }

    /// Whether a `Duration::ZERO` store call failed with the expected
    /// fail-closed lock-contention error (`CliError::Io(AlreadyExists)`).
    fn is_zero_timeout_contention(err: &CliError) -> bool {
        matches!(err, CliError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists)
    }

    /// Whether a `Duration::ZERO` store call failed with the expected
    /// fail-closed contention error — either lock contention
    /// (`AlreadyExists`) or a monotonicity rejection (`PinRollbackDetected`
    /// when a concurrent writer advanced the counters between load and
    /// persist). Both are legitimate fail-closed outcomes under zero-timeout
    /// contention; anything else fails the test.
    fn is_zero_timeout_tolerated(err: &CliError) -> bool {
        is_zero_timeout_contention(err) || err == &CliError::PinRollbackDetected
    }

    #[test]
    fn tofu_first_encounter_pins_root_key() -> crate::error::Result<()> {
        let path = temp_path("tofu");
        let store = IdentityPinStore::open(&path)?;
        assert_eq!(store.pinned_count()?, 0);

        store.verify_and_advance(&user("alice")?, &[1u8; 32], 1, 0)?;
        let pin = expect_pin(store.pin(&user("alice")?)?)?;
        assert_eq!(pin.rpk_u, vec![1u8; 32]);
        assert_eq!(pin.root_generation, 1);
        assert_eq!(pin.highest_roster_seq, 0);

        // Re-encounter with identical key and non-decreasing counters is fine.
        store.verify_and_advance(&user("alice")?, &[1u8; 32], 1, 5)?;
        let pin = expect_pin(store.pin(&user("alice")?)?)?;
        assert_eq!(pin.highest_roster_seq, 5);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn silent_root_key_swap_fails_closed() -> crate::error::Result<()> {
        let path = temp_path("swap");
        let store = IdentityPinStore::open(&path)?;
        store.verify_and_advance(&user("alice")?, &[1u8; 32], 1, 0)?;
        assert_eq!(
            store
                .verify_and_advance(&user("alice")?, &[2u8; 32], 1, 0)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Different length also fails closed.
        assert_eq!(
            store
                .verify_and_advance(&user("alice")?, &[1u8; 31], 1, 0)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // The pin never changed.
        let pin = expect_pin(store.pin(&user("alice")?)?)?;
        assert_eq!(pin.rpk_u, vec![1u8; 32]);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn root_generation_and_roster_seq_rollbacks_fail_closed() -> crate::error::Result<()> {
        let path = temp_path("rollback");
        let store = IdentityPinStore::open(&path)?;
        store.verify_and_advance(&user("bob")?, &[7u8; 32], 5, 10)?;
        assert_eq!(
            store
                .verify_and_advance(&user("bob")?, &[7u8; 32], 4, 10)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance(&user("bob")?, &[7u8; 32], 5, 9)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Forward progress is accepted and persisted.
        store.verify_and_advance(&user("bob")?, &[7u8; 32], 6, 11)?;
        let pin = expect_pin(store.pin(&user("bob")?)?)?;
        assert_eq!(pin.root_generation, 6);
        assert_eq!(pin.highest_roster_seq, 11);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn pin_count_cap_fails_closed_without_eviction() -> crate::error::Result<()> {
        let path = temp_path("cap");
        let store = IdentityPinStore::with_limits(&path, 2, LOCK_TIMEOUT)?;
        store.verify_and_advance(&user("u1")?, &[1u8; 32], 1, 0)?;
        store.verify_and_advance(&user("u2")?, &[2u8; 32], 1, 0)?;
        assert_eq!(
            store
                .verify_and_advance(&user("u3")?, &[3u8; 32], 1, 0)
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 2))
        );
        // Existing pins are untouched (no eviction).
        assert_eq!(store.pinned_count()?, 2);
        assert!(store.pin(&user("u3")?)?.is_none());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn empty_rpk_is_rejected() -> crate::error::Result<()> {
        let path = temp_path("empty-rpk");
        let store = IdentityPinStore::open(&path)?;
        assert!(store
            .verify_and_advance(&user("alice")?, &[], 1, 0)
            .is_err());
        assert_eq!(store.pinned_count()?, 0);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn corrupt_pin_file_fails_closed_never_resets() -> crate::error::Result<()> {
        let path = temp_path("corrupt");
        let store = IdentityPinStore::open(&path)?;
        store.verify_and_advance(&user("alice")?, &[1u8; 32], 1, 0)?;
        // Truncate the file: reads must fail closed, not reset.
        let _ = std::fs::write(&path, br#"{"version":1,"pins":{"alice"#);
        assert_eq!(
            store.pin(&user("alice")?).err(),
            Some(CliError::PinFileCorrupt)
        );
        assert!(store
            .verify_and_advance(&user("alice")?, &[1u8; 32], 1, 0)
            .is_err());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn persisted_file_mode_is_0600() -> crate::error::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        let store = IdentityPinStore::open(&path)?;
        store.verify_and_advance(&user("alice")?, &[1u8; 32], 1, 0)?;
        let meta = std::fs::metadata(&path)?;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn zero_knowledge_only_public_pins_persisted() -> crate::error::Result<()> {
        let path = temp_path("zk");
        let store = IdentityPinStore::open(&path)?;
        store.verify_and_advance(&user("alice")?, &[9u8; 32], 3, 42)?;
        let raw = std::fs::read_to_string(&path)?;
        // Only the public key, generation, and counters appear — no plaintext
        // document material of any kind is representable in this schema.
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        let pins = parsed
            .get("pins")
            .and_then(|v| v.as_object())
            .ok_or(CliError::PinFileCorrupt)?;
        assert_eq!(pins.len(), 1);
        let entry = pins.get("alice").ok_or(CliError::PinFileCorrupt)?;
        assert!(entry.get("root_generation").is_some());
        assert!(entry.get("highest_roster_seq").is_some());
        assert!(entry.get("rpk_u").is_some());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn pin_root_key_if_absent_tofu_inserts_zero_counters_never_regresses(
    ) -> crate::error::Result<()> {
        let path = temp_path("pin-if-absent");
        let store = IdentityPinStore::open(&path)?;

        // Absent: TOFU insert of (rpk, 0, 0).
        store.pin_root_key_if_absent(&user("owner")?, &[5u8; 32])?;
        let pin = expect_pin(store.pin(&user("owner")?)?)?;
        assert_eq!(pin.rpk_u, vec![5u8; 32]);
        assert_eq!(pin.root_generation, 0);
        assert_eq!(pin.highest_roster_seq, 0);

        // Present-same: idempotent no-op, counters untouched.
        store.pin_root_key_if_absent(&user("owner")?, &[5u8; 32])?;
        let pin = expect_pin(store.pin(&user("owner")?)?)?;
        assert_eq!(pin.rpk_u, vec![5u8; 32]);
        assert_eq!(pin.root_generation, 0);
        assert_eq!(pin.highest_roster_seq, 0);

        // Counters advanced by a genuine roster lineage are never lowered by
        // pin_root_key_if_absent.
        store.verify_and_advance(&user("owner")?, &[5u8; 32], 3, 42)?;
        store.pin_root_key_if_absent(&user("owner")?, &[5u8; 32])?;
        let pin = expect_pin(store.pin(&user("owner")?)?)?;
        assert_eq!(pin.root_generation, 3);
        assert_eq!(pin.highest_roster_seq, 42);

        // Present-mismatch: constant-time ct_eq rejection (same and different
        // length both fail closed with PinRollbackDetected); pin unchanged.
        assert_eq!(
            store
                .pin_root_key_if_absent(&user("owner")?, &[6u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .pin_root_key_if_absent(&user("owner")?, &[5u8; 31])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        let pin = expect_pin(store.pin(&user("owner")?)?)?;
        assert_eq!(pin.rpk_u, vec![5u8; 32]);

        // Empty rpk rejected; no pin created for a new user.
        assert!(store.pin_root_key_if_absent(&user("owner")?, &[]).is_err());
        assert!(store
            .pin_root_key_if_absent(&user("new-user")?, &[])
            .is_err());
        assert!(store.pin(&user("new-user")?)?.is_none());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn pin_root_key_if_absent_cap_enforced_only_for_absent_users() -> crate::error::Result<()> {
        let path = temp_path("pin-if-absent-cap");
        let store = IdentityPinStore::with_limits(&path, 2, LOCK_TIMEOUT)?;
        store.pin_root_key_if_absent(&user("u1")?, &[1u8; 32])?;
        store.pin_root_key_if_absent(&user("u2")?, &[2u8; 32])?;
        // At cap: an absent user fails closed with the standard count-cap error.
        assert_eq!(
            store.pin_root_key_if_absent(&user("u3")?, &[3u8; 32]).err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 2))
        );
        assert_eq!(store.pinned_count()?, 2);
        assert!(store.pin(&user("u3")?)?.is_none());
        // An already-pinned user with a matching key still verifies at cap.
        store.pin_root_key_if_absent(&user("u1")?, &[1u8; 32])?;
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn pin_root_key_if_absent_concurrent_never_regresses_counters() -> crate::error::Result<()> {
        // Concurrent pin_root_key_if_absent calls for the same user must all
        // observe a consistent (rpk, 0, 0) pin and never regress counters that
        // a concurrent verify_and_advance lineage has advanced.
        let path = temp_path("pin-if-absent-concurrent");
        {
            let store = IdentityPinStore::open(&path)?;
            store.verify_and_advance(&user("owner")?, &[7u8; 32], 3, 42)?;
        }
        let succeeded = std::sync::Arc::new(AtomicUsize::new(0));
        let handles: Vec<std::thread::JoinHandle<crate::error::Result<()>>> = (0..8)
            .map(|_| {
                let path = path.clone();
                let succeeded = std::sync::Arc::clone(&succeeded);
                std::thread::spawn(move || -> crate::error::Result<()> {
                    // Zero timeout: contention must fail closed, never reset.
                    // Only the expected AlreadyExists contention error is
                    // tolerated for EVERY zero-timeout call.
                    match IdentityPinStore::with_limits(&path, 64, std::time::Duration::ZERO) {
                        Ok(store) => {
                            // Matching key: idempotent no-op, counters
                            // untouched. Only the expected fail-closed
                            // contention outcome is tolerated under zero
                            // timeout; the success arm counts toward the
                            // "at least one worker fully succeeded" assertion.
                            match store.pin_root_key_if_absent(&user("owner")?, &[7u8; 32]) {
                                Ok(()) => {
                                    succeeded.fetch_add(1, Ordering::SeqCst);
                                }
                                Err(err) => assert!(
                                    is_zero_timeout_contention(&err),
                                    "unexpected error from zero-timeout pin_root_key_if_absent: {err:?}"
                                ),
                            }
                            match store.pin(&user("owner")?) {
                                Ok(Some(pin)) => {
                                    assert_eq!(pin.rpk_u, vec![7u8; 32]);
                                    assert_eq!(pin.root_generation, 3);
                                    assert_eq!(pin.highest_roster_seq, 42);
                                }
                                Ok(None) => {
                                    return Err(CliError::PinFileCorrupt);
                                }
                                Err(err) => assert!(
                                    is_zero_timeout_contention(&err),
                                    "unexpected error from zero-timeout pin: {err:?}"
                                ),
                            }
                            match store.pin_root_key_if_absent(&user("owner")?, &[8u8; 32]) {
                                Ok(()) => {
                                    return Err(CliError::verification_failed(
                                        "mismatching key must fail closed",
                                    ));
                                }
                                Err(err) => assert!(
                                    is_zero_timeout_tolerated(&err),
                                    "unexpected error from zero-timeout mismatching-key pin: {err:?}"
                                ),
                            }
                        }
                        Err(err) => assert!(
                            is_zero_timeout_contention(&err),
                            "unexpected error from zero-timeout open: {err:?}"
                        ),
                    }
                    Ok(())
                })
            })
            .collect();
        for handle in handles {
            handle
                .join()
                .map_err(|_| CliError::verification_failed("worker-panic"))??;
        }
        // At least one worker must have fully succeeded.
        assert!(succeeded.load(Ordering::SeqCst) >= 1);
        let store = IdentityPinStore::open(&path)?;
        let pin = expect_pin(store.pin(&user("owner")?)?)?;
        assert_eq!(pin.root_generation, 3);
        assert_eq!(pin.highest_roster_seq, 42);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn concurrent_open_never_wipes_populated_pins() -> crate::error::Result<()> {
        // Locked init: many concurrent opens of an existing store must all
        // observe the same populated pins — never a TOCTOU wipe back to empty.
        let path = temp_path("concurrent-open");
        {
            let store = IdentityPinStore::open(&path)?;
            store.verify_and_advance(&user("alice")?, &[1u8; 32], 1, 0)?;
        }
        let handles: Vec<std::thread::JoinHandle<crate::error::Result<()>>> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || -> crate::error::Result<()> {
                    // Zero timeout: contention must fail closed, never reset.
                    // Tolerate only the expected AlreadyExists contention error.
                    match IdentityPinStore::with_limits(&path, 64, std::time::Duration::ZERO) {
                        Ok(store) => {
                            match store.pinned_count() {
                                Ok(count) => assert_eq!(count, 1),
                                Err(err) => assert!(
                                    is_zero_timeout_contention(&err),
                                    "unexpected error from zero-timeout pinned_count: {err:?}"
                                ),
                            }
                            match store.pin(&user("alice")?) {
                                Ok(pin) => assert!(pin.is_some()),
                                Err(err) => assert!(
                                    is_zero_timeout_contention(&err),
                                    "unexpected error from zero-timeout pin: {err:?}"
                                ),
                            }
                        }
                        Err(err) => assert!(
                            is_zero_timeout_contention(&err),
                            "unexpected error from zero-timeout open: {err:?}"
                        ),
                    }
                    Ok(())
                })
            })
            .collect();
        for handle in handles {
            handle
                .join()
                .map_err(|_| CliError::verification_failed("worker-panic"))??;
        }
        let store = IdentityPinStore::open(&path)?;
        assert_eq!(store.pinned_count()?, 1);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    // ---- verify_and_advance_batch coverage ----

    #[test]
    fn batch_rejects_empty_rpk_without_mutation() -> crate::error::Result<()> {
        let path = temp_path("batch-empty-rpk");
        let store = IdentityPinStore::open(&path)?;
        let alice = user("alice")?;
        let err = store
            .verify_and_advance_batch(&[IdentityUpdate::Advance {
                user: &alice,
                rpk_u: &[],
                root_generation: 1,
                roster_seq: 1,
            }])
            .err()
            .ok_or(CliError::verification_failed("expected-empty-rpk"))?;
        assert_eq!(err, CliError::verification_failed("empty-rpk"));
        assert_eq!(store.pinned_count()?, 0);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_rejects_intra_batch_rpk_mismatch() -> crate::error::Result<()> {
        let path = temp_path("batch-intra-mismatch");
        let store = IdentityPinStore::open(&path)?;
        let alice = user("alice")?;
        let err = store
            .verify_and_advance_batch(&[
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[1u8; 32],
                    root_generation: 1,
                    roster_seq: 1,
                },
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[2u8; 32],
                    root_generation: 1,
                    roster_seq: 1,
                },
            ])
            .err()
            .ok_or(CliError::verification_failed("expected-mismatch"))?;
        assert_eq!(err, CliError::PinRollbackDetected);
        assert_eq!(store.pinned_count()?, 0);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_rejects_rpk_mismatch_against_existing_pin() -> crate::error::Result<()> {
        let path = temp_path("batch-existing-mismatch");
        let store = IdentityPinStore::open(&path)?;
        let alice = user("alice")?;
        store.verify_and_advance(&alice, &[1u8; 32], 1, 1)?;
        let err = store
            .verify_and_advance_batch(&[IdentityUpdate::Advance {
                user: &alice,
                rpk_u: &[2u8; 32],
                root_generation: 2,
                roster_seq: 2,
            }])
            .err()
            .ok_or(CliError::verification_failed("expected-mismatch"))?;
        assert_eq!(err, CliError::PinRollbackDetected);
        let pin = expect_pin(store.pin(&alice)?)?;
        assert_eq!(pin.rpk_u, vec![1u8; 32]);
        assert_eq!(pin.root_generation, 1);
        assert_eq!(pin.highest_roster_seq, 1);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_coalesces_duplicate_users_by_max_counters() -> crate::error::Result<()> {
        let path = temp_path("batch-coalesce");
        let store = IdentityPinStore::open(&path)?;
        let alice = user("alice")?;
        // Dual-role: writer advance (gen 1, seq 5) plus rotator advance
        // (gen 3, seq 42) for the SAME identity coalesce to max counters.
        store.verify_and_advance_batch(&[
            IdentityUpdate::Advance {
                user: &alice,
                rpk_u: &[4u8; 32],
                root_generation: 1,
                roster_seq: 5,
            },
            IdentityUpdate::Advance {
                user: &alice,
                rpk_u: &[4u8; 32],
                root_generation: 3,
                roster_seq: 42,
            },
        ])?;
        let pin = expect_pin(store.pin(&alice)?)?;
        assert_eq!(pin.root_generation, 3);
        assert_eq!(pin.highest_roster_seq, 42);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_rollback_leaves_disk_byte_identical() -> crate::error::Result<()> {
        let path = temp_path("batch-rollback");
        let store = IdentityPinStore::with_limits(&path, 4, LOCK_TIMEOUT)?;
        let alice = user("alice")?;
        store.verify_and_advance(&alice, &[1u8; 32], 5, 10)?;
        let before = std::fs::read(&path)?;
        let bob = user("bob")?;
        // A batch mixing a rolled-back alice advance and a brand-new bob must
        // reject the ENTIRE batch with zero on-disk mutation.
        let err = store
            .verify_and_advance_batch(&[
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[1u8; 32],
                    root_generation: 4,
                    roster_seq: 10,
                },
                IdentityUpdate::Advance {
                    user: &bob,
                    rpk_u: &[2u8; 32],
                    root_generation: 1,
                    roster_seq: 1,
                },
            ])
            .err()
            .ok_or(CliError::verification_failed("expected-rollback"))?;
        assert_eq!(err, CliError::PinRollbackDetected);
        let after = std::fs::read(&path)?;
        assert_eq!(before, after, "failed batch must not mutate the pin file");
        assert!(store.pin(&bob)?.is_none());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_rejects_split_counter_rollback_for_one_user() -> crate::error::Result<()> {
        let path = temp_path("batch-split-rollback");
        let store = IdentityPinStore::open(&path)?;
        let alice = user("alice")?;
        // Pre-existing pin: (gen=5, seq=10).
        store.verify_and_advance(&alice, &[1u8; 32], 5, 10)?;
        let before = std::fs::read(&path)?;
        // Split-counter rollback: entry A regresses root_generation (6 >= 5 ok,
        // but seq 1 < 10 regresses) and entry B regresses roster_seq (gen 1 < 5,
        // seq 12 >= 10 ok). Neither entry alone regresses BOTH counters, but
        // EACH violates monotonicity against the pre-existing pin, so pre-
        // coalescing max() must NOT mask either regression.
        let err = store
            .verify_and_advance_batch(&[
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[1u8; 32],
                    root_generation: 6,
                    roster_seq: 1,
                },
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[1u8; 32],
                    root_generation: 1,
                    roster_seq: 12,
                },
            ])
            .err()
            .ok_or(CliError::verification_failed("expected-rollback"))?;
        assert_eq!(err, CliError::PinRollbackDetected);
        let after = std::fs::read(&path)?;
        assert_eq!(
            before, after,
            "rolled-back batch must not mutate the pin file"
        );
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_rejects_mixed_valid_and_rolled_back_entries() -> crate::error::Result<()> {
        let path = temp_path("batch-mixed-rollback");
        let store = IdentityPinStore::open(&path)?;
        let alice = user("alice")?;
        // Pre-existing pin: (gen=5, seq=10).
        store.verify_and_advance(&alice, &[1u8; 32], 5, 10)?;
        let before = std::fs::read(&path)?;
        // Mixed batch: entry A is a valid advance (6, 12); entry B is a
        // rolled-back advance (5, 3 — seq regresses). Pre-coalescing max()
        // previously masked B; every entry is now validated individually.
        let err = store
            .verify_and_advance_batch(&[
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[1u8; 32],
                    root_generation: 6,
                    roster_seq: 12,
                },
                IdentityUpdate::Advance {
                    user: &alice,
                    rpk_u: &[1u8; 32],
                    root_generation: 5,
                    roster_seq: 3,
                },
            ])
            .err()
            .ok_or(CliError::verification_failed("expected-rollback"))?;
        assert_eq!(err, CliError::PinRollbackDetected);
        let after = std::fs::read(&path)?;
        assert_eq!(before, after, "mixed batch must not mutate the pin file");
        // A valid-only batch for the same user still succeeds.
        store.verify_and_advance_batch(&[IdentityUpdate::Advance {
            user: &alice,
            rpk_u: &[1u8; 32],
            root_generation: 6,
            roster_seq: 12,
        }])?;
        let pin = expect_pin(store.pin(&alice)?)?;
        assert_eq!(pin.root_generation, 6);
        assert_eq!(pin.highest_roster_seq, 12);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }

    #[test]
    fn batch_cap_exhaustion_leaves_disk_byte_identical() -> crate::error::Result<()> {
        let path = temp_path("batch-cap");
        let store = IdentityPinStore::with_limits(&path, 2, LOCK_TIMEOUT)?;
        let u1 = user("u1")?;
        let u2 = user("u2")?;
        let u3 = user("u3")?;
        store.verify_and_advance(&u1, &[1u8; 32], 1, 0)?;
        let before = std::fs::read(&path)?;
        // A batch introducing two NEW users against a cap of 2 fails closed
        // with zero on-disk mutation.
        let err = store
            .verify_and_advance_batch(&[
                IdentityUpdate::Advance {
                    user: &u2,
                    rpk_u: &[2u8; 32],
                    root_generation: 1,
                    roster_seq: 1,
                },
                IdentityUpdate::Advance {
                    user: &u3,
                    rpk_u: &[3u8; 32],
                    root_generation: 1,
                    roster_seq: 1,
                },
            ])
            .err()
            .ok_or(CliError::verification_failed("expected-cap"))?;
        assert_eq!(err, CliError::pin_cap_exceeded(PinCapKind::Count, 2));
        let after = std::fs::read(&path)?;
        assert_eq!(before, after, "cap-exhausted batch must not mutate");
        assert_eq!(store.pinned_count()?, 1);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        Ok(())
    }
}
