//! [`WorkspaceStateStore`] — client-side monotonic trust pin store for
//! workspace authority state and per-resource freshness pins.
//!
//! Security contract (fail-closed everywhere):
//!
//! - **Monotonicity:** `authority_seq`, per-resource `revision`,
//!   `key_version`, and `authority_seq` pins may never regress; any rollback
//!   fails closed with [`CliError::PinRollbackDetected`].
//! - **Zero-knowledge persistence:** only monotonic counters, blob SHA-256
//!   digests, key-version counters, and WKEK key commitments (public hashes)
//!   are persisted. No plaintext, DEK/WKEK values, original filenames, or
//!   folder paths ever reach this store.
//! - **Hard caps:** the number of pinned workspaces and per-workspace pinned
//!   resources are bounded; exceeding either bound fails closed with
//!   [`CliError::PinCapExceeded`] — never evicts or truncates. Serialized
//!   files additionally respect the hard 4 MiB ceiling enforced by
//!   [`crate::pin_file`].
//! - **Fail-closed I/O:** all reads/writes flow through the hardened
//!   [`crate::pin_file`] layer (`0o600`, `O_NOFOLLOW`, exclusive OS lockfile,
//!   bounded reads, corrupt JSON rejected).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use veil_core::{ResourceId, WorkspaceId};

use crate::error::{CliError, PinCapKind, Result};
use crate::pin_file::{self, PinFileLock, LOCK_TIMEOUT};

/// Default maximum number of distinct pinned workspaces.
pub const DEFAULT_MAX_PINNED_WORKSPACES: usize = 32;

/// Default maximum number of distinct pinned resources per workspace.
pub const DEFAULT_MAX_PINNED_RESOURCES: usize = 1_024;

/// Default exclusive lockfile contention budget.
pub const DEFAULT_LOCK_TIMEOUT: Duration = LOCK_TIMEOUT;

/// Fixed-size hex-encoded digest (SHA-256) used for blob pins and WKEK key
/// commitments.
type Hex32 = String;

/// Persisted monotonic trust pins for one workspace: the highest observed
/// authority sequence, the genesis WKEK version, the current WKEK version, and
/// the WKEK key commitment (public hash only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspacePin {
    /// Highest observed workspace authority sequence.
    pub authority_seq: u64,
    /// Genesis WKEK version observed at first pin.
    pub genesis_wk_version: u64,
    /// Highest observed WKEK version.
    pub wk_version: u64,
    /// WKEK key commitment (public hash of the WKEK; never the WKEK itself).
    pub wkek_key_commitment: Hex32,
}

/// Persisted monotonic freshness pins for one resource (document).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePin {
    /// Highest observed document revision.
    pub highest_revision: u64,
    /// SHA-256 hex digest of the latest observed blob.
    pub last_blob_sha256: Hex32,
    /// Highest observed key version protecting the resource.
    pub last_key_version: u64,
    /// Highest authority sequence observed when this resource was last pinned.
    pub last_authority_seq: u64,
}

/// On-disk JSON shape of the workspace state store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WorkspaceStateFile {
    /// Schema version (bump on incompatible format changes).
    version: u32,
    /// Workspace-level pins keyed by validated workspace id.
    workspaces: BTreeMap<String, WorkspacePin>,
    /// Per-resource pins keyed by `"<workspace>/<resource>"`.
    resources: BTreeMap<String, ResourcePin>,
}

/// Client-side monotonic trust pin store for workspace and resource state.
///
/// All mutations are guarded by the exclusive OS lockfile from
/// [`crate::pin_file::PinFileLock`] and persisted atomically with mode
/// `0o600` and `O_NOFOLLOW`.
#[derive(Debug)]
pub struct WorkspaceStateStore {
    path: PathBuf,
    max_pinned_workspaces: usize,
    max_pinned_resources: usize,
    lock_timeout: Duration,
}

impl WorkspaceStateStore {
    /// Open (creating on first use) the workspace state store at `path`.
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
        Self::with_limits(
            path,
            DEFAULT_MAX_PINNED_WORKSPACES,
            DEFAULT_MAX_PINNED_RESOURCES,
            DEFAULT_LOCK_TIMEOUT,
        )
    }

    /// Open the workspace state store with explicit bounds.
    ///
    /// # Errors
    ///
    /// Same as [`WorkspaceStateStore::open`].
    pub fn with_limits(
        path: &Path,
        max_pinned_workspaces: usize,
        max_pinned_resources: usize,
        lock_timeout: Duration,
    ) -> Result<Self> {
        // `pin_file::validate_path` is private to that module; the public
        // `PinFileLock::acquire` performs the identical validation
        // (empty/traversal/NUL/control rejection) before any I/O.
        let store = Self {
            path: path.to_path_buf(),
            max_pinned_workspaces,
            max_pinned_resources,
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
                store.persist(&WorkspaceStateFile {
                    version: 1,
                    workspaces: BTreeMap::new(),
                    resources: BTreeMap::new(),
                })?;
            }
            Err(err) => return Err(CliError::from(err)),
        }
        Ok(store)
    }

    /// Verify an observed workspace authority state against the pinned trust
    /// state and advance the pins (TOFU on first verified encounter).
    ///
    /// Fails closed when:
    /// - the workspace is not yet pinned and the workspace pin cap is reached,
    /// - `authority_seq` regresses below the pinned authority sequence,
    /// - `wk_version` regresses below the pinned WKEK version.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::PinCapExceeded`] or
    /// [`CliError::PinRollbackDetected`] on any fail-closed condition, plus
    /// I/O errors from the hardened pin-file layer.
    pub fn verify_and_advance_workspace(
        &self,
        workspace: &WorkspaceId,
        authority_seq: u64,
        genesis_wk_version: u64,
        wk_version: u64,
        wkek_key_commitment: &[u8; 32],
    ) -> Result<()> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let mut file = self.load()?;
        let key = workspace.as_str().to_owned();
        match file.workspaces.get(&key) {
            None => {
                if file.workspaces.len() >= self.max_pinned_workspaces {
                    return Err(CliError::pin_cap_exceeded(
                        PinCapKind::Count,
                        self.max_pinned_workspaces,
                    ));
                }
                file.workspaces.insert(
                    key,
                    WorkspacePin {
                        authority_seq,
                        genesis_wk_version,
                        wk_version,
                        wkek_key_commitment: hex::encode(wkek_key_commitment),
                    },
                );
            }
            Some(pin) => {
                if authority_seq < pin.authority_seq {
                    return Err(CliError::PinRollbackDetected);
                }
                if wk_version < pin.wk_version {
                    return Err(CliError::PinRollbackDetected);
                }
                // The genesis WKEK version is an IMMUTABLE floor: a lowered
                // genesis version is a rollback of the workspace's key history
                // and fails closed (never silently absorbed via min()).
                if genesis_wk_version < pin.genesis_wk_version {
                    return Err(CliError::PinRollbackDetected);
                }
                // Same-epoch equivocation: while the WKEK epoch version is
                // unchanged, the WKEK key commitment is IMMUTABLE. A different
                // commitment at the same epoch means the server is trying to
                // swap the epoch key without a rotation — fail closed with
                // constant-time comparison.
                if wk_version == pin.wk_version {
                    let pinned: [u8; 32] = hex::decode(pin.wkek_key_commitment.as_bytes())
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                        .ok_or(CliError::PinFileCorrupt)?;
                    if wkek_key_commitment.ct_eq(&pinned).unwrap_u8() != 1u8 {
                        return Err(CliError::PinRollbackDetected);
                    }
                    let entry = file
                        .workspaces
                        .get_mut(&key)
                        .ok_or(CliError::PinRollbackDetected)?;
                    entry.authority_seq = entry.authority_seq.max(authority_seq);
                    entry.genesis_wk_version = entry.genesis_wk_version.max(genesis_wk_version);
                    return self.persist(&file);
                }
                // Cross-epoch rotation (wk_version > pinned): record the newest
                // commitment observed at the higher epoch.
                let entry = file
                    .workspaces
                    .get_mut(&key)
                    .ok_or(CliError::PinRollbackDetected)?;
                entry.authority_seq = entry.authority_seq.max(authority_seq);
                entry.genesis_wk_version = entry.genesis_wk_version.max(genesis_wk_version);
                entry.wk_version = entry.wk_version.max(wk_version);
                entry.wkek_key_commitment = hex::encode(wkek_key_commitment);
            }
        }
        self.persist(&file)
    }

    /// Verify an observed resource freshness state against the pinned trust
    /// state and advance the pins (TOFU on first verified encounter).
    ///
    /// Fails closed when:
    /// - the resource is not yet pinned and the per-workspace resource pin cap
    ///   is reached,
    /// - `revision` regresses below the pinned highest revision,
    /// - `key_version` regresses below the pinned key version,
    /// - `authority_seq` regresses below the workspace's pinned authority
    ///   sequence (when the workspace is pinned),
    /// - `prev_blob_sha256` (when supplied) does not chain from the pinned
    ///   previous blob digest for a revision > 1.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::PinCapExceeded`] or
    /// [`CliError::PinRollbackDetected`] on any fail-closed condition, plus
    /// I/O errors from the hardened pin-file layer.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_advance_resource(
        &self,
        workspace: &WorkspaceId,
        resource: &ResourceId,
        revision: u64,
        blob_sha256: &[u8; 32],
        key_version: u64,
        authority_seq: u64,
        prev_blob_sha256: Option<&[u8; 32]>,
    ) -> Result<()> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let mut file = self.load()?;
        // Cross-check the resource's authority sequence against the workspace
        // pin when one exists: a rollback of the workspace authority sequence
        // must never be accepted through a resource pin.
        if let Some(ws_pin) = file.workspaces.get(workspace.as_str()) {
            if authority_seq < ws_pin.authority_seq {
                return Err(CliError::PinRollbackDetected);
            }
        }
        let key = resource_key(workspace, resource);
        match file.resources.get(&key) {
            None => {
                if self.resource_count(&file, workspace) >= self.max_pinned_resources {
                    return Err(CliError::pin_cap_exceeded(
                        PinCapKind::Count,
                        self.max_pinned_resources,
                    ));
                }
                // A first-pinned resource at revision > 1 must not claim the
                // all-zero genesis digest as its predecessor.
                if revision == 1 && prev_blob_sha256.is_some_and(|prev| *prev != [0u8; 32]) {
                    return Err(CliError::PinRollbackDetected);
                }
                if revision > 1 && prev_blob_sha256.is_some_and(|prev| *prev == [0u8; 32]) {
                    return Err(CliError::PinRollbackDetected);
                }
                file.resources.insert(
                    key,
                    ResourcePin {
                        highest_revision: revision,
                        last_blob_sha256: hex::encode(blob_sha256),
                        last_key_version: key_version,
                        last_authority_seq: authority_seq,
                    },
                );
            }
            Some(pin) => {
                if revision < pin.highest_revision {
                    return Err(CliError::PinRollbackDetected);
                }
                if key_version < pin.last_key_version {
                    return Err(CliError::PinRollbackDetected);
                }
                if authority_seq < pin.last_authority_seq {
                    return Err(CliError::PinRollbackDetected);
                }
                // `prev_blob_sha256` chain enforcement: when the caller supplies
                // the commitment's previous-blob digest, re-opening the same
                // revision must match the pinned blob digest (no equivocation),
                // and advancing to a newer revision must chain from the pinned
                // previous blob digest (no chain break).
                if let Some(prev) = prev_blob_sha256 {
                    let pinned_last: [u8; 32] = hex::decode(pin.last_blob_sha256.as_bytes())
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                        .ok_or(CliError::PinFileCorrupt)?;
                    if revision == pin.highest_revision {
                        if blob_sha256.ct_eq(&pinned_last).unwrap_u8() != 1u8 {
                            return Err(CliError::PinRollbackDetected);
                        }
                    } else if prev.ct_eq(&pinned_last).unwrap_u8() != 1u8 {
                        return Err(CliError::PinRollbackDetected);
                    }
                }
                let entry = file
                    .resources
                    .get_mut(&key)
                    .ok_or(CliError::PinRollbackDetected)?;
                entry.highest_revision = entry.highest_revision.max(revision);
                entry.last_key_version = entry.last_key_version.max(key_version);
                entry.last_authority_seq = entry.last_authority_seq.max(authority_seq);
                if revision > 0 {
                    // A newer revision may legitimately rotate the blob and the
                    // protecting key version; record the newest observations.
                    entry.last_blob_sha256 = hex::encode(blob_sha256);
                }
            }
        }
        self.persist(&file)
    }

    /// Look up the current workspace pin, if any.
    ///
    /// # Errors
    ///
    /// Propagates load errors (corrupt/truncated pin files fail closed).
    pub fn workspace_pin(&self, workspace: &WorkspaceId) -> Result<Option<WorkspacePin>> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let file = self.load()?;
        Ok(file.workspaces.get(workspace.as_str()).cloned())
    }

    /// Look up the current resource pin, if any.
    ///
    /// # Errors
    ///
    /// Propagates load errors.
    pub fn resource_pin(
        &self,
        workspace: &WorkspaceId,
        resource: &ResourceId,
    ) -> Result<Option<ResourcePin>> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let file = self.load()?;
        Ok(file
            .resources
            .get(&resource_key(workspace, resource))
            .cloned())
    }

    /// Number of currently pinned workspaces.
    ///
    /// # Errors
    ///
    /// Propagates load errors.
    pub fn pinned_workspace_count(&self) -> Result<usize> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        Ok(self.load()?.workspaces.len())
    }

    /// Number of currently pinned resources for `workspace`.
    ///
    /// # Errors
    ///
    /// Propagates load errors.
    pub fn pinned_resource_count(&self, workspace: &WorkspaceId) -> Result<usize> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        Ok(self.resource_count(&self.load()?, workspace))
    }

    /// Count pinned resources belonging to `workspace` in a loaded file.
    fn resource_count(&self, file: &WorkspaceStateFile, workspace: &WorkspaceId) -> usize {
        let prefix = resource_prefix(workspace);
        file.resources
            .keys()
            .filter(|key| key.starts_with(prefix.as_str()))
            .count()
    }

    /// Load and structurally validate the on-disk pin file.
    fn load(&self) -> Result<WorkspaceStateFile> {
        let file: WorkspaceStateFile = pin_file::read_pin_json(&self.path)?;
        if file.version != 1 {
            return Err(CliError::PinFileCorrupt);
        }
        Ok(file)
    }

    /// Persist the pin file atomically through the hardened writer.
    fn persist(&self, file: &WorkspaceStateFile) -> Result<()> {
        pin_file::write_pin_json_atomic(&self.path, file)
    }
}

/// Composite map key for a resource pin: `"<workspace>/<resource>"`.
fn resource_key(workspace: &WorkspaceId, resource: &ResourceId) -> String {
    format!("{}/{}", workspace.as_str(), resource.as_str())
}

/// Map key prefix for all resources of a workspace.
fn resource_prefix(workspace: &WorkspaceId) -> String {
    format!("{}/", workspace.as_str())
}

#[cfg(test)]
// Tests intentionally exercise failure paths with panics/asserts; the
// production lint policy (unwrap/expect/panic deny) applies to production
// code only.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use veil_core::{ResourceId, WorkspaceId};

    use super::*;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_path(tag: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-cli-workspace-state-test-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        dir.join("workspace-state.json")
    }

    fn ws(name: &str) -> WorkspaceId {
        WorkspaceId::new(name).unwrap()
    }

    fn res(name: &str) -> ResourceId {
        ResourceId::new(name).unwrap()
    }

    #[test]
    fn tofu_first_encounter_pins_workspace_state() {
        let path = temp_path("tofu");
        let store = WorkspaceStateStore::open(&path).unwrap();
        assert_eq!(store.pinned_workspace_count().unwrap(), 0);

        store
            .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[3u8; 32])
            .unwrap();
        let pin = store.workspace_pin(&ws("w1")).unwrap().unwrap();
        assert_eq!(pin.authority_seq, 1);
        assert_eq!(pin.genesis_wk_version, 1);
        assert_eq!(pin.wk_version, 1);
        assert_eq!(pin.wkek_key_commitment, hex::encode([3u8; 32]));

        // Forward progress is accepted.
        store
            .verify_and_advance_workspace(&ws("w1"), 2, 1, 2, &[4u8; 32])
            .unwrap();
        let pin = store.workspace_pin(&ws("w1")).unwrap().unwrap();
        assert_eq!(pin.authority_seq, 2);
        assert_eq!(pin.wk_version, 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn authority_seq_and_wk_version_rollbacks_fail_closed() {
        let path = temp_path("rollback");
        let store = WorkspaceStateStore::open(&path).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 5, 2, 3, &[1u8; 32])
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w1"), 4, 2, 3, &[1u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w1"), 5, 2, 2, &[1u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w1"), 5, 1, 3, &[1u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        let pin = store.workspace_pin(&ws("w1")).unwrap().unwrap();
        assert_eq!(pin.genesis_wk_version, 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn prev_blob_sha256_chain_break_and_reopen_enforced() {
        let path = temp_path("chain-break");
        let store = WorkspaceStateStore::open(&path).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[1u8; 32])
            .unwrap();
        // Genesis revision 1 with non-zero prev fails closed.
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1"),
                    &res("r1"),
                    1,
                    &[2u8; 32],
                    1,
                    1,
                    Some(&[9u8; 32])
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // First-pinning revision > 1 with all-zero prev fails closed.
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1"),
                    &res("r1"),
                    5,
                    &[2u8; 32],
                    1,
                    1,
                    Some(&[0u8; 32])
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Legitimate genesis rev 1 succeeds.
        store
            .verify_and_advance_resource(
                &ws("w1"),
                &res("r1"),
                1,
                &[2u8; 32],
                1,
                1,
                Some(&[0u8; 32]),
            )
            .unwrap();
        // Re-opening rev 1 with matching digest succeeds; with substituted digest fails closed.
        store
            .verify_and_advance_resource(
                &ws("w1"),
                &res("r1"),
                1,
                &[2u8; 32],
                1,
                1,
                Some(&[0u8; 32]),
            )
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1"),
                    &res("r1"),
                    1,
                    &[3u8; 32],
                    1,
                    1,
                    Some(&[0u8; 32])
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Advancing to rev 2 with broken prev (zeros or wrong digest) fails closed.
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1"),
                    &res("r1"),
                    2,
                    &[4u8; 32],
                    1,
                    1,
                    Some(&[0u8; 32])
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1"),
                    &res("r1"),
                    2,
                    &[4u8; 32],
                    1,
                    1,
                    Some(&[8u8; 32])
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Legitimate chained advance rev 1 -> rev 2 succeeds.
        store
            .verify_and_advance_resource(
                &ws("w1"),
                &res("r1"),
                2,
                &[4u8; 32],
                1,
                1,
                Some(&[2u8; 32]),
            )
            .unwrap();
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn workspace_pin_cap_fails_closed_without_eviction() {
        let path = temp_path("ws-cap");
        let store = WorkspaceStateStore::with_limits(&path, 1, 8, LOCK_TIMEOUT).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[1u8; 32])
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w2"), 1, 1, 1, &[2u8; 32])
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 1))
        );
        assert_eq!(store.pinned_workspace_count().unwrap(), 1);
        assert!(store.workspace_pin(&ws("w2")).unwrap().is_none());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn resource_pins_track_monotonic_state_and_cap() {
        let path = temp_path("res-cap");
        let store = WorkspaceStateStore::with_limits(&path, 4, 2, LOCK_TIMEOUT).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[1u8; 32])
            .unwrap();
        store
            .verify_and_advance_resource(&ws("w1"), &res("r1"), 1, &[9u8; 32], 1, 1, None)
            .unwrap();
        store
            .verify_and_advance_resource(&ws("w1"), &res("r2"), 1, &[8u8; 32], 1, 1, None)
            .unwrap();
        assert_eq!(store.pinned_resource_count(&ws("w1")).unwrap(), 2);
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1"), &res("r3"), 1, &[7u8; 32], 1, 1, None)
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 2))
        );
        assert_eq!(store.pinned_resource_count(&ws("w1")).unwrap(), 2);

        // Revision / key-version / authority rollbacks fail closed.
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1"), &res("r1"), 0, &[9u8; 32], 1, 1, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1"), &res("r1"), 1, &[9u8; 32], 0, 1, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1"), &res("r1"), 1, &[9u8; 32], 1, 0, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Forward progress updates the blob hash and key version.
        store
            .verify_and_advance_resource(&ws("w1"), &res("r1"), 2, &[10u8; 32], 2, 2, None)
            .unwrap();
        let pin = store.resource_pin(&ws("w1"), &res("r1")).unwrap().unwrap();
        assert_eq!(pin.highest_revision, 2);
        assert_eq!(pin.last_blob_sha256, hex::encode([10u8; 32]));
        assert_eq!(pin.last_key_version, 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn resource_authority_rollback_against_workspace_pin_fails_closed() {
        let path = temp_path("res-auth");
        let store = WorkspaceStateStore::open(&path).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 7, 1, 1, &[1u8; 32])
            .unwrap();
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1"), &res("r1"), 1, &[9u8; 32], 1, 6, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn corrupt_pin_file_fails_closed_never_resets() {
        let path = temp_path("corrupt");
        let store = WorkspaceStateStore::open(&path).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[1u8; 32])
            .unwrap();
        let _ = std::fs::write(&path, br#"{"version":1,"workspaces":{"w1"#);
        assert_eq!(
            store.workspace_pin(&ws("w1")).err(),
            Some(CliError::PinFileCorrupt)
        );
        assert!(store
            .verify_and_advance_workspace(&ws("w1"), 2, 1, 1, &[1u8; 32])
            .is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn persisted_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        let store = WorkspaceStateStore::open(&path).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[1u8; 32])
            .unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn zero_knowledge_only_hashes_and_counters_persisted() {
        let path = temp_path("zk");
        let store = WorkspaceStateStore::open(&path).unwrap();
        store
            .verify_and_advance_workspace(&ws("w1"), 3, 1, 2, &[5u8; 32])
            .unwrap();
        store
            .verify_and_advance_resource(&ws("w1"), &res("r1"), 4, &[6u8; 32], 2, 3, None)
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        // Workspace pins hold only counters + a public commitment hash.
        let ws_entry = parsed
            .get("workspaces")
            .and_then(|v| v.as_object())
            .and_then(|o| o.get("w1"))
            .unwrap();
        for field in [
            "authority_seq",
            "genesis_wk_version",
            "wk_version",
            "wkek_key_commitment",
        ] {
            assert!(ws_entry.get(field).is_some(), "missing field {field}");
        }
        // Resource pins hold only counters + hashes.
        let res_entry = parsed
            .get("resources")
            .and_then(|v| v.as_object())
            .and_then(|o| o.values().next())
            .unwrap();
        for field in [
            "highest_revision",
            "last_blob_sha256",
            "last_key_version",
            "last_authority_seq",
        ] {
            assert!(res_entry.get(field).is_some(), "missing field {field}");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn concurrent_open_never_wipes_populated_state() {
        // Locked init: many concurrent opens of an existing store must all
        // observe the same populated pins — never a TOCTOU wipe back to empty.
        let path = temp_path("concurrent-open");
        {
            let store = WorkspaceStateStore::open(&path).unwrap();
            store
                .verify_and_advance_workspace(&ws("w1"), 1, 1, 1, &[1u8; 32])
                .unwrap();
        }
        let handles: Vec<std::thread::JoinHandle<()>> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || {
                    // Zero timeout: contention must fail closed, never reset.
                    let result = WorkspaceStateStore::with_limits(
                        &path,
                        32,
                        1_024,
                        std::time::Duration::ZERO,
                    );
                    if let Ok(store) = result {
                        assert_eq!(store.pinned_workspace_count().unwrap(), 1);
                        assert!(store.workspace_pin(&ws("w1")).unwrap().is_some());
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let store = WorkspaceStateStore::open(&path).unwrap();
        assert_eq!(store.pinned_workspace_count().unwrap(), 1);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
