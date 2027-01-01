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
    /// Hex of the workspace Owner's Ed25519 public key (`RPK_u`). Every
    /// subsequent authority statement for this workspace must be signed by
    /// this key (constant-time comparison) — a silent root-key swap or
    /// cross-user workspace hijack fails closed. `None` only for legacy
    /// pre-owner-binding pin files, which are upgraded on first verified
    /// advance.
    #[serde(default)]
    pub owner_rpk_u: Option<Hex32>,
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
pub(crate) struct WorkspaceStateFile {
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
        self.verify_and_advance_workspace_with_owner(
            workspace,
            authority_seq,
            genesis_wk_version,
            wk_version,
            wkek_key_commitment,
            None,
        )
    }

    /// Advance the workspace pin with an explicit Owner root-key binding.
    ///
    /// When `owner_rpk_u` is `Some`, the workspace's Owner public key is
    /// TOFU-pinned on first insert and enforced with constant-time equality on
    /// every subsequent advance: a different root key fails closed with
    /// [`CliError::PinRollbackDetected`] (cross-user workspace hijack).
    ///
    /// # Errors
    ///
    /// As [`Self::verify_and_advance_workspace`].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_advance_workspace_with_owner(
        &self,
        workspace: &WorkspaceId,
        authority_seq: u64,
        genesis_wk_version: u64,
        wk_version: u64,
        wkek_key_commitment: &[u8; 32],
        owner_rpk_u: Option<&[u8]>,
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
                        owner_rpk_u: owner_rpk_u.map(hex::encode),
                    },
                );
            }
            Some(pin) => {
                // Copy the pinned scalars out up front so the immutable borrow
                // of the map entry ends here and later `get_mut` calls are free.
                let (pinned_owner_hex, pinned_wkek_hex) =
                    (pin.owner_rpk_u.clone(), pin.wkek_key_commitment.clone());
                let owner_mismatch = if let Some(owner) = owner_rpk_u {
                    match pinned_owner_hex.as_deref() {
                        Some(pinned_hex) => {
                            let pinned: Vec<u8> =
                                hex::decode(pinned_hex).map_err(|_| CliError::PinFileCorrupt)?;
                            pinned.len() != owner.len()
                                || !bool::from(pinned.as_slice().ct_eq(owner))
                        }
                        None => false,
                    }
                } else {
                    false
                };
                if owner_mismatch {
                    return Err(CliError::PinRollbackDetected);
                }
                let owner_upgrade = owner_rpk_u.is_some() && pinned_owner_hex.is_none();
                if owner_upgrade {
                    if let Some(owner) = owner_rpk_u {
                        let entry = file
                            .workspaces
                            .get_mut(&key)
                            .ok_or(CliError::PinRollbackDetected)?;
                        entry.owner_rpk_u = Some(hex::encode(owner));
                    }
                }
                let (pinned_authority_seq, pinned_wk_version, pinned_genesis_wk_version) = {
                    let p = file
                        .workspaces
                        .get(&key)
                        .ok_or(CliError::PinRollbackDetected)?;
                    (p.authority_seq, p.wk_version, p.genesis_wk_version)
                };
                if authority_seq < pinned_authority_seq {
                    return Err(CliError::PinRollbackDetected);
                }
                if wk_version < pinned_wk_version {
                    return Err(CliError::PinRollbackDetected);
                }
                // The genesis WKEK version is an IMMUTABLE floor: a lowered
                // genesis version is a rollback of the workspace's key history
                // and fails closed (never silently absorbed via min()).
                if genesis_wk_version < pinned_genesis_wk_version {
                    return Err(CliError::PinRollbackDetected);
                }
                // Same-epoch equivocation: while the WKEK epoch version is
                // unchanged, the WKEK key commitment is IMMUTABLE. A different
                // commitment at the same epoch means the server is trying to
                // swap the epoch key without a rotation — fail closed with
                // constant-time comparison.
                if wk_version == pinned_wk_version {
                    let pinned: [u8; 32] = hex::decode(pinned_wkek_hex.as_bytes())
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

    /// Atomically verify and advance BOTH the workspace and resource pins in a
    /// single locked load/validate/persist transaction.
    ///
    /// The lock is acquired exactly once and the pin file is loaded once; all
    /// validations (workspace caps, monotonicity, same-epoch WKEK commitment
    /// equivocation, Owner root-key binding, resource revision/key-version/
    /// authority-sequence monotonicity, and `prev_blob_sha256` chaining) run
    /// fully in memory before anything is persisted. On ANY validation failure
    /// the on-disk pin file is left byte-for-byte unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`CliError::PinCapExceeded`], [`CliError::PinRollbackDetected`],
    /// or [`CliError::PinFileCorrupt`] on any fail-closed condition — with zero
    /// persisted mutation — plus I/O errors from the hardened pin-file layer.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_advance_workspace_and_resource(
        &self,
        workspace: &WorkspaceId,
        resource: &ResourceId,
        authority_seq: u64,
        genesis_wk_version: u64,
        wk_version: u64,
        wkek_key_commitment: &[u8; 32],
        owner_rpk_u: Option<&[u8]>,
        revision: u64,
        blob_sha256: &[u8; 32],
        key_version: u64,
        prev_blob_sha256: Option<&[u8; 32]>,
    ) -> Result<()> {
        let _lock = PinFileLock::acquire(&self.path, self.lock_timeout)?;
        let mut file = self.load()?;
        // Shared validation core: identical in-memory mutation logic is used by
        // the pre-decrypt gate's two-phase Step 7 commit (see
        // `advance_in_memory`), so both paths enforce identical semantics.
        self.advance_in_memory(
            &mut file,
            workspace,
            resource,
            authority_seq,
            genesis_wk_version,
            wk_version,
            wkek_key_commitment,
            owner_rpk_u,
            revision,
            blob_sha256,
            key_version,
            prev_blob_sha256,
        )?;
        // ---- Single atomic persist: reached only when ALL validations passed ----
        self.persist(&file)
    }

    /// Advance the workspace/resource pins for ONE open entirely IN MEMORY,
    /// WITHOUT acquiring the OS lockfile and WITHOUT touching the disk.
    ///
    /// This is the shared validation core used by both
    /// [`WorkspaceStateStore::verify_and_advance_workspace_and_resource`]
    /// (which wraps it in a single lock + persist) and the pre-decrypt gate's
    /// two-phase Step 7 commit (which drives the identity store and this store
    /// under ONE fixed lock ordering, persisting each file at most once and
    /// rolling back the first file if the second persist fails).
    ///
    /// # Errors
    ///
    /// Returns [`CliError::PinCapExceeded`] when either hard cap is reached,
    /// [`CliError::PinRollbackDetected`] on any monotonicity/owner-binding/
    /// chain regression, or [`CliError::PinFileCorrupt`] for malformed hex
    /// inside an existing pin file. No mutation occurs unless `Ok` is returned.
    /// `#[allow(clippy::too_many_arguments)]` is scoped to this single
    /// pub(crate) two-phase-commit helper: it mirrors the positional
    /// parameter order of the public `verify_and_advance_workspace_and_resource`
    /// entry point so the Step 7 call site stays symmetric and auditable.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn advance_in_memory(
        &self,
        file: &mut WorkspaceStateFile,
        workspace: &WorkspaceId,
        resource: &ResourceId,
        authority_seq: u64,
        genesis_wk_version: u64,
        wk_version: u64,
        wkek_key_commitment: &[u8; 32],
        owner_rpk_u: Option<&[u8]>,
        revision: u64,
        blob_sha256: &[u8; 32],
        key_version: u64,
        prev_blob_sha256: Option<&[u8; 32]>,
    ) -> Result<()> {
        // Stage ALL mutations on a cloned file so the documented invariant
        // "no mutation occurs unless Ok is returned" holds even when the
        // resource validation (second half) fails after the workspace half
        // already mutated. The caller's file is only overwritten on success.
        let mut staged = file.clone();
        // ---- Workspace validation + in-memory mutation ----
        let ws_key = workspace.as_str().to_owned();
        match staged.workspaces.get(&ws_key) {
            None => {
                if staged.workspaces.len() >= self.max_pinned_workspaces {
                    return Err(CliError::pin_cap_exceeded(
                        PinCapKind::Count,
                        self.max_pinned_workspaces,
                    ));
                }
                staged.workspaces.insert(
                    ws_key,
                    WorkspacePin {
                        authority_seq,
                        genesis_wk_version,
                        wk_version,
                        wkek_key_commitment: hex::encode(wkek_key_commitment),
                        owner_rpk_u: owner_rpk_u.map(hex::encode),
                    },
                );
            }
            Some(pin) => {
                // Copy the pinned scalars out up front so the immutable borrow
                // of the map entry ends here and later `get_mut` calls are free.
                let (pinned_owner_hex, pinned_wkek_hex) =
                    (pin.owner_rpk_u.clone(), pin.wkek_key_commitment.clone());
                // Owner binding (constant-time; immutable once pinned).
                let owner_mismatch = if let Some(owner) = owner_rpk_u {
                    match pinned_owner_hex.as_deref() {
                        Some(pinned_hex) => {
                            let pinned: Vec<u8> =
                                hex::decode(pinned_hex).map_err(|_| CliError::PinFileCorrupt)?;
                            pinned.len() != owner.len()
                                || !bool::from(pinned.as_slice().ct_eq(owner))
                        }
                        None => false,
                    }
                } else {
                    false
                };
                if owner_mismatch {
                    return Err(CliError::PinRollbackDetected);
                }
                if let Some(owner) = owner_rpk_u {
                    if pinned_owner_hex.is_none() {
                        let entry = staged
                            .workspaces
                            .get_mut(&ws_key)
                            .ok_or(CliError::PinRollbackDetected)?;
                        entry.owner_rpk_u = Some(hex::encode(owner));
                    }
                }
                let (pinned_authority_seq, pinned_wk_version, pinned_genesis_wk_version) = {
                    let p = staged
                        .workspaces
                        .get(&ws_key)
                        .ok_or(CliError::PinRollbackDetected)?;
                    (p.authority_seq, p.wk_version, p.genesis_wk_version)
                };
                if authority_seq < pinned_authority_seq {
                    return Err(CliError::PinRollbackDetected);
                }
                if wk_version < pinned_wk_version {
                    return Err(CliError::PinRollbackDetected);
                }
                if genesis_wk_version < pinned_genesis_wk_version {
                    return Err(CliError::PinRollbackDetected);
                }
                if wk_version == pinned_wk_version {
                    let pinned: [u8; 32] = hex::decode(pinned_wkek_hex.as_bytes())
                        .ok()
                        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                        .ok_or(CliError::PinFileCorrupt)?;
                    if wkek_key_commitment.ct_eq(&pinned).unwrap_u8() != 1u8 {
                        return Err(CliError::PinRollbackDetected);
                    }
                    let entry = staged
                        .workspaces
                        .get_mut(&ws_key)
                        .ok_or(CliError::PinRollbackDetected)?;
                    entry.authority_seq = entry.authority_seq.max(authority_seq);
                    entry.genesis_wk_version = entry.genesis_wk_version.max(genesis_wk_version);
                } else {
                    let entry = staged
                        .workspaces
                        .get_mut(&ws_key)
                        .ok_or(CliError::PinRollbackDetected)?;
                    entry.authority_seq = entry.authority_seq.max(authority_seq);
                    entry.genesis_wk_version = entry.genesis_wk_version.max(genesis_wk_version);
                    entry.wk_version = entry.wk_version.max(wk_version);
                    entry.wkek_key_commitment = hex::encode(wkek_key_commitment);
                }
            }
        }

        // ---- Resource validation + in-memory mutation ----
        let res_key = resource_key(workspace, resource);
        match staged.resources.get(&res_key) {
            None => {
                if self.resource_count(&staged, workspace) >= self.max_pinned_resources {
                    return Err(CliError::pin_cap_exceeded(
                        PinCapKind::Count,
                        self.max_pinned_resources,
                    ));
                }
                if revision == 1 && prev_blob_sha256.is_some_and(|prev| *prev != [0u8; 32]) {
                    return Err(CliError::PinRollbackDetected);
                }
                if revision > 1 && prev_blob_sha256.is_some_and(|prev| *prev == [0u8; 32]) {
                    return Err(CliError::PinRollbackDetected);
                }
                staged.resources.insert(
                    res_key,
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
                let entry = staged
                    .resources
                    .get_mut(&res_key)
                    .ok_or(CliError::PinRollbackDetected)?;
                entry.highest_revision = entry.highest_revision.max(revision);
                entry.last_key_version = entry.last_key_version.max(key_version);
                entry.last_authority_seq = entry.last_authority_seq.max(authority_seq);
                if revision > 0 {
                    entry.last_blob_sha256 = hex::encode(blob_sha256);
                }
            }
        }

        // Every validation passed: commit the staged mutations to the caller's
        // file exactly once.
        *file = staged;
        Ok(())
    }

    /// Load and structurally validate the on-disk pin file.
    pub(crate) fn load(&self) -> Result<WorkspaceStateFile> {
        let file: WorkspaceStateFile = pin_file::read_pin_json(&self.path)?;
        if file.version != 1 {
            return Err(CliError::PinFileCorrupt);
        }
        Ok(file)
    }

    /// Persist the pin file atomically through the hardened writer.
    pub(crate) fn persist(&self, file: &WorkspaceStateFile) -> Result<()> {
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

    fn ws(name: &str) -> crate::error::Result<WorkspaceId> {
        Ok(WorkspaceId::new(name)?)
    }

    fn res(name: &str) -> crate::error::Result<ResourceId> {
        Ok(ResourceId::new(name)?)
    }

    /// Unwrap an `Option<T>` into `T`, failing the test with a typed error
    /// when absent (expect-free helper).
    fn expect_some<T>(value: Option<T>) -> crate::error::Result<T> {
        value.ok_or(CliError::PinFileCorrupt)
    }

    /// True when `err` is the expected zero-timeout lock contention error
    /// (`CliError::Io` with `ErrorKind::AlreadyExists`).
    fn is_zero_timeout_contention(err: &CliError) -> bool {
        matches!(err, CliError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists)
    }

    #[test]
    fn tofu_first_encounter_pins_workspace_state() -> crate::error::Result<()> {
        let path = temp_path("tofu");
        let store = WorkspaceStateStore::open(&path)?;
        assert_eq!(store.pinned_workspace_count()?, 0);

        store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[3u8; 32])?;
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(pin.authority_seq, 1);
        assert_eq!(pin.genesis_wk_version, 1);
        assert_eq!(pin.wk_version, 1);
        assert_eq!(pin.wkek_key_commitment, hex::encode([3u8; 32]));
        assert_eq!(pin.owner_rpk_u, None);

        // Forward progress is accepted.
        store.verify_and_advance_workspace(&ws("w1")?, 2, 1, 2, &[4u8; 32])?;
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(pin.authority_seq, 2);
        assert_eq!(pin.wk_version, 2);
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn authority_seq_and_wk_version_rollbacks_fail_closed() -> crate::error::Result<()> {
        let path = temp_path("rollback");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace(&ws("w1")?, 5, 2, 3, &[1u8; 32])?;
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w1")?, 4, 2, 3, &[1u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w1")?, 5, 2, 2, &[1u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w1")?, 5, 1, 3, &[1u8; 32])
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(pin.genesis_wk_version, 2);
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn prev_blob_sha256_chain_break_and_reopen_enforced() -> crate::error::Result<()> {
        let path = temp_path("chain-break");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[1u8; 32])?;
        // Genesis revision 1 with non-zero prev fails closed.
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1")?,
                    &res("r1")?,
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
                    &ws("w1")?,
                    &res("r1")?,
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
        store.verify_and_advance_resource(
            &ws("w1")?,
            &res("r1")?,
            1,
            &[2u8; 32],
            1,
            1,
            Some(&[0u8; 32]),
        )?;
        // Re-opening rev 1 with matching digest succeeds; with substituted digest fails closed.
        store.verify_and_advance_resource(
            &ws("w1")?,
            &res("r1")?,
            1,
            &[2u8; 32],
            1,
            1,
            Some(&[0u8; 32]),
        )?;
        assert_eq!(
            store
                .verify_and_advance_resource(
                    &ws("w1")?,
                    &res("r1")?,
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
                    &ws("w1")?,
                    &res("r1")?,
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
                    &ws("w1")?,
                    &res("r1")?,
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
        store.verify_and_advance_resource(
            &ws("w1")?,
            &res("r1")?,
            2,
            &[4u8; 32],
            1,
            1,
            Some(&[2u8; 32]),
        )?;
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn workspace_pin_cap_fails_closed_without_eviction() -> crate::error::Result<()> {
        let path = temp_path("ws-cap");
        let store = WorkspaceStateStore::with_limits(&path, 1, 8, LOCK_TIMEOUT)?;
        store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[1u8; 32])?;
        assert_eq!(
            store
                .verify_and_advance_workspace(&ws("w2")?, 1, 1, 1, &[2u8; 32])
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 1))
        );
        assert_eq!(store.pinned_workspace_count()?, 1);
        assert!(store.workspace_pin(&ws("w2")?)?.is_none());
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn resource_pins_track_monotonic_state_and_cap() -> crate::error::Result<()> {
        let path = temp_path("res-cap");
        let store = WorkspaceStateStore::with_limits(&path, 4, 2, LOCK_TIMEOUT)?;
        store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[1u8; 32])?;
        store.verify_and_advance_resource(&ws("w1")?, &res("r1")?, 1, &[9u8; 32], 1, 1, None)?;
        store.verify_and_advance_resource(&ws("w1")?, &res("r2")?, 1, &[8u8; 32], 1, 1, None)?;
        assert_eq!(store.pinned_resource_count(&ws("w1")?)?, 2);
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1")?, &res("r3")?, 1, &[7u8; 32], 1, 1, None)
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 2))
        );
        assert_eq!(store.pinned_resource_count(&ws("w1")?)?, 2);

        // Revision / key-version / authority rollbacks fail closed.
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1")?, &res("r1")?, 0, &[9u8; 32], 1, 1, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1")?, &res("r1")?, 1, &[9u8; 32], 0, 1, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1")?, &res("r1")?, 1, &[9u8; 32], 1, 0, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Forward progress updates the blob hash and key version.
        store.verify_and_advance_resource(&ws("w1")?, &res("r1")?, 2, &[10u8; 32], 2, 2, None)?;
        let pin = expect_some(store.resource_pin(&ws("w1")?, &res("r1")?)?)?;
        assert_eq!(pin.highest_revision, 2);
        assert_eq!(pin.last_blob_sha256, hex::encode([10u8; 32]));
        assert_eq!(pin.last_key_version, 2);
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn resource_authority_rollback_against_workspace_pin_fails_closed() -> crate::error::Result<()>
    {
        let path = temp_path("res-auth");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace(&ws("w1")?, 7, 1, 1, &[1u8; 32])?;
        assert_eq!(
            store
                .verify_and_advance_resource(&ws("w1")?, &res("r1")?, 1, &[9u8; 32], 1, 6, None)
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn corrupt_pin_file_fails_closed_never_resets() -> crate::error::Result<()> {
        let path = temp_path("corrupt");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[1u8; 32])?;
        let _ = std::fs::write(&path, br#"{"version":1,"workspaces":{"w1"#);
        assert_eq!(
            store.workspace_pin(&ws("w1")?).err(),
            Some(CliError::PinFileCorrupt)
        );
        assert!(store
            .verify_and_advance_workspace(&ws("w1")?, 2, 1, 1, &[1u8; 32])
            .is_err());
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn persisted_file_mode_is_0600() -> crate::error::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[1u8; 32])?;
        let meta = std::fs::metadata(&path)?;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn zero_knowledge_only_hashes_and_counters_persisted() -> crate::error::Result<()> {
        let path = temp_path("zk");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace(&ws("w1")?, 3, 1, 2, &[5u8; 32])?;
        store.verify_and_advance_resource(&ws("w1")?, &res("r1")?, 4, &[6u8; 32], 2, 3, None)?;
        let raw = std::fs::read_to_string(&path)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)?;
        // Workspace pins hold only counters + a public commitment hash.
        let ws_entry = expect_some(parsed.get("workspaces").and_then(|v| v.as_object()))?;
        let ws_entry = expect_some(ws_entry.get("w1"))?;
        for field in [
            "authority_seq",
            "genesis_wk_version",
            "wk_version",
            "wkek_key_commitment",
        ] {
            assert!(ws_entry.get(field).is_some(), "missing field {field}");
        }
        // Resource pins hold only counters + hashes.
        let resources = expect_some(parsed.get("resources").and_then(|v| v.as_object()))?;
        let res_entry = expect_some(resources.values().next())?;
        for field in [
            "highest_revision",
            "last_blob_sha256",
            "last_key_version",
            "last_authority_seq",
        ] {
            assert!(res_entry.get(field).is_some(), "missing field {field}");
        }
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn concurrent_open_never_wipes_populated_state() -> crate::error::Result<()> {
        // Locked init: many concurrent opens of an existing store must all
        // observe the same populated pins — never a TOCTOU wipe back to empty.
        let path = temp_path("concurrent-open");
        {
            let store = WorkspaceStateStore::open(&path)?;
            store.verify_and_advance_workspace(&ws("w1")?, 1, 1, 1, &[1u8; 32])?;
        }
        let handles: Vec<std::thread::JoinHandle<crate::error::Result<()>>> = (0..8)
            .map(|_| {
                let path = path.clone();
                std::thread::spawn(move || -> crate::error::Result<()> {
                    // Zero timeout: contention must fail closed, never reset.
                    match WorkspaceStateStore::with_limits(
                        &path,
                        32,
                        1_024,
                        std::time::Duration::ZERO,
                    ) {
                        Ok(store) => {
                            // Every zero-timeout read must either return the
                            // exact expected value or fail ONLY with the
                            // expected AlreadyExists contention error.
                            match store.pinned_workspace_count() {
                                Ok(count) => assert_eq!(count, 1),
                                Err(err) => assert!(
                                    is_zero_timeout_contention(&err),
                                    "unexpected error from zero-timeout pinned_workspace_count: {err:?}"
                                ),
                            }
                            match store.workspace_pin(&ws("w1")?) {
                                Ok(pin) => assert!(pin.is_some()),
                                Err(err) => assert!(
                                    is_zero_timeout_contention(&err),
                                    "unexpected error from zero-timeout workspace_pin: {err:?}"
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
        let store = WorkspaceStateStore::open(&path)?;
        assert_eq!(store.pinned_workspace_count()?, 1);
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn owner_rpk_u_tofu_pin_and_ct_enforcement() -> crate::error::Result<()> {
        let path = temp_path("owner-pin");
        let store = WorkspaceStateStore::open(&path)?;
        // TOFU: first verified advance pins the owner root key.
        store.verify_and_advance_workspace_with_owner(
            &ws("w1")?,
            1,
            1,
            1,
            &[3u8; 32],
            Some(&[7u8; 32]),
        )?;
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(
            pin.owner_rpk_u.as_deref(),
            Some(hex::encode([7u8; 32]).as_str())
        );
        // Same owner key: accepted.
        store.verify_and_advance_workspace_with_owner(
            &ws("w1")?,
            2,
            1,
            2,
            &[4u8; 32],
            Some(&[7u8; 32]),
        )?;
        // Cross-user hijack attempt: a different root key fails closed.
        assert_eq!(
            store
                .verify_and_advance_workspace_with_owner(
                    &ws("w1")?,
                    3,
                    1,
                    2,
                    &[4u8; 32],
                    Some(&[8u8; 32])
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Legacy 5-arg advance (no owner binding) must NOT clear an existing pin.
        store.verify_and_advance_workspace(&ws("w1")?, 4, 1, 2, &[4u8; 32])?;
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(
            pin.owner_rpk_u.as_deref(),
            Some(hex::encode([7u8; 32]).as_str())
        );
        // Legacy pin file without owner binding is upgraded on first owner-bound advance.
        let raw = std::fs::read_to_string(&path)?;
        let mut parsed: serde_json::Value = serde_json::from_str(&raw)?;
        expect_some(parsed["workspaces"]["w1"].as_object_mut())?.remove("owner_rpk_u");
        std::fs::write(&path, serde_json::to_vec(&parsed)?)?;
        store.verify_and_advance_workspace_with_owner(
            &ws("w1")?,
            5,
            1,
            2,
            &[4u8; 32],
            Some(&[9u8; 32]),
        )?;
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(
            pin.owner_rpk_u.as_deref(),
            Some(hex::encode([9u8; 32]).as_str())
        );
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn combined_advance_is_atomic_on_resource_cap_failure() -> crate::error::Result<()> {
        let path = temp_path("combined-atomic");
        let store = WorkspaceStateStore::with_limits(&path, 4, 1, LOCK_TIMEOUT)?;
        // Seed: workspace pinned, resource r1 pinned (cap reached).
        store.verify_and_advance_workspace_with_owner(
            &ws("w1")?,
            1,
            1,
            1,
            &[1u8; 32],
            Some(&[7u8; 32]),
        )?;
        store.verify_and_advance_resource(
            &ws("w1")?,
            &res("r1")?,
            1,
            &[9u8; 32],
            1,
            1,
            Some(&[0u8; 32]),
        )?;
        let before = std::fs::read_to_string(&path)?;
        // Combined advance with a NEW resource exceeds the cap: must fail with
        // zero persisted mutation (workspace + resource pins unchanged on disk).
        assert_eq!(
            store
                .verify_and_advance_workspace_and_resource(
                    &ws("w1")?,
                    &res("r2")?,
                    2,
                    1,
                    2,
                    &[2u8; 32],
                    Some(&[7u8; 32]),
                    1,
                    &[8u8; 32],
                    1,
                    Some(&[0u8; 32]),
                )
                .err(),
            Some(CliError::pin_cap_exceeded(PinCapKind::Count, 1))
        );
        let after = std::fs::read_to_string(&path)?;
        assert_eq!(before, after, "failed combined advance must not persist");
        // Combined advance with the SAME resource succeeds and persists once.
        store.verify_and_advance_workspace_and_resource(
            &ws("w1")?,
            &res("r1")?,
            2,
            1,
            2,
            &[2u8; 32],
            Some(&[7u8; 32]),
            2,
            &[10u8; 32],
            2,
            Some(&[9u8; 32]),
        )?;
        let pin = expect_some(store.workspace_pin(&ws("w1")?)?)?;
        assert_eq!(pin.authority_seq, 2);
        assert_eq!(pin.wk_version, 2);
        let res_pin = expect_some(store.resource_pin(&ws("w1")?, &res("r1")?)?)?;
        assert_eq!(res_pin.highest_revision, 2);
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }

    #[test]
    fn combined_advance_owner_mismatch_and_wkek_equivocation_fail_closed(
    ) -> crate::error::Result<()> {
        let path = temp_path("combined-owner-equiv");
        let store = WorkspaceStateStore::open(&path)?;
        store.verify_and_advance_workspace_and_resource(
            &ws("w1")?,
            &res("r1")?,
            1,
            1,
            1,
            &[1u8; 32],
            Some(&[7u8; 32]),
            1,
            &[2u8; 32],
            1,
            Some(&[0u8; 32]),
        )?;
        // Owner mismatch fails closed.
        assert_eq!(
            store
                .verify_and_advance_workspace_and_resource(
                    &ws("w1")?,
                    &res("r1")?,
                    2,
                    1,
                    1,
                    &[1u8; 32],
                    Some(&[8u8; 32]),
                    2,
                    &[3u8; 32],
                    1,
                    Some(&[2u8; 32]),
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Same-epoch WKEK commitment equivocation fails closed.
        assert_eq!(
            store
                .verify_and_advance_workspace_and_resource(
                    &ws("w1")?,
                    &res("r1")?,
                    2,
                    1,
                    1,
                    &[9u8; 32],
                    Some(&[7u8; 32]),
                    2,
                    &[3u8; 32],
                    1,
                    Some(&[2u8; 32]),
                )
                .err(),
            Some(CliError::PinRollbackDetected)
        );
        // Malformed pinned hex in the wkek commitment fails with PinFileCorrupt.
        // The equivocation check only runs when the observed wk_version equals
        // the pinned one, so this call keeps wk_version at the pinned epoch (1).
        let raw = std::fs::read_to_string(&path)?;
        let mut parsed: serde_json::Value = serde_json::from_str(&raw)?;
        parsed["workspaces"]["w1"]["wkek_key_commitment"] =
            serde_json::Value::String("zzzz".into());
        std::fs::write(&path, serde_json::to_vec(&parsed)?)?;
        assert_eq!(
            store
                .verify_and_advance_workspace_and_resource(
                    &ws("w1")?,
                    &res("r1")?,
                    2,
                    1,
                    1,
                    &[1u8; 32],
                    Some(&[7u8; 32]),
                    2,
                    &[3u8; 32],
                    1,
                    Some(&[2u8; 32]),
                )
                .err(),
            Some(CliError::PinFileCorrupt)
        );
        let _ = std::fs::remove_dir_all(path.parent().ok_or(CliError::PinFileCorrupt)?);
        Ok(())
    }
}
