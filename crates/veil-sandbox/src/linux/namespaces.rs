//! Safe orchestration for the Linux namespace / `pivot_root` / RAM-backed
//! `tmpfs` / `seccomp-bpf` confinement backend (Issue #84).
//!
//! This module contains ZERO `unsafe` code. Every raw Linux syscall lives in
//! [`super::ffi`] (the exact-file allowlist enforced by
//! `scripts/audit-unsafe.sh`).
//!
//! [`LinuxNamespaceSandboxExecutor`] implements [`SandboxExecutor`] for
//! `BackendKind::Native` on Linux:
//!
//! 1. Validates [`SandboxPolicy`] and builds a redacted [`LinuxLaunchConfig`].
//! 2. Creates a unique mode-`0700` private root directory (atomic
//!    `DirBuilder`, zero TOCTOU) removed on every teardown path.
//! 3. Pre-resolves read-only runtime mounts (`/usr`, `/bin`, `/sbin`, `/lib`,
//!    `/lib64`, preserving merged-`/usr` symlinks), minimal `/dev` entries
//!    (`/dev/null`, `/dev/zero`, `/dev/urandom`), and (when the executable
//!    lives outside the read-only runtime tree) a single-file read-only bind
//!    mount at `/__veil_worker` so host home/Documents/vault paths are never
//!    exposed.
//! 4. Pre-builds the `seccomp-bpf` filter via [`super::seccomp::build_filter_program`].
//! 5. Launches the confined process through [`super::ffi::spawn_confined_process`],
//!    which enters `CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC |
//!    CLONE_NEWUTS | CLONE_NEWNS`, mounts a size-bounded RAM-backed `tmpfs` at
//!    `/tmp` verified with `statfs` (`TMPFS_MAGIC`/`RAMFS_MAGIC`), `pivot_root`s
//!    into the private root, applies `RLIMIT_AS`/`RLIMIT_NPROC`, sets
//!    `PR_SET_NO_NEW_PRIVS`, installs `seccomp-bpf`, and `execve`s with an
//!    empty environment.
//! 6. Bootstraps the 256-bit `VMEM` channel token over the anonymous `stdin`
//!    pipe (never via CLI args or env vars) and returns [`LinuxNamespaceWorker`].

use std::ffi::CString;
use std::fmt;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Result, SandboxError};
use crate::executor::{SandboxExecutor, SandboxWorker};
use crate::linux::ffi::{self, ChildSpawnPlan, RootMountEntry, SpawnedConfinedProcess};
use crate::linux::seccomp;
use crate::linux::worker::LinuxNamespaceWorker;
use crate::policy::{BackendKind, IsolationMode, SandboxPolicy};
use crate::vmem::VmemChannel;

pub use crate::linux::ffi::{RAMFS_MAGIC, TMPFS_MAGIC};

/// Default virtual address-space (`RLIMIT_AS`) cap per worker (512 MiB),
/// matching [`crate::windows::DEFAULT_WORKER_MEMORY_LIMIT_BYTES`] on Windows.
pub const DEFAULT_WORKER_MEMORY_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

/// Default `RLIMIT_NPROC` cap applied to each confined Linux worker.
pub const DEFAULT_WORKER_NPROC_LIMIT: u64 = 64;

/// Process-local monotonic counter for unique private-root directory names.
static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Path inside the pivoted root where an executable located outside the
/// standard read-only runtime directories is single-file bind-mounted.
const EXTERNAL_WORKER_PATH_IN_ROOT: &str = "/__veil_worker";

/// Standard host runtime top-level entries mirrored read-only into the
/// confined root (preserving merged-`/usr` symlinks when present).
const RUNTIME_ENTRIES: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64"];

/// Verify that a `statfs(2)` filesystem magic value (`f_type`) represents a
/// RAM-backed filesystem (`TMPFS_MAGIC` or `RAMFS_MAGIC`).
///
/// Fails closed with [`SandboxError::NativeBackendUnavailable`] for any
/// disk-backed filesystem magic (e.g. ext4, xfs, btrfs, overlayfs).
///
/// # Errors
///
/// Returns [`SandboxError::NativeBackendUnavailable`] when `f_type` is neither
/// [`TMPFS_MAGIC`] nor [`RAMFS_MAGIC`].
pub fn verify_ram_backed_magic(f_type: u64) -> Result<()> {
    if f_type == TMPFS_MAGIC || f_type == RAMFS_MAGIC {
        return Ok(());
    }
    Err(SandboxError::NativeBackendUnavailable)
}

/// Verify via `statfs(2)` that `path` resides on a RAM-backed filesystem
/// (`TMPFS_MAGIC` or `RAMFS_MAGIC`).
///
/// # Errors
///
/// Returns [`SandboxError::InvalidComponent`] if `path` contains a NUL byte,
/// [`SandboxError::Io`] if `statfs(2)` fails, or
/// [`SandboxError::NativeBackendUnavailable`] if the filesystem is disk-backed.
pub fn verify_ram_backed_path(path: &Path) -> Result<()> {
    let c_path = cstr_path(path)?;
    let magic = ffi::statfs_magic(&c_path)?;
    verify_ram_backed_magic(magic)
}

/// Compile-checked projection of [`SandboxPolicy`] onto the Linux confinement
/// launch parameters.
#[derive(Clone, PartialEq, Eq)]
pub struct LinuxLaunchConfig {
    /// Worker executable path (validated non-empty, redacted from `Debug`).
    pub executable: PathBuf,
    /// Requested isolation mode (`Strict` or `PlatformAdaptive`).
    pub isolation: IsolationMode,
    /// Requested backend kind.
    pub backend: BackendKind,
    /// Maximum `VMEM` frame payload size in bytes (`1..=65_536`).
    pub max_frame_bytes: u64,
    /// Maximum RAM-backed `/tmp` `tmpfs` size in bytes (`>= 1`).
    pub max_scratch_bytes: u64,
    /// `RLIMIT_AS` virtual memory ceiling in bytes (`>= 1`).
    pub max_memory_bytes: u64,
    /// `RLIMIT_NPROC` process/thread ceiling (`>= 1`).
    pub max_processes: u64,
}

impl LinuxLaunchConfig {
    /// Validate `policy` and explicit resource caps, returning a launch config.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] if `policy` fails validation or
    /// either resource cap is zero.
    pub fn from_policy(
        policy: &SandboxPolicy,
        max_memory_bytes: u64,
        max_processes: u64,
    ) -> Result<Self> {
        policy.validate()?;
        if max_memory_bytes == 0 {
            return Err(SandboxError::invalid_policy("rlimit-as-zero"));
        }
        if max_processes == 0 {
            return Err(SandboxError::invalid_policy("rlimit-nproc-zero"));
        }
        let allow_network = policy.allow_network();
        if allow_network {
            return Err(SandboxError::invalid_policy("network-access-forbidden"));
        }
        Ok(Self {
            executable: PathBuf::from(policy.executable()),
            isolation: policy.isolation(),
            backend: policy.backend(),
            max_frame_bytes: policy.max_frame_bytes(),
            max_scratch_bytes: policy.max_scratch_bytes(),
            max_memory_bytes,
            max_processes,
        })
    }
}

impl fmt::Debug for LinuxLaunchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinuxLaunchConfig")
            .field("executable", &"<redacted>")
            .field("isolation", &self.isolation)
            .field("backend", &self.backend)
            .field("max_frame_bytes", &self.max_frame_bytes)
            .field("max_scratch_bytes", &self.max_scratch_bytes)
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_processes", &self.max_processes)
            .finish()
    }
}

/// Private root directory on the host used as the mount-point anchor for one
/// confined spawn. Removed on every teardown path (startup failure, `close`,
/// and panic-safe `Drop`).
pub(crate) struct PrivateRoot {
    path: PathBuf,
    removed: bool,
}

impl PrivateRoot {
    /// Atomically create a unique mode-`0700` directory under the system temp
    /// directory (zero TOCTOU between probe and creation).
    pub(crate) fn acquire() -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64u32 {
            let seq = ROOT_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("veil-sandbox-root-{pid}-{seq}"));
            let mut builder = std::fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(&candidate) {
                Ok(()) => {
                    return Ok(Self {
                        path: candidate,
                        removed: false,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(SandboxError::NativeBackendUnavailable),
            }
        }
        Err(SandboxError::NativeBackendUnavailable)
    }

    /// Path to the private root anchor directory.
    #[must_use]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the private root directory once (idempotent).
    pub(crate) fn remove(&mut self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        self.removed = true;
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

impl Drop for PrivateRoot {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

fn cstr_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| SandboxError::invalid_component("path-contains-nul"))
}

fn is_under_runtime_tree(path: &Path) -> bool {
    RUNTIME_ENTRIES
        .iter()
        .any(|prefix| path.starts_with(Path::new(prefix)))
}

/// Build the pre-allocated [`ChildSpawnPlan`] in safe Rust before `fork()`.
fn build_spawn_plan(config: &LinuxLaunchConfig, root: &Path) -> Result<ChildSpawnPlan> {
    let uid = ffi::current_uid();
    let gid = ffi::current_gid();
    let uid_map = format!("0 {uid} 1\n").into_bytes();
    let gid_map = format!("0 {gid} 1\n").into_bytes();

    let tmpfs_opts = CString::new(format!(
        "size={},mode=0700,nr_inodes=4096",
        config.max_scratch_bytes
    ))
    .map_err(|_| SandboxError::invalid_component("tmpfs-mount-opts"))?;

    let mut mount_entries = Vec::new();

    // 1. Read-only runtime directories (preserving merged-/usr symlinks).
    for raw_entry in RUNTIME_ENTRIES {
        let host_path = Path::new(raw_entry);
        let Ok(meta) = std::fs::symlink_metadata(host_path) else {
            continue;
        };
        let rel = host_path.strip_prefix("/").unwrap_or(host_path);
        let dst = root.join(rel);
        if meta.file_type().is_symlink() {
            if let Ok(link_target) = std::fs::read_link(host_path) {
                mount_entries.push(RootMountEntry::Symlink {
                    target: cstr_path(&link_target)?,
                    link_path: cstr_path(&dst)?,
                });
            }
        } else if meta.file_type().is_dir() {
            mount_entries.push(RootMountEntry::ReadOnlyDir {
                src: cstr_path(host_path)?,
                dst: cstr_path(&dst)?,
            });
        }
    }

    // 2. Minimal device nodes under `<root>/dev` (zero host device exposure).
    for (dev_path, read_only) in [
        ("/dev/null", false),
        ("/dev/zero", true),
        ("/dev/urandom", true),
    ] {
        let host_dev = Path::new(dev_path);
        if host_dev.exists() {
            let rel = host_dev.strip_prefix("/").unwrap_or(host_dev);
            mount_entries.push(RootMountEntry::BindFile {
                src: cstr_path(host_dev)?,
                dst: cstr_path(&root.join(rel))?,
                read_only,
                no_exec: true,
            });
        }
    }

    // 3. Executable path inside the pivoted root:
    //    - If the executable lives inside the read-only runtime tree
    //      (`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`), execute it in place.
    //    - Otherwise (e.g. an app-bundled worker binary or test helper),
    //      single-file bind-mount ONLY that file read-only at
    //      `/__veil_worker` so zero parent directories (home, vault, host
    //      `/tmp`) are ever mounted into the sandbox.
    let exec_path_in_root = if is_under_runtime_tree(&config.executable) {
        cstr_path(&config.executable)?
    } else if config.executable.is_file() {
        let dst_rel = EXTERNAL_WORKER_PATH_IN_ROOT
            .strip_prefix('/')
            .unwrap_or(EXTERNAL_WORKER_PATH_IN_ROOT);
        mount_entries.push(RootMountEntry::BindFile {
            src: cstr_path(&config.executable)?,
            dst: cstr_path(&root.join(dst_rel))?,
            read_only: true,
            no_exec: false,
        });
        CString::new(EXTERNAL_WORKER_PATH_IN_ROOT)
            .map_err(|_| SandboxError::invalid_component("static-worker-path"))?
    } else {
        // Nonexistent path: pass through so `execve` surfaces ENOENT cleanly
        // after confinement setup (matching OsPipeSandboxExecutor).
        cstr_path(&config.executable)?
    };

    let argv0 = exec_path_in_root.clone();

    Ok(ChildSpawnPlan {
        root_dir: cstr_path(root)?,
        tmp_dir: cstr_path(&root.join("tmp"))?,
        proc_dir: cstr_path(&root.join("proc"))?,
        dev_dir: cstr_path(&root.join("dev"))?,
        put_old_dir: cstr_path(&root.join(".old_root"))?,
        tmpfs_opts,
        uid_map,
        gid_map,
        mount_entries,
        exec_path_in_root,
        argv0,
        rlimit_as_bytes: config.max_memory_bytes,
        rlimit_nproc: config.max_processes,
        seccomp_filter: seccomp::build_filter_program(),
    })
}

/// Native Linux sandbox executor backed by kernel namespaces
/// (`CLONE_NEWUSER`, `CLONE_NEWNET`, `CLONE_NEWPID`, `CLONE_NEWIPC`,
/// `CLONE_NEWUTS`, `CLONE_NEWNS`), `pivot_root`, read-only runtime mounts,
/// `statfs`-verified RAM-backed `tmpfs` `/tmp`, `RLIMIT_AS`/`RLIMIT_NPROC`,
/// `PR_SET_NO_NEW_PRIVS`, and `seccomp-bpf` syscall filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxNamespaceSandboxExecutor {
    memory_limit_bytes: u64,
    max_processes: u64,
}

impl Default for LinuxNamespaceSandboxExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxNamespaceSandboxExecutor {
    /// Construct the executor with default `RLIMIT_AS`
    /// ([`DEFAULT_WORKER_MEMORY_LIMIT_BYTES`]) and `RLIMIT_NPROC`
    /// ([`DEFAULT_WORKER_NPROC_LIMIT`]) ceilings.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
            max_processes: DEFAULT_WORKER_NPROC_LIMIT,
        }
    }

    /// Construct the executor with explicit `RLIMIT_AS` and `RLIMIT_NPROC` caps.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidPolicy`] when either limit is zero.
    pub fn with_limits(memory_limit_bytes: u64, max_processes: u64) -> Result<Self> {
        if memory_limit_bytes == 0 {
            return Err(SandboxError::invalid_policy("rlimit-as-zero"));
        }
        if max_processes == 0 {
            return Err(SandboxError::invalid_policy("rlimit-nproc-zero"));
        }
        Ok(Self {
            memory_limit_bytes,
            max_processes,
        })
    }

    /// Configured `RLIMIT_AS` limit in bytes.
    #[must_use]
    pub const fn memory_limit_bytes(&self) -> u64 {
        self.memory_limit_bytes
    }

    /// Configured `RLIMIT_NPROC` limit.
    #[must_use]
    pub const fn max_processes(&self) -> u64 {
        self.max_processes
    }
}

impl SandboxExecutor for LinuxNamespaceSandboxExecutor {
    fn spawn(&self, policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
        let config =
            LinuxLaunchConfig::from_policy(policy, self.memory_limit_bytes, self.max_processes)?;
        let mut root = PrivateRoot::acquire()?;
        let plan = match build_spawn_plan(&config, root.path()) {
            Ok(plan) => plan,
            Err(err) => {
                let _ = root.remove();
                return Err(err);
            }
        };

        let channel = match VmemChannel::new(config.max_frame_bytes) {
            Ok(channel) => channel,
            Err(err) => {
                let _ = root.remove();
                return Err(err);
            }
        };

        let SpawnedConfinedProcess {
            supervisor_pid,
            worker_pid,
            mut stdin,
            stdout,
        } = match ffi::spawn_confined_process(&plan) {
            Ok(spawned) => spawned,
            Err(err) => {
                let _ = root.remove();
                return Err(err);
            }
        };

        // Bootstrap: transmit the 256-bit channel token over the anonymous
        // stdin pipe (never via argv or environment variables).
        if let Err(err) = channel.write_frame(&mut stdin, channel.token().as_bytes()) {
            let _ = ffi::kill_process(worker_pid, libc::SIGKILL);
            let _ = ffi::kill_process(supervisor_pid, libc::SIGKILL);
            let _ = ffi::wait_process(supervisor_pid);
            let _ = root.remove();
            return Err(err);
        }

        Ok(Box::new(LinuxNamespaceWorker::new(
            supervisor_pid,
            worker_pid,
            stdin,
            stdout,
            root,
            channel,
        )))
    }
}

/// Terminate a Linux process with `SIGKILL` via the confined FFI seam.
pub(crate) fn kill_pid(pid: i32) -> Result<()> {
    ffi::kill_process(pid, libc::SIGKILL)
}

/// Reap a direct child process via the confined FFI seam.
pub(crate) fn wait_status(pid: i32) -> Option<i32> {
    ffi::wait_process(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_ram_backed_magic_accepts_tmpfs_and_ramfs_and_rejects_disk_fs() {
        assert!(verify_ram_backed_magic(TMPFS_MAGIC).is_ok());
        assert!(verify_ram_backed_magic(RAMFS_MAGIC).is_ok());
        // ext4 (0xEF53), xfs (0x58465342), overlayfs (0x794C7630), zero.
        for non_ram in [0u64, 0xEF53, 0x5846_5342, 0x794C_7630] {
            assert_eq!(
                verify_ram_backed_magic(non_ram),
                Err(SandboxError::NativeBackendUnavailable),
                "non-RAM fs magic {non_ram:#x} must fail closed"
            );
        }
    }

    #[test]
    fn launch_config_validates_limits_and_redacts_executable() {
        let policy = match SandboxPolicy::new(
            "/secret/veil-lok-worker",
            IsolationMode::Strict,
            BackendKind::Native,
            64 * 1024,
            1024 * 1024,
            false,
        ) {
            Ok(p) => p,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("valid policy failed: {err}");
                }
            }
        };
        assert_eq!(
            LinuxLaunchConfig::from_policy(&policy, 0, 64),
            Err(SandboxError::InvalidPolicy("rlimit-as-zero"))
        );
        assert_eq!(
            LinuxLaunchConfig::from_policy(&policy, 1024 * 1024, 0),
            Err(SandboxError::InvalidPolicy("rlimit-nproc-zero"))
        );
        let cfg = match LinuxLaunchConfig::from_policy(&policy, 256 * 1024 * 1024, 32) {
            Ok(c) => c,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("valid launch config failed: {err}");
                }
            }
        };
        let rendered = format!("{cfg:?}");
        assert!(rendered.contains("<redacted>"), "debug: {rendered}");
        assert!(
            !rendered.contains("/secret/veil-lok-worker"),
            "debug leaked executable path: {rendered}"
        );
    }

    #[test]
    fn executor_rejects_zero_limits() {
        assert_eq!(
            LinuxNamespaceSandboxExecutor::with_limits(0, 64),
            Err(SandboxError::InvalidPolicy("rlimit-as-zero"))
        );
        assert_eq!(
            LinuxNamespaceSandboxExecutor::with_limits(1024 * 1024, 0),
            Err(SandboxError::InvalidPolicy("rlimit-nproc-zero"))
        );
        let exec = LinuxNamespaceSandboxExecutor::new();
        assert_eq!(exec.memory_limit_bytes(), DEFAULT_WORKER_MEMORY_LIMIT_BYTES);
        assert_eq!(exec.max_processes(), DEFAULT_WORKER_NPROC_LIMIT);
    }
}
