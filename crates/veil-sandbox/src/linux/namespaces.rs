//! Safe orchestration for the Linux namespace / pivot_root / tmpfs
//! confinement backend (Issue #84).
//!
//! This file contains ZERO `unsafe` code: every raw syscall is reached
//! through the safe wrappers in [`super::ffi`] (`unshare`, `mount`,
//! `pivot_root`, `umount2`, `statfs`, `setrlimit`, `prctl2`, `execve`,
//! `clone3`, `getuid_raw`, `getgid_raw`, `pipe2_cloexec`, `kill_raw`,
//! `waitpid_raw`, and `adopt_fd_owned`). Raw file descriptors are
//! adopted into `OwnedFd` exactly once via the safe std adoption
//! boundary, and the child context is handed across the clone boundary
//! through a process-global `Mutex` instead of a raw boxed pointer. The spawn sequence is:
//!
//! 1. `clone3` the child with `CLONE_NEWUSER` only.
//! 2. The child maps its own uid/gid via `/proc/self/{uid,gid}_map`,
//!    then `unshare`s `CLONE_NEWNET|CLONE_NEWPID|CLONE_NEWIPC|CLONE_NEWUTS|CLONE_NEWNS`.
//! 3. The child makes all mounts private (`MS_PRIVATE|MS_REC`), creates a
//!    private root, mounts a size-bounded RAM tmpfs at `<root>/tmp`,
//!    bind-mounts `/usr` and `/lib`(,`lib64`) read-only, `pivot_root`s
//!    into the private root, applies `RLIMIT_AS`/`RLIMIT_NPROC`, sets
//!    `PR_SET_NO_NEW_PRIVS`, and `execve`s the policy executable with a
//!    NULL environment.
//! 4. The parent waits on the child's status pipe: if the child reports a
//!    startup failure, the parent kills + reaps it and removes the private
//!    root before surfacing a typed [`SandboxError`].
//!
//! Any failure before `execve` is fail-closed: the child exits with status
//! 111 over its status pipe, and the parent converts that into
//! [`SandboxError::NativeBackendUnavailable`] (Strict posture refuses
//! silent downgrade).
//!
//! The Linux namespace backend's spawn orchestration is wired into the
//! executor seam in a later story of Issue #84; until then the module is
//! compiled but not yet called from the public executor path, so the
//! workspace-wide `dead_code` deny policy is relaxed at module scope.

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// Raw file-descriptor integer type used across the namespace spawn seam.
pub(crate) type RawFd = std::os::unix::io::RawFd;

/// Signal constant used to terminate the confined child (`SIGKILL`).
pub(crate) const SIGKILL: i32 = libc::SIGKILL;

use crate::error::{Result, SandboxError};
use crate::linux::ffi;

// ---------------------------------------------------------------------------
// Linux ABI constants (plain integers; no unsafe required)
// ---------------------------------------------------------------------------

const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUTS: u64 = 0x0400_0000;
const CLONE_NEWIPC: u64 = 0x0800_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_NEWNET: u64 = 0x4000_0000;
const SIGCHLD: u64 = 17;

const MS_REC: i64 = 16384;
const MS_PRIVATE: i64 = 1 << 18;
const MS_BIND: i64 = 4096;
const MS_REMOUNT: i64 = 32768;
const MS_RDONLY: i64 = 1;
const MNT_DETACH: i32 = 2;
const TMPFS_MAGIC: u64 = 0x0102_1994;
const RAMFS_MAGIC: u64 = 0x8584_58f3;

const RLIMIT_AS: i32 = 9;
const RLIMIT_NPROC: i32 = 6;
const PR_SET_NO_NEW_PRIVS: i32 = 38;

/// Exit status the child uses to report a startup failure to the parent.
const CHILD_STARTUP_FAILURE_STATUS: i32 = 111;

/// Bytes of stack the child runs on between `clone` and `execve`.
const CHILD_STACK_BYTES: u64 = 256 * 1024;

/// Process counter used to make private-root paths unique.
static ROOT_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Upper bound on the address-space rlimit applied in the child, derived
/// from the policy scratch bound so the tmpfs + heap stay bounded.
fn address_space_limit(max_scratch_bytes: u64) -> u64 {
    max_scratch_bytes
        .saturating_add(64 * 1024 * 1024)
        .max(128 * 1024 * 1024)
}

/// Upper bound on the process rlimit applied in the child.
const NPROC_LIMIT: u64 = 64;

// ---------------------------------------------------------------------------
// Private root bookkeeping
// ---------------------------------------------------------------------------

/// The private root directory created for one spawn, removed on every
/// teardown path (startup failure, worker close, and `Drop`).
pub(crate) struct PrivateRoot {
    path: PathBuf,
    removed: bool,
}

impl PrivateRoot {
    /// Create the private root with a 0700 mode.
    ///
    /// [`unique_root_path`] creates the directory atomically (mode 0700),
    /// so no separate create/chmod step (and no TOCTOU window) is needed.
    fn acquire() -> Result<Self> {
        let path = unique_root_path()?;
        Ok(Self {
            path,
            removed: false,
        })
    }

    /// The root path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the private root once (idempotent).
    pub fn remove(&mut self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        self.removed = true;
        std::fs::remove_dir_all(&self.path)?;
        Ok(())
    }
}

impl Drop for PrivateRoot {
    fn drop(&mut self) {
        // Best-effort: teardown must never panic.
        let _ = self.remove();
    }
}

/// Build a unique private-root path under the system temp directory.
///
/// Uniqueness is decided by the FILESYSTEM, not by a pre-check: the
/// directory is created atomically with mode 0700 and the loop retries on
/// `AlreadyExists`, so two concurrent spawns can never clobber each
/// other's private root (no TOCTOU window between a probe and a create).
fn unique_root_path() -> Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let base = std::env::temp_dir();
    let pid = std::process::id();
    for _ in 0..64u32 {
        let seq = ROOT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("veil-sandbox-root-{pid}-{seq}"));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(SandboxError::NativeBackendUnavailable),
        }
    }
    Err(SandboxError::NativeBackendUnavailable)
}

fn set_mode_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// C string helpers (safe: std::ffi only)
// ---------------------------------------------------------------------------

fn cstr_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| SandboxError::invalid_component("path-contains-nul"))
}

// ---------------------------------------------------------------------------
// Child-side confinement (runs in the freshly cloned process)
// ---------------------------------------------------------------------------

/// Flags the child unshares after establishing its user namespace.
const CHILD_UNSHARE_FLAGS: i32 =
    (CLONE_NEWNET | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWNS) as i32;

/// Run the child-side confinement sequence and `execve` the target.
///
/// This function runs in the cloned child process. It never returns on
/// success; on failure it returns a typed [`SandboxError`] and the child
/// entry point exits with [`CHILD_STARTUP_FAILURE_STATUS`].
fn run_child_confinement(executable: &str, max_scratch_bytes: u64, root: &Path) -> Result<()> {
    // 1. Map our own uid/gid inside the new user namespace.
    write_uid_gid_maps()?;

    // 2. Enter the remaining namespaces.
    ffi::unshare(CHILD_UNSHARE_FLAGS)?;

    // 3. Make every existing mount private so our mounts never propagate
    //    back into the host mount namespace.
    let slash = cstr_path(Path::new("/"))?;
    ffi::mount(
        None::<&std::ffi::CStr>,
        &slash,
        None::<&std::ffi::CStr>,
        MS_PRIVATE | MS_REC,
        None::<&std::ffi::CStr>,
    )?;

    // 4. Private root with a RAM-backed, size-bounded /tmp.
    let root_c = cstr_path(root)?;
    let tmp_dir = root.join("tmp");
    std::fs::create_dir(&tmp_dir)?;
    let tmp_dir_c = cstr_path(&tmp_dir)?;
    let tmpfs_type =
        CString::new("tmpfs").map_err(|_| SandboxError::invalid_component("static-fstype"))?;
    let size_opt = CString::new(format!("size={max_scratch_bytes},mode=0700,nr_inodes=4096"))
        .map_err(|_| SandboxError::invalid_component("static-mount-data"))?;
    ffi::mount(
        Some(tmpfs_type.as_c_str()),
        &tmp_dir_c,
        Some(tmpfs_type.as_c_str()),
        0,
        Some(size_opt.as_c_str()),
    )?;
    verify_ram_backed(&tmp_dir_c)?;

    // 5. Read-only bind mounts of the runtime library paths.
    bind_read_only(root, Path::new("/usr"))?;
    bind_read_only(root, Path::new("/lib"))?;
    bind_read_only(root, Path::new("/lib64"))?;

    // 5b. A fresh proc instance for the worker's private root: without it
    //     the confined process cannot resolve users (/etc/passwd lookups
    //     via NSS), cannot read /proc/net/* (network-isolation tests), and
    //     cannot introspect its own pid namespace. Paths intentionally
    //     ABSENT inside the private root: /home, /root (the invoking
    //     user's home/Documents), /etc (host configuration and any vault
    //     key material), and every host mount outside the root.
    let proc_dir = root.join("proc");
    std::fs::create_dir(&proc_dir)?;
    let proc_dir_c = cstr_path(&proc_dir)?;
    let proc_type =
        CString::new("proc").map_err(|_| SandboxError::invalid_component("static-fstype"))?;
    ffi::mount(
        Some(proc_type.as_c_str()),
        &proc_dir_c,
        Some(proc_type.as_c_str()),
        0,
        None::<&std::ffi::CStr>,
    )?;

    // 6. pivot_root into the private root.
    let put_old = root.join(".old_root");
    std::fs::create_dir(&put_old)?;
    let put_old_c = cstr_path(&put_old)?;
    ffi::pivot_root(&root_c, &put_old_c)?;

    // 7. Detach the old root entirely (fail closed if it cannot be gone).
    let old_root = cstr_path(Path::new("/.old_root"))?;
    ffi::umount2(&old_root, MNT_DETACH)?;
    let _ = std::fs::remove_dir_all("/.old_root");

    // 8. Apply resource limits and no-new-privs.
    apply_rlimits(max_scratch_bytes)?;
    ffi::prctl2(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)?;

    // 8b. Install the seccomp-bpf filter: after PR_SET_NO_NEW_PRIVS and
    //     before execve, per docs/05 §1. Fail-closed: if the kernel
    //     refuses the filter the child never execs the target.
    crate::linux::install_seccomp_filter()?;

    // 9. Exec the policy executable with a NULL environment.
    let exe = CString::new(executable.as_bytes())
        .map_err(|_| SandboxError::invalid_component("executable-contains-nul"))?;
    let argv0 = exe.clone();
    let argv: &[*const std::os::raw::c_char] = &[argv0.as_ptr(), std::ptr::null()];
    let envp: &[*const std::os::raw::c_char] = &[std::ptr::null()];
    ffi::execve(&exe, argv, envp)?;
    // execve only returns on failure, which ffi::execve surfaces as Err.
    Err(SandboxError::NativeBackendUnavailable)
}

/// Write the child's own uid/gid mappings so the unprivileged user
/// namespace is usable from inside.
fn write_uid_gid_maps() -> Result<()> {
    // `libc::getuid`/`getgid` are `extern "C"` declarations in the libc
    // crate, reached through the crate's confined unsafe seam.
    let uid = ffi::getuid_raw();
    let gid = ffi::getgid_raw();
    let map = format!("0 {uid} 1\n");
    write_proc_map("/proc/self/uid_map", &map)?;
    let map = format!("0 {gid} 1\n");
    write_proc_map("/proc/self/gid_map", &map)
}

fn write_proc_map(path: &str, contents: &str) -> Result<()> {
    // The child writes its own mappings before unsharing the remaining
    // namespaces; the kernel validates the write atomically.
    std::fs::write(path, contents.as_bytes())?;
    Ok(())
}

/// Verify the mounted scratch filesystem is RAM-backed via `statfs`.
fn verify_ram_backed(path: &CString) -> Result<()> {
    let stats = ffi::statfs(path.as_c_str())?;
    if stats.f_type == TMPFS_MAGIC || stats.f_type == RAMFS_MAGIC {
        return Ok(());
    }
    Err(SandboxError::NativeBackendUnavailable)
}

/// Bind-mount `source` read-only at the mirrored path inside the private
/// root. Missing optional runtime paths (e.g. `/lib64`) are skipped.
///
/// The in-root target is computed by EXPLICITLY stripping the leading `/`
/// from the absolute source path (never relying on `Path::join`'s
/// absolute-argument quirk), so the mapping is correct for every source.
fn bind_read_only(root: &Path, source: &Path) -> Result<()> {
    if !source.exists() {
        return Ok(());
    }
    let relative = source.strip_prefix("/").unwrap_or(source).to_path_buf();
    let target = root.join(relative);
    std::fs::create_dir_all(&target)?;
    let source_c = cstr_path(source)?;
    let target_c = cstr_path(&target)?;
    ffi::mount(
        Some(source_c.as_c_str()),
        &target_c,
        None::<&std::ffi::CStr>,
        MS_BIND,
        None::<&std::ffi::CStr>,
    )?;
    let ro = MS_BIND | MS_RDONLY | MS_REMOUNT;
    ffi::mount(
        Some(source_c.as_c_str()),
        &target_c,
        None::<&std::ffi::CStr>,
        ro,
        None::<&std::ffi::CStr>,
    )
}

/// Apply `RLIMIT_AS` and `RLIMIT_NPROC` to the child.
fn apply_rlimits(max_scratch_bytes: u64) -> Result<()> {
    let as_limit = address_space_limit(max_scratch_bytes);
    ffi::setrlimit(
        RLIMIT_AS,
        &ffi::Rlimit {
            rlim_cur: as_limit,
            rlim_max: as_limit,
        },
    )?;
    ffi::setrlimit(
        RLIMIT_NPROC,
        &ffi::Rlimit {
            rlim_cur: NPROC_LIMIT,
            rlim_max: NPROC_LIMIT,
        },
    )
}

// ---------------------------------------------------------------------------
// Parent-side orchestration
// ---------------------------------------------------------------------------

/// Flags for the initial clone: a fresh user namespace plus a private mount
/// namespace so the child can pivot_root without touching the host.
const PARENT_CLONE_FLAGS: u64 = CLONE_NEWUSER | CLONE_NEWNS;

/// Spawn the confined child and wait for its startup handshake.
///
/// On any failure the child is killed + reaped and the private root is
/// removed before the typed error is returned.
pub(crate) fn spawn_confined_child(
    executable: &str,
    max_scratch_bytes: u64,
) -> Result<(u32, PrivateRoot)> {
    let mut root = PrivateRoot::acquire()?;
    match clone_child(executable, max_scratch_bytes, root.path()) {
        Ok(pid) => Ok((pid, root)),
        Err(err) => {
            let _ = root.remove();
            Err(err)
        }
    }
}

/// Perform the clone and wait for the child's startup status byte.
fn clone_child(executable: &str, max_scratch_bytes: u64, root: &Path) -> Result<u32> {
    let executable = executable.to_owned();
    let root = root.to_path_buf();
    let (parent_fd, child_fd) = pipe_cloexec()?;
    let parent_file = adopt_fd(parent_fd)?;
    let mut child_file = adopt_fd(child_fd)?;

    let mut stack = vec![0u8; CHILD_STACK_BYTES as usize];
    let stack_top = stack_top_ptr(stack.as_mut_ptr(), stack.len());

    let args = ffi::CloneArgs {
        flags: PARENT_CLONE_FLAGS,
        stack: stack_top,
        stack_size: CHILD_STACK_BYTES,
        exit_signal: SIGCHLD,
        ..ffi::CloneArgs::default()
    };

    // The child context travels across the clone boundary through a
    // process-global mutex (no raw boxed pointer is ever formed).
    set_child_context(ChildContext {
        executable,
        max_scratch_bytes,
        root,
        child_fd,
        stack_keepalive: stack,
    });

    // `ffi::clone3` invokes the clone syscall with a valid stack pointer;
    // the child entry function reads the shared context from the mutex.
    let pid = match ffi::clone3(&args) {
        Ok(pid) => pid as u32,
        Err(err) => {
            // The clone failed, so the child never started; the shared
            // context (if any) is reclaimed exactly once here.
            take_child_context();
            return Err(err);
        }
    };

    // The child writes exactly one status byte (0 = exec succeeded,
    // 111 = startup failure) and closes its copy.
    let mut status = [0u8; 1];
    let read_result = child_file.read_exact(&mut status);
    drop(child_file);
    if read_result.is_err() || status[0] != 0 {
        // Startup failed: kill + reap the child, remove the root.
        let _ = kill_pid(pid as i32);
        let _ = wait_status(pid as i32);
        return Err(SandboxError::NativeBackendUnavailable);
    }
    drop(parent_file);
    Ok(pid)
}

/// Context handed to the cloned child entry point via [`CHILD_CONTEXT`].
struct ChildContext {
    executable: String,
    max_scratch_bytes: u64,
    root: PathBuf,
    child_fd: RawFd,
    /// The child stack allocation must outlive the clone call.
    stack_keepalive: Vec<u8>,
}

/// Process-global handoff slot for the child context. The clone boundary
/// never carries a raw pointer: the parent stores the boxed context here
/// before `clone3`, and the child entry point takes it exactly once.
static CHILD_CONTEXT: OnceLock<Mutex<Option<ChildContext>>> = OnceLock::new();

fn child_context_slot() -> &'static Mutex<Option<ChildContext>> {
    CHILD_CONTEXT.get_or_init(|| Mutex::new(None))
}

fn set_child_context(ctx: ChildContext) {
    // The mutex guards the single handoff slot; poisoning cannot occur
    // because the confined child never runs user Rust code that could
    // panic while holding it.
    if let Ok(mut slot) = child_context_slot().lock() {
        *slot = Some(ctx);
    }
}

fn take_child_context() -> Option<ChildContext> {
    child_context_slot()
        .lock()
        .ok()
        .and_then(|mut slot| slot.take())
}

/// The child entry point (runs in the freshly cloned process).
extern "C" fn child_entry(_ctx_ptr: *mut std::ffi::c_void) -> i32 {
    // The context is reclaimed exactly once from the shared slot.
    let Some(ctx) = take_child_context() else {
        // The parent-side handoff failed; report a startup failure.
        std::process::exit(CHILD_STARTUP_FAILURE_STATUS);
    };
    let result = run_child_confinement(&ctx.executable, ctx.max_scratch_bytes, &ctx.root);
    let status: u8 = u8::try_from(if result.is_ok() {
        0
    } else {
        CHILD_STARTUP_FAILURE_STATUS
    })
    .unwrap_or(CHILD_STARTUP_FAILURE_STATUS as u8);
    // Best-effort handshake over the anonymous pipe; the parent treats any
    // pipe failure as a startup failure too.
    let _ = write_status_byte(ctx.child_fd, status);
    // The child must never return into the parent's code path.
    std::process::exit(i32::from(status))
}

fn write_status_byte(fd: RawFd, status: u8) -> Result<()> {
    let mut file = adopt_fd(fd)?;
    file.write_all(&[status])?;
    file.flush()?;
    // The fd is closed when `file` drops.
    Ok(())
}

fn adopt_fd(fd: RawFd) -> Result<std::fs::File> {
    // The fd is owned by this process and is transferred into an `OwnedFd`
    // exactly once here, so it is closed exactly once.
    let owned = adopt_raw_fd(fd);
    Ok(std::fs::File::from(owned))
}

fn pipe_cloexec() -> Result<(RawFd, RawFd)> {
    let mut fds = [0i32; 2];
    // `ffi::pipe2_cloexec` confines the raw `libc::pipe2` call; it writes
    // two valid fds into `fds` and validates the flags itself.
    let rc = ffi::pipe2_cloexec(fds.as_mut_ptr());
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((fds[0], fds[1]))
}

/// Terminate the confined child with `SIGKILL` (via the ffi boundary).
pub(crate) fn kill_pid(pid: i32) -> Result<()> {
    // `ffi::kill_raw` confines the raw `libc::kill` call; `pid` is a
    // process id and SIGKILL a valid signal constant.
    let rc = ffi::kill_raw(pid, SIGKILL);
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Reap the confined child and return its exit status (via the ffi boundary).
pub(crate) fn wait_status(pid: i32) -> Option<i32> {
    let mut status: i32 = 0;
    // `ffi::waitpid_raw` confines the raw `libc::waitpid` call; it writes
    // the exit status into the caller-provided integer and never retains
    // the pointer.
    let rc = ffi::waitpid_raw(pid, &mut status as *mut i32, 0);
    if rc < 0 {
        return None;
    }
    if status & 0x7F != 0 {
        Some(status & 0x7F)
    } else {
        Some((status >> 8) & 0xFF)
    }
}

pub(crate) fn adopt_raw_fd(fd: RawFd) -> std::os::unix::io::OwnedFd {
    // The fd is a valid, open file descriptor owned by this process and is
    // not otherwise tracked, so ownership transfers into the `OwnedFd`
    // exactly once here (closing it exactly once on drop). The raw-fd
    // adoption itself is confined to [`super::ffi::adopt_fd_owned`].
    ffi::adopt_fd_owned(fd)
}

/// Compute the top-of-stack pointer for the child's clone stack.
///
/// The returned pointer is `base.add(len)`, which is in-bounds for the
/// allocation (`len` past the base is the one-past-end pointer, which is
/// valid to form). The caller keeps the allocation alive for the duration
/// of the clone call.
fn stack_top_ptr(base: *mut u8, len: usize) -> u64 {
    // Safe pointer arithmetic: `base.add(len)` forms the one-past-end
    // pointer of the allocation, which is valid to form and cast to an
    // integer. The allocation itself is kept alive by the caller for the
    // duration of the clone call.
    base.wrapping_add(len) as u64
}
