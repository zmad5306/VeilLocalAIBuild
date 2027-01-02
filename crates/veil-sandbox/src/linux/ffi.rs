//! The ONLY Linux `unsafe` boundary in `veil-sandbox`: raw Linux syscall FFI
//! for the namespace / RAM-backed tmpfs / seccomp-bpf confinement backend
//! (Issue #84).
//!
//! Every `unsafe` block for Linux in this crate lives strictly inside this
//! exact file allowlisted by `scripts/audit-unsafe.sh`. Each `unsafe` block
//! contains at most one unsafe operation and carries a `// SAFETY:` comment.
//! All safe orchestration, policy validation, and cBPF construction live in
//! the sibling `linux` modules (`namespaces.rs`, `seccomp.rs`, `worker.rs`).

#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};
use std::ptr;

use crate::error::{Result, SandboxError};

/// `TMPFS_MAGIC` (`0x0102_1994`) reported in `struct statfs.f_type`.
pub const TMPFS_MAGIC: u64 = 0x0102_1994;
/// `RAMFS_MAGIC` (`0x8584_58f3`) reported in `struct statfs.f_type`.
pub const RAMFS_MAGIC: u64 = 0x8584_58f3;

/// Mount flags preserved when remounting an existing bind mount read-only
/// inside an unprivileged user namespace (Linux >= 4.8 locks host mount flags
/// such as `relatime`/`nodev`/`nosuid` and rejects remounts that drop them).
const PRESERVED_MOUNT_FLAGS: libc::c_ulong = libc::MS_NOSUID
    | libc::MS_NODEV
    | libc::MS_NOEXEC
    | libc::MS_NOATIME
    | libc::MS_NODIRATIME
    | libc::MS_RELATIME;

/// Resource limits enforced on the confined worker process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RlimitResource {
    /// Virtual address space ceiling (`RLIMIT_AS`).
    AddressSpace,
    /// Process / thread count ceiling (`RLIMIT_NPROC`).
    Processes,
}

impl RlimitResource {
    const fn as_libc(self) -> libc::__rlimit_resource_t {
        match self {
            Self::AddressSpace => libc::RLIMIT_AS,
            Self::Processes => libc::RLIMIT_NPROC,
        }
    }
}

/// Pre-resolved entry in the confined root's read-only runtime mount table.
///
/// Built in safe Rust BEFORE `fork()` so the post-fork child performs zero
/// heap allocations (100% async-signal-safe).
#[derive(Debug, Clone)]
pub enum RootMountEntry {
    /// Recreate a host symlink (e.g. `/bin -> usr/bin` on merged-`/usr`
    /// distributions) inside the private root.
    Symlink {
        /// Link target (e.g. `usr/bin`).
        target: CString,
        /// Full destination path under the private root (e.g. `<root>/bin`).
        link_path: CString,
    },
    /// Bind-mount a host directory read-only at `dst` inside the private root.
    ReadOnlyDir {
        /// Host directory (e.g. `/usr`).
        src: CString,
        /// Destination path under the private root (e.g. `<root>/usr`).
        dst: CString,
    },
    /// Bind-mount a single host regular file (e.g. `/dev/null` or an external
    /// worker binary) at `dst` inside the private root.
    BindFile {
        /// Host file path.
        src: CString,
        /// Destination path under the private root.
        dst: CString,
        /// Remount read-only after binding.
        read_only: bool,
        /// Include `MS_NOEXEC` on remount (true for `/dev/*`, false for worker binary).
        no_exec: bool,
    },
}

/// Complete, pre-allocated launch plan consumed by [`spawn_confined_process`].
///
/// Every `CString` and byte buffer is built in safe Rust BEFORE `fork()`, so
/// the post-fork child runs strictly async-signal-safe libc syscalls with
/// zero allocator or mutex usage.
#[derive(Debug, Clone)]
pub struct ChildSpawnPlan {
    /// Private root directory created on the host (will be overmounted with
    /// an ephemeral `tmpfs` inside the child's private mount namespace).
    pub root_dir: CString,
    /// `<root>/tmp` directory where the size-bounded RAM-backed `tmpfs` mounts.
    pub tmp_dir: CString,
    /// `<root>/proc` directory for the PID-namespace-private procfs mount.
    pub proc_dir: CString,
    /// `<root>/dev` directory for minimal device bind mounts.
    pub dev_dir: CString,
    /// `<root>/.old_root` pivot target, detached immediately after `pivot_root`.
    pub put_old_dir: CString,
    /// Mount options for `<root>/tmp` (e.g. `size=<bytes>,mode=0700,nr_inodes=4096`).
    pub tmpfs_opts: CString,
    /// Contents written to `/proc/self/uid_map` (`0 <host_uid> 1\n`).
    pub uid_map: Vec<u8>,
    /// Contents written to `/proc/self/gid_map` (`0 <host_gid> 1\n`).
    pub gid_map: Vec<u8>,
    /// Read-only runtime paths, minimal `/dev` entries, and optional external
    /// worker binary bind mount.
    pub mount_entries: Vec<RootMountEntry>,
    /// Executable path as visible inside the pivoted root.
    pub exec_path_in_root: CString,
    /// `argv[0]` passed to `execve`.
    pub argv0: CString,
    /// Virtual address space ceiling (`RLIMIT_AS`) in bytes.
    pub rlimit_as_bytes: u64,
    /// Process/thread ceiling (`RLIMIT_NPROC`).
    pub rlimit_nproc: u64,
    /// Pre-built seccomp-bpf filter installed after `PR_SET_NO_NEW_PRIVS`.
    pub seccomp_filter: Vec<libc::sock_filter>,
}

/// Live handles returned by [`spawn_confined_process`] after `execve` succeeds.
pub struct SpawnedConfinedProcess {
    /// Host PID of the middle supervisor process (parent's direct child,
    /// reaped by `waitpid` in the parent).
    pub supervisor_pid: i32,
    /// Host PID of the confined worker process (PID 1 inside the worker's
    /// private PID namespace).
    pub worker_pid: i32,
    /// Parent write end of the worker's anonymous `stdin` pipe.
    pub stdin: File,
    /// Parent read end of the worker's anonymous `stdout` pipe.
    pub stdout: File,
}

/// Numeric startup stage reported over the pre-exec handshake pipes.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupStage {
    Ok = 0,
    Unshare = 1,
    UidGidMap = 2,
    InnerFork = 3,
    MountPrivate = 4,
    MountRootTmpfs = 5,
    MountScratchTmpfs = 6,
    StatfsNotRam = 7,
    MountRuntimeRo = 8,
    MountProc = 9,
    PivotRoot = 10,
    Rlimit = 11,
    NoNewPrivs = 12,
    Seccomp = 13,
    StdioDup = 14,
    Execve = 15,
}

// ---------------------------------------------------------------------------
// Safe single-syscall wrappers (one unsafe op per block, each with // SAFETY:)
// ---------------------------------------------------------------------------

/// Return the real user ID of the calling process (`getuid(2)`).
#[must_use]
pub fn current_uid() -> u32 {
    // SAFETY: `libc::getuid` takes no arguments, dereferences no pointers,
    // and is always safe to call on Linux.
    unsafe { libc::getuid() }
}

/// Return the real group ID of the calling process (`getgid(2)`).
#[must_use]
pub fn current_gid() -> u32 {
    // SAFETY: `libc::getgid` takes no arguments, dereferences no pointers,
    // and is always safe to call on Linux.
    unsafe { libc::getgid() }
}

/// Query filesystem magic (`f_type`) via `statfs(2)`.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when `statfs(2)` fails.
pub fn statfs_magic(path: &CStr) -> Result<u64> {
    let st = statfs_raw(path)?;
    Ok(u64::try_from(st.f_type).unwrap_or(0))
}

fn statfs_raw(path: &CStr) -> Result<libc::statfs> {
    // SAFETY: `libc::statfs` is a C POD struct where all-zero bytes are a
    // valid initial state before the kernel populates it.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated C string and `&mut st` points
    // to valid writable memory for `libc::statfs` for the duration of the call.
    let rc = unsafe { libc::statfs(path.as_ptr(), &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(st)
}

/// Set `PR_SET_NO_NEW_PRIVS` on the calling process.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel rejects the operation.
pub fn set_no_new_privs() -> Result<()> {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` passes five plain
    // integer arguments with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Read back `PR_GET_NO_NEW_PRIVS` for the calling process (`0` or `1`).
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when `prctl` fails.
pub fn get_no_new_privs() -> Result<i32> {
    // SAFETY: `prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)` passes five plain
    // integer arguments with no pointers.
    let rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(rc)
}

/// Query `(soft, hard)` limits for `resource` via `getrlimit(2)`.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when `getrlimit(2)` fails.
pub fn get_rlimit(resource: RlimitResource) -> Result<(u64, u64)> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `&mut rlim` points to valid writable `libc::rlimit` storage for
    // the duration of the syscall.
    let rc = unsafe { libc::getrlimit(resource.as_libc(), &mut rlim) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((rlim.rlim_cur, rlim.rlim_max))
}

/// Apply an upper-bound `rlimit` to the calling process, clamping against the
/// existing hard limit so pre-constrained containers never fail with `EPERM`.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when `getrlimit` or `setrlimit` fails.
pub fn apply_rlimit(resource: RlimitResource, desired_cap: u64) -> Result<()> {
    let (_cur, max) = get_rlimit(resource)?;
    let capped = if max == libc::RLIM_INFINITY {
        desired_cap
    } else {
        desired_cap.min(max)
    };
    let rlim = libc::rlimit {
        rlim_cur: capped,
        rlim_max: capped,
    };
    // SAFETY: `&rlim` points to a valid `libc::rlimit` for the duration of
    // the syscall; the kernel copies the fields synchronously.
    let rc = unsafe { libc::setrlimit(resource.as_libc(), &rlim) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Install a cBPF seccomp filter on the calling process via
/// `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)`.
///
/// Caller MUST have already called [`set_no_new_privs`].
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] if the filter is empty or exceeds
/// `u16::MAX` instructions, or [`SandboxError::Io`] if the kernel rejects it.
pub fn install_seccomp_bpf(filter: &[libc::sock_filter]) -> Result<()> {
    if filter.is_empty() {
        return Err(SandboxError::invalid_policy("empty-seccomp-filter"));
    }
    let len = u16::try_from(filter.len())
        .map_err(|_| SandboxError::invalid_policy("seccomp-filter-too-large"))?;
    let prog = libc::sock_fprog {
        len,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: `prog` points to the live `filter` slice for the duration of the
    // synchronous `prctl` syscall; the kernel copies the cBPF instructions
    // before returning and never mutates or retains the user pointer.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const libc::sock_fprog,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Send a signal to a process (`kill(2)`).
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the signal cannot be delivered.
pub fn kill_process(pid: i32, sig: i32) -> Result<()> {
    if pid <= 0 {
        return Err(SandboxError::invalid_component("non-positive-pid"));
    }
    // SAFETY: `libc::kill` accepts plain integer `pid` and `sig` values;
    // `pid > 0` targets only a single process (never a process group).
    let rc = unsafe { libc::kill(pid, sig) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Reap a direct child process (`waitpid(2)`), retrying on `EINTR`, and
/// return its exit code (when it exited normally).
#[must_use]
pub fn wait_process(pid: i32) -> Option<i32> {
    if pid <= 0 {
        return None;
    }
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: `&mut status` points to valid writable storage for the
        // duration of `waitpid(2)`.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if libc::WIFEXITED(status) {
            return Some(libc::WEXITSTATUS(status));
        }
        return None;
    }
}

// ---------------------------------------------------------------------------
// Async-signal-safe post-fork child helpers (no Rust allocations or mutexes)
// ---------------------------------------------------------------------------

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(1)
}

fn raw_pipe_cloexec() -> Result<(RawFd, RawFd)> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element mutable array of `c_int`; `pipe2`
    // populates both descriptors on success with `O_CLOEXEC` set atomically.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((fds[0], fds[1]))
}

fn raw_close(fd: RawFd) {
    if fd >= 0 {
        // SAFETY: `fd` is a valid open file descriptor owned exclusively by
        // the calling execution path and not reused afterward.
        let _ = unsafe { libc::close(fd) };
    }
}

fn adopt_file(fd: RawFd) -> File {
    // SAFETY: `fd` was freshly created by `pipe2` and ownership is transferred
    // into `OwnedFd` exactly once here, guaranteeing a single close on drop.
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    File::from(owned)
}

fn raw_write_all(fd: RawFd, data: &[u8]) -> bool {
    let mut written = 0usize;
    while written < data.len() {
        let remaining = &data[written..];
        // SAFETY: `remaining.as_ptr()` is valid for `remaining.len()` bytes
        // for the synchronous `write(2)` syscall.
        let rc = unsafe { libc::write(fd, remaining.as_ptr().cast(), remaining.len()) };
        if rc < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            return false;
        }
        if rc == 0 {
            return false;
        }
        written = written.saturating_add(usize::try_from(rc).unwrap_or(0));
    }
    true
}

fn write_stage_msg(fd: RawFd, stage: StartupStage, code: i32) {
    let mut buf = [0u8; 8];
    buf[..4].copy_from_slice(&(stage as u32).to_le_bytes());
    buf[4..8].copy_from_slice(&code.to_le_bytes());
    let _ = raw_write_all(fd, &buf);
}

fn write_proc_file(path: &CStr, data: &[u8]) -> i32 {
    // SAFETY: `path` is a valid NUL-terminated C string; `open(2)` opens an
    // existing `/proc/self/*` file for writing.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return last_errno();
    }
    let ok = raw_write_all(fd, data);
    let err = if ok { 0 } else { last_errno() };
    raw_close(fd);
    err
}

fn raw_mkdir(path: &CStr, mode: libc::mode_t) -> i32 {
    // SAFETY: `path` is a valid NUL-terminated C string passed synchronously
    // to `mkdir(2)`.
    let rc = unsafe { libc::mkdir(path.as_ptr(), mode) };
    if rc == 0 {
        return 0;
    }
    let err = last_errno();
    if err == libc::EEXIST {
        0
    } else {
        err
    }
}

fn raw_create_empty_file(path: &CStr, mode: libc::mode_t) -> i32 {
    // SAFETY: `path` is a valid NUL-terminated C string; `open(2)` with
    // `O_CREAT` takes `mode` as the third argument.
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
            libc::c_uint::from(mode),
        )
    };
    if fd < 0 {
        return last_errno();
    }
    raw_close(fd);
    0
}

fn raw_mount(
    source: Option<&CStr>,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: libc::c_ulong,
    data: Option<&CStr>,
) -> i32 {
    let src_ptr = source.map_or(ptr::null(), CStr::as_ptr);
    let fstype_ptr = fstype.map_or(ptr::null(), CStr::as_ptr);
    let data_ptr = data.map_or(ptr::null(), |d| d.as_ptr().cast());
    // SAFETY: all non-null pointers are borrowed from valid NUL-terminated
    // `CStr`s for the synchronous `mount(2)` syscall.
    let rc = unsafe { libc::mount(src_ptr, target.as_ptr(), fstype_ptr, flags, data_ptr) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn statvfs_flags(path: &CStr) -> libc::c_ulong {
    // SAFETY: `libc::statvfs` is a C POD struct where all-zero bytes are a
    // valid initial state before the kernel/libc populates it.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated C string and `&mut st` points
    // to valid writable memory for `libc::statvfs` for the duration of the call.
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut st) };
    if rc != 0 {
        return 0;
    }
    st.f_flag & PRESERVED_MOUNT_FLAGS
}

fn raw_remount_bind(target: &CStr, read_only: bool, no_exec: bool) -> i32 {
    let existing_flags = statvfs_flags(target);
    let mut flags = libc::MS_BIND | libc::MS_REMOUNT | existing_flags | libc::MS_NOSUID;
    if read_only {
        flags |= libc::MS_RDONLY;
    }
    if no_exec {
        flags |= libc::MS_NOEXEC;
    }
    raw_mount(None, target, None, flags, None)
}

fn raw_pivot_root(new_root: &CStr, put_old: &CStr) -> i32 {
    // SAFETY: `SYS_pivot_root` takes two valid NUL-terminated path pointers
    // borrowed for the duration of the syscall.
    let rc = unsafe { libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), put_old.as_ptr()) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn raw_chdir(path: &CStr) -> i32 {
    // SAFETY: `path` is a valid NUL-terminated C string for `chdir(2)`.
    let rc = unsafe { libc::chdir(path.as_ptr()) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn raw_umount2(target: &CStr, flags: libc::c_int) -> i32 {
    // SAFETY: `target` is a valid NUL-terminated C string for `umount2(2)`.
    let rc = unsafe { libc::umount2(target.as_ptr(), flags) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn raw_rmdir(path: &CStr) -> i32 {
    // SAFETY: `path` is a valid NUL-terminated C string for `rmdir(2)`.
    let rc = unsafe { libc::rmdir(path.as_ptr()) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn raw_symlink(target: &CStr, link_path: &CStr) -> i32 {
    // SAFETY: both arguments are valid NUL-terminated C strings for `symlink(2)`.
    let rc = unsafe { libc::symlink(target.as_ptr(), link_path.as_ptr()) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn raw_set_pdeathsig_sigkill() {
    // SAFETY: `prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0)` passes plain integers.
    let _ = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) };
}

fn raw_getppid() -> i32 {
    // SAFETY: `libc::getppid` takes no arguments and cannot fail.
    unsafe { libc::getppid() }
}

fn raw_getpid() -> i32 {
    // SAFETY: `libc::getpid` takes no arguments and cannot fail.
    unsafe { libc::getpid() }
}

fn raw_exit(code: i32) -> ! {
    // SAFETY: `_exit(2)` immediately terminates the calling process without
    // running atexit handlers or flushing parent stdio buffers.
    unsafe { libc::_exit(code) }
}

fn raw_dup2(oldfd: RawFd, newfd: RawFd) -> i32 {
    // SAFETY: `oldfd` is a valid open file descriptor; `dup2` atomically
    // duplicates it onto `newfd` (clearing `O_CLOEXEC` on `newfd`).
    let rc = unsafe { libc::dup2(oldfd, newfd) };
    if rc < 0 {
        last_errno()
    } else {
        0
    }
}

fn raw_fork() -> Result<i32> {
    // SAFETY: `fork(2)` duplicates the calling process. Both post-fork child
    // branches in this module invoke strictly async-signal-safe syscalls and
    // pre-allocated buffers from `&ChildSpawnPlan` before `execve` or `_exit`.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(pid)
}

fn raw_unshare(flags: libc::c_int) -> i32 {
    // SAFETY: `unshare(2)` accepts an integer namespace flag mask with no pointers.
    let rc = unsafe { libc::unshare(flags) };
    if rc == 0 {
        0
    } else {
        last_errno()
    }
}

fn raw_execve_empty_env(path: &CStr, argv0: &CStr) -> i32 {
    let argv: [*const libc::c_char; 2] = [argv0.as_ptr(), ptr::null()];
    let envp: [*const libc::c_char; 1] = [ptr::null()];
    // SAFETY: `path`, `argv`, and `envp` are valid NUL-terminated strings and
    // NUL-terminated pointer arrays that remain valid across the `execve(2)`
    // call. On success `execve` never returns.
    let _ = unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    last_errno()
}

fn child_b_fail(status_fd: RawFd, stage: StartupStage, errno: i32) -> ! {
    write_stage_msg(status_fd, stage, errno);
    raw_close(status_fd);
    raw_exit(111)
}

/// Child B entry point: runs as PID 1 inside the fresh user/net/pid/ipc/uts/mnt
/// namespaces, sets up private RAM-backed tmpfs + read-only runtime mounts +
/// `pivot_root` + rlimits + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf`, and `execve`s.
fn run_confined_worker_child(
    plan: &ChildSpawnPlan,
    stdin_read_fd: RawFd,
    stdout_write_fd: RawFd,
    status_write_fd: RawFd,
) -> ! {
    raw_set_pdeathsig_sigkill();

    let slash = c"/";
    let tmpfs = c"tmpfs";
    let root_tmpfs_opts = c"size=4194304,mode=0755";
    let proc_fs = c"proc";
    let old_root_after_pivot = c"/.old_root";
    let tmp_in_root = c"/tmp";
    let dev_null_in_root = c"/dev/null";

    // 1. Isolate mount propagation from the host mount namespace.
    let err = raw_mount(None, slash, None, libc::MS_PRIVATE | libc::MS_REC, None);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountPrivate, err);
    }

    // 2. Mount an ephemeral RAM-backed tmpfs onto `root_dir` so `root_dir` is
    //    its own mount point (required by `pivot_root`) and zero files are
    //    written to host disk.
    let err = raw_mount(
        Some(tmpfs),
        &plan.root_dir,
        Some(tmpfs),
        libc::MS_NOSUID | libc::MS_NODEV,
        Some(root_tmpfs_opts),
    );
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountRootTmpfs, err);
    }

    // 3. Create `<root>/tmp`, mount a private size-bounded RAM-backed tmpfs,
    //    and verify via `statfs(2)` (`TMPFS_MAGIC` / `RAMFS_MAGIC`).
    let err = raw_mkdir(&plan.tmp_dir, 0o700);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountScratchTmpfs, err);
    }
    let err = raw_mount(
        Some(tmpfs),
        &plan.tmp_dir,
        Some(tmpfs),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        Some(&plan.tmpfs_opts),
    );
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountScratchTmpfs, err);
    }
    match statfs_magic(&plan.tmp_dir) {
        Ok(magic) if magic == TMPFS_MAGIC || magic == RAMFS_MAGIC => {}
        Ok(_) => child_b_fail(status_write_fd, StartupStage::StatfsNotRam, libc::EINVAL),
        Err(_) => child_b_fail(status_write_fd, StartupStage::StatfsNotRam, last_errno()),
    }

    // 4. Create minimal `/dev` mount directory and apply read-only runtime
    //    mounts + minimal `/dev` bind mounts + optional external worker binary.
    let err = raw_mkdir(&plan.dev_dir, 0o755);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
    }
    for entry in &plan.mount_entries {
        match entry {
            RootMountEntry::Symlink { target, link_path } => {
                let err = raw_symlink(target, link_path);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
            }
            RootMountEntry::ReadOnlyDir { src, dst } => {
                let err = raw_mkdir(dst, 0o755);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
                let err = raw_mount(Some(src), dst, None, libc::MS_BIND | libc::MS_REC, None);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
                let err = raw_remount_bind(dst, true, false);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
            }
            RootMountEntry::BindFile {
                src,
                dst,
                read_only,
                no_exec,
            } => {
                let err = raw_create_empty_file(dst, 0o444);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
                let err = raw_mount(Some(src), dst, None, libc::MS_BIND, None);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
                let err = raw_remount_bind(dst, *read_only, *no_exec);
                if err != 0 {
                    child_b_fail(status_write_fd, StartupStage::MountRuntimeRo, err);
                }
            }
        }
    }

    // 5. Mount a fresh `/proc` inside the private PID namespace (Child B is
    //    PID 1 here, so `/proc` exposes zero host processes).
    let err = raw_mkdir(&plan.proc_dir, 0o555);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountProc, err);
    }
    let err = raw_mount(
        Some(proc_fs),
        &plan.proc_dir,
        Some(proc_fs),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    );
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::MountProc, err);
    }

    // 6. `pivot_root` into the private root and detach the old host root
    //    completely so user home, Documents, and vault keys are unreachable.
    let err = raw_mkdir(&plan.put_old_dir, 0o700);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::PivotRoot, err);
    }
    let err = raw_pivot_root(&plan.root_dir, &plan.put_old_dir);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::PivotRoot, err);
    }
    let err = raw_chdir(slash);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::PivotRoot, err);
    }
    let err = raw_umount2(old_root_after_pivot, libc::MNT_DETACH);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::PivotRoot, err);
    }
    let _ = raw_rmdir(old_root_after_pivot);

    // Lock the new root mount itself read-only while keeping the child `/tmp`
    // mount writable for bounded RAM-backed scratch.
    let err = raw_mount(
        None,
        slash,
        None,
        libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    );
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::PivotRoot, err);
    }
    let err = raw_chdir(tmp_in_root);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::PivotRoot, err);
    }

    // 7. Wire anonymous stdin/stdout pipes and redirect stderr to `/dev/null`.
    //    A parent may launch us with fds 0-2 closed, which would let the pipe
    //    fds land on 0/1/2; dup2'ing them onto 0/1/2 would then clobber
    //    status_write_fd or stdout_write_fd. Fail closed instead.
    if stdin_read_fd < 3 || stdout_write_fd < 3 || status_write_fd < 3 {
        child_b_fail(status_write_fd, StartupStage::StdioDup, libc::EBADF);
    }
    let err = raw_dup2(stdin_read_fd, 0);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::StdioDup, err);
    }
    let err = raw_dup2(stdout_write_fd, 1);
    if err != 0 {
        child_b_fail(status_write_fd, StartupStage::StdioDup, err);
    }
    if stdin_read_fd > 2 {
        raw_close(stdin_read_fd);
    }
    if stdout_write_fd > 2 {
        raw_close(stdout_write_fd);
    }
    // SAFETY: `dev_null_in_root` is a valid static C string for `open(2)`.
    let dev_null_fd = unsafe { libc::open(dev_null_in_root.as_ptr(), libc::O_WRONLY) };
    if dev_null_fd >= 0 {
        let _ = raw_dup2(dev_null_fd, 2);
        if dev_null_fd > 2 {
            raw_close(dev_null_fd);
        }
    }

    // 8. Apply rlimit memory/process caps, `PR_SET_NO_NEW_PRIVS`, and
    //    `seccomp-bpf` filter — fail closed on any error before `execve`.
    if apply_rlimit(RlimitResource::AddressSpace, plan.rlimit_as_bytes).is_err() {
        child_b_fail(status_write_fd, StartupStage::Rlimit, last_errno());
    }
    if apply_rlimit(RlimitResource::Processes, plan.rlimit_nproc).is_err() {
        child_b_fail(status_write_fd, StartupStage::Rlimit, last_errno());
    }
    if set_no_new_privs().is_err() {
        child_b_fail(status_write_fd, StartupStage::NoNewPrivs, last_errno());
    }
    if install_seccomp_bpf(&plan.seccomp_filter).is_err() {
        child_b_fail(status_write_fd, StartupStage::Seccomp, last_errno());
    }

    // 9. Replace process image with a cleared environment (`envp = [NULL]`).
    //    On success the kernel atomically closes `O_CLOEXEC` `status_write_fd`.
    let exec_err = raw_execve_empty_env(&plan.exec_path_in_root, &plan.argv0);
    child_b_fail(status_write_fd, StartupStage::Execve, exec_err);
}

/// Map a pre-exec startup failure `(stage, errno)` to a typed [`SandboxError`]
/// without ever leaking host paths or kernel message text.
fn map_startup_failure(stage: u32, errno: i32) -> SandboxError {
    if stage == StartupStage::Execve as u32 {
        return SandboxError::from(std::io::Error::from_raw_os_error(errno));
    }
    // Every confinement-primitive failure (namespaces, uid/gid maps, tmpfs,
    // statfs, pivot_root, rlimits, PR_SET_NO_NEW_PRIVS, seccomp) fails closed
    // as `NativeBackendUnavailable`, so Strict mode refuses fallback and
    // PlatformAdaptive may fall back once pre-submission.
    SandboxError::NativeBackendUnavailable
}

/// Spawn a confined Linux worker process according to `plan`.
///
/// Uses a two-stage `fork()` so the worker executes as PID 1 inside its own
/// `CLONE_NEWPID` namespace while the middle supervisor process (reaped by
/// the parent) guarantees zero zombies and immediate namespace teardown via
/// `PR_SET_PDEATHSIG(SIGKILL)`.
///
/// # Errors
///
/// Returns [`SandboxError::NativeBackendUnavailable`] if any confinement
/// primitive (namespaces, uid/gid map, RAM-backed tmpfs, `statfs`,
/// `pivot_root`, rlimits, `PR_SET_NO_NEW_PRIVS`, or `seccomp-bpf`) fails, or
/// [`SandboxError::Io`] if `execve` itself fails after confinement succeeded.
pub fn spawn_confined_process(plan: &ChildSpawnPlan) -> Result<SpawnedConfinedProcess> {
    let (stdin_read, stdin_write) = raw_pipe_cloexec()?;
    let (stdout_read, stdout_write) = match raw_pipe_cloexec() {
        Ok(pair) => pair,
        Err(err) => {
            raw_close(stdin_read);
            raw_close(stdin_write);
            return Err(err);
        }
    };
    let (pid_read, pid_write) = match raw_pipe_cloexec() {
        Ok(pair) => pair,
        Err(err) => {
            raw_close(stdin_read);
            raw_close(stdin_write);
            raw_close(stdout_read);
            raw_close(stdout_write);
            return Err(err);
        }
    };
    let (status_read, status_write) = match raw_pipe_cloexec() {
        Ok(pair) => pair,
        Err(err) => {
            raw_close(stdin_read);
            raw_close(stdin_write);
            raw_close(stdout_read);
            raw_close(stdout_write);
            raw_close(pid_read);
            raw_close(pid_write);
            return Err(err);
        }
    };

    let parent_pid = raw_getpid();
    let supervisor_pid = match raw_fork() {
        Ok(pid) => pid,
        Err(err) => {
            raw_close(stdin_read);
            raw_close(stdin_write);
            raw_close(stdout_read);
            raw_close(stdout_write);
            raw_close(pid_read);
            raw_close(pid_write);
            raw_close(status_read);
            raw_close(status_write);
            return Err(err);
        }
    };

    if supervisor_pid == 0 {
        // --- Child A (supervisor in parent's PID namespace) ---
        raw_set_pdeathsig_sigkill();
        if raw_getppid() != parent_pid {
            raw_exit(111);
        }
        raw_close(stdin_write);
        raw_close(stdout_read);
        raw_close(pid_read);
        raw_close(status_read);

        let ns_flags = libc::CLONE_NEWUSER
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWNS;
        let err = raw_unshare(ns_flags);
        if err != 0 {
            write_stage_msg(pid_write, StartupStage::Unshare, err);
            raw_close(pid_write);
            raw_exit(111);
        }

        // Write `deny` to `/proc/self/setgroups` before `gid_map` (required
        // on Linux >= 3.19 for unprivileged user namespaces).
        let err = write_proc_file(c"/proc/self/setgroups", b"deny\n");
        if err != 0 && err != libc::ENOENT {
            write_stage_msg(pid_write, StartupStage::UidGidMap, err);
            raw_close(pid_write);
            raw_exit(111);
        }
        let err = write_proc_file(c"/proc/self/uid_map", &plan.uid_map);
        if err != 0 {
            write_stage_msg(pid_write, StartupStage::UidGidMap, err);
            raw_close(pid_write);
            raw_exit(111);
        }
        let err = write_proc_file(c"/proc/self/gid_map", &plan.gid_map);
        if err != 0 {
            write_stage_msg(pid_write, StartupStage::UidGidMap, err);
            raw_close(pid_write);
            raw_exit(111);
        }

        // Second fork: Child B becomes PID 1 in the new PID namespace while
        // Child A receives Child B's host PID and reaps it on exit.
        let worker_pid = match raw_fork() {
            Ok(pid) => pid,
            Err(_) => {
                write_stage_msg(pid_write, StartupStage::InnerFork, last_errno());
                raw_close(pid_write);
                raw_exit(111);
            }
        };

        if worker_pid == 0 {
            raw_close(pid_write);
            run_confined_worker_child(plan, stdin_read, stdout_write, status_write);
        }

        // Supervisor hands worker_pid back to parent, closes all inherited
        // pipe descriptors so EOF semantics are exact, and waits for worker_pid.
        write_stage_msg(pid_write, StartupStage::Ok, worker_pid);
        raw_close(pid_write);
        raw_close(stdin_read);
        raw_close(stdout_write);
        raw_close(status_write);

        let code = wait_process(worker_pid).unwrap_or(1);
        raw_exit(code);
    }

    // --- Parent process ---
    raw_close(stdin_read);
    raw_close(stdout_write);
    raw_close(pid_write);
    raw_close(status_write);

    let stdin_file = adopt_file(stdin_write);
    let stdout_file = adopt_file(stdout_read);
    let mut pid_file = adopt_file(pid_read);
    let mut status_file = adopt_file(status_read);

    // 1. Read Child A's report (`stage == 0` => `code` is `worker_pid`).
    let mut pid_buf = [0u8; 8];
    if pid_file.read_exact(&mut pid_buf).is_err() {
        let _ = kill_process(supervisor_pid, libc::SIGKILL);
        let _ = wait_process(supervisor_pid);
        return Err(SandboxError::NativeBackendUnavailable);
    }
    let stage = u32::from_le_bytes([pid_buf[0], pid_buf[1], pid_buf[2], pid_buf[3]]);
    let code = i32::from_le_bytes([pid_buf[4], pid_buf[5], pid_buf[6], pid_buf[7]]);
    if stage != StartupStage::Ok as u32 || code <= 0 {
        let _ = wait_process(supervisor_pid);
        return Err(map_startup_failure(stage, code));
    }
    let worker_pid = code;

    // 2. Read Child B's pre-exec status pipe:
    //    - 0 bytes (EOF via O_CLOEXEC on execve) => confined worker is running;
    //    - 8 bytes => pre-exec confinement or execve failure.
    let mut status_buf = [0u8; 8];
    let mut filled = 0usize;
    while filled < status_buf.len() {
        match status_file.read(&mut status_buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = kill_process(worker_pid, libc::SIGKILL);
                let _ = kill_process(supervisor_pid, libc::SIGKILL);
                let _ = wait_process(supervisor_pid);
                return Err(SandboxError::NativeBackendUnavailable);
            }
        }
    }
    if filled > 0 {
        let _ = kill_process(worker_pid, libc::SIGKILL);
        let _ = kill_process(supervisor_pid, libc::SIGKILL);
        let _ = wait_process(supervisor_pid);
        if filled == 8 {
            let err_stage =
                u32::from_le_bytes([status_buf[0], status_buf[1], status_buf[2], status_buf[3]]);
            let errno =
                i32::from_le_bytes([status_buf[4], status_buf[5], status_buf[6], status_buf[7]]);
            return Err(map_startup_failure(err_stage, errno));
        }
        return Err(SandboxError::NativeBackendUnavailable);
    }

    Ok(SpawnedConfinedProcess {
        supervisor_pid,
        worker_pid,
        stdin: stdin_file,
        stdout: stdout_file,
    })
}

// ---------------------------------------------------------------------------
// Live Linux kernel enforcement tests (run on EVERY Linux host, even when
// AppArmor or Docker restricts unprivileged user namespaces)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::linux::seccomp::build_filter_program;

    /// Fork a child process, apply our exact production `RLIMIT_AS`,
    /// `RLIMIT_NPROC`, `PR_SET_NO_NEW_PRIVS`, and `seccomp-bpf` filter, and
    /// prove the live Linux kernel enforces every single rule!
    #[test]
    fn kernel_enforces_no_new_privs_rlimits_and_seccomp_bpf_in_child() {
        let (read_fd, write_fd) = match raw_pipe_cloexec() {
            Ok(pair) => pair,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("pipe2 failed: {err}");
                }
            }
        };

        let filter = build_filter_program();
        let pid = match raw_fork() {
            Ok(pid) => pid,
            Err(err) => {
                raw_close(read_fd);
                raw_close(write_fd);
                #[allow(clippy::panic)]
                {
                    panic!("fork failed: {err}");
                }
            }
        };

        if pid == 0 {
            raw_close(read_fd);
            // 1. Apply rlimits (256 MiB AS cap, 64 NPROC cap).
            let rlimit_as_cap: u64 = 256 * 1024 * 1024;
            let rlimit_nproc_cap: u64 = 64;
            if apply_rlimit(RlimitResource::AddressSpace, rlimit_as_cap).is_err() {
                raw_exit(10);
            }
            if apply_rlimit(RlimitResource::Processes, rlimit_nproc_cap).is_err() {
                raw_exit(11);
            }
            let Ok((as_cur, as_max)) = get_rlimit(RlimitResource::AddressSpace) else {
                raw_exit(12);
            };
            if as_cur > rlimit_as_cap || as_max > rlimit_as_cap {
                raw_exit(13);
            }
            let Ok((nproc_cur, nproc_max)) = get_rlimit(RlimitResource::Processes) else {
                raw_exit(14);
            };
            if nproc_cur > rlimit_nproc_cap || nproc_max > rlimit_nproc_cap {
                raw_exit(15);
            }

            // 2. Apply PR_SET_NO_NEW_PRIVS and read back via PR_GET_NO_NEW_PRIVS.
            if set_no_new_privs().is_err() {
                raw_exit(20);
            }
            if get_no_new_privs().ok() != Some(1) {
                raw_exit(21);
            }

            // 3. Install our exact seccomp-bpf filter.
            if install_seccomp_bpf(&filter).is_err() {
                raw_exit(30);
            }

            // 4. Probe every required denied syscall directly against the kernel
            //    and assert each returns -1 with errno == EPERM.
            // ptrace(PTRACE_TRACEME, 0, 0, 0)
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_ptrace = unsafe { libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0) };
            let err_ptrace = last_errno();

            // bpf(0, NULL, 0)
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_bpf = unsafe { libc::syscall(libc::SYS_bpf, 0, ptr::null::<u8>(), 0) };
            let err_bpf = last_errno();

            // mount(NULL, "/", NULL, 0, NULL)
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_mount =
                unsafe { libc::mount(ptr::null(), c"/".as_ptr(), ptr::null(), 0, ptr::null()) };
            let err_mount = last_errno();

            // kexec_load(0, 0, NULL, 0)
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_kexec =
                unsafe { libc::syscall(libc::SYS_kexec_load, 0, 0, ptr::null::<u8>(), 0) };
            let err_kexec = last_errno();

            // io_uring_setup(1, NULL)
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_uring = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, ptr::null::<u8>()) };
            let err_uring = last_errno();

            // socket(AF_INET, SOCK_STREAM, 0)
            // SAFETY: socket(2) takes plain integer arguments.
            let rc_inet = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let err_inet = last_errno();

            // socket(AF_INET6, SOCK_STREAM, 0)
            // SAFETY: socket(2) takes plain integer arguments.
            let rc_inet6 = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
            let err_inet6 = last_errno();

            // socket((1 << 32) | AF_INET, SOCK_STREAM, 0): the kernel
            // truncates args[0] to a 32-bit int family, so this must still
            // fail closed with EPERM (fail-closed upper-bits check).
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_inet_hi = unsafe {
                libc::syscall(
                    libc::SYS_socket,
                    (1u64 << 32) | (libc::AF_INET as u64),
                    libc::SOCK_STREAM,
                    0,
                )
            };
            let err_inet_hi = last_errno();

            // socket((1 << 32) | AF_INET6, SOCK_STREAM, 0)
            // SAFETY: raw syscall probe in isolated forked test child.
            let rc_inet6_hi = unsafe {
                libc::syscall(
                    libc::SYS_socket,
                    (1u64 << 32) | (libc::AF_INET6 as u64),
                    libc::SOCK_STREAM,
                    0,
                )
            };
            let err_inet6_hi = last_errno();

            // unshare(CLONE_NEWUSER)
            let err_unshare = raw_unshare(libc::CLONE_NEWUSER);

            // socket(AF_UNIX, SOCK_STREAM, 0) must still succeed (not overly broad).
            // SAFETY: socket(2) takes plain integer arguments.
            let rc_unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if rc_unix >= 0 {
                raw_close(rc_unix);
            }

            let ok = rc_ptrace < 0
                && err_ptrace == libc::EPERM
                && rc_bpf < 0
                && err_bpf == libc::EPERM
                && rc_mount < 0
                && err_mount == libc::EPERM
                && rc_kexec < 0
                && err_kexec == libc::EPERM
                && rc_uring < 0
                && err_uring == libc::EPERM
                && rc_inet < 0
                && err_inet == libc::EPERM
                && rc_inet6 < 0
                && err_inet6 == libc::EPERM
                && rc_inet_hi < 0
                && err_inet_hi == libc::EPERM
                && rc_inet6_hi < 0
                && err_inet6_hi == libc::EPERM
                && err_unshare == libc::EPERM
                && rc_unix >= 0;

            let report = [u8::from(ok)];
            let _ = raw_write_all(write_fd, &report);
            raw_close(write_fd);
            raw_exit(if ok { 0 } else { 40 });
        }

        raw_close(write_fd);
        let mut reader = adopt_file(read_fd);
        let mut buf = [0u8; 1];
        let read_res = reader.read_exact(&mut buf);
        let exit_code = wait_process(pid);
        assert_eq!(
            exit_code,
            Some(0),
            "confined child probe failed with exit code {exit_code:?}"
        );
        assert!(read_res.is_ok(), "child probe did not write report byte");
        assert_eq!(
            buf[0], 1,
            "live kernel must deny ptrace/bpf/mount/kexec_load/io_uring_setup/AF_INET/AF_INET6/(1<<32)|AF_INET/(1<<32)|AF_INET6/unshare with EPERM while allowing AF_UNIX"
        );
    }

    #[test]
    fn statfs_magic_reads_real_linux_filesystems() {
        let shm = c"/dev/shm";
        if std::path::Path::new("/dev/shm").exists() {
            let magic = match statfs_magic(shm) {
                Ok(m) => m,
                Err(err) => {
                    #[allow(clippy::panic)]
                    {
                        panic!("statfs(/dev/shm) failed: {err}");
                    }
                }
            };
            assert!(
                magic == TMPFS_MAGIC || magic == RAMFS_MAGIC,
                "/dev/shm expected tmpfs/ramfs magic, got {magic:#x}"
            );
        }
    }
}
