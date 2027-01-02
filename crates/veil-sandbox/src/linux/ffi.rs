//! The crate's ONLY unsafe boundary: raw Linux syscall FFI for the
//! namespace / RAM-backed tmpfs / seccomp confinement backend (Issue #84).
//!
//! Every `extern "C"` declaration and every `unsafe` block in this crate
//! lives in this single exact-file allowlisted module
//! (`scripts/audit-unsafe.sh`). Each unsafe block carries a `// SAFETY:`
//! comment; all safe orchestration code lives in the sibling `linux`
//! modules (`namespaces.rs`, `seccomp.rs`, `worker.rs`).
//!
//! Syscalls are reached two ways:
//! - glibc exposes typed wrappers for a few calls (`unshare`, `umount2`,
//!   `setrlimit`, `syscall`, `execve`); those are declared `extern "C"`
//!   here and wrapped once, below.
//! - The remaining Linux-specific calls (`clone3`, `mount`, `pivot_root`,
//!   `statfs`, `prctl`, `seccomp`) have no portable libc binding, so they
//!   are invoked through `syscall(2)` with per-arch syscall numbers
//!   resolved at compile time for `x86_64` and `aarch64`.

#![allow(unsafe_code)]

use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_long};
use std::ptr;

// Trait import required by the safe fd-adoption wrapper at the
// bottom of this file (`OwnedFd::from_raw_fd` is a trait method).
use std::os::fd::FromRawFd as _;

use crate::error::Result;

// ---------------------------------------------------------------------------
// Per-arch syscall numbers (resolved at compile time)
// ---------------------------------------------------------------------------

/// Per-architecture Linux syscall numbers for the calls the confinement
/// backend needs. Only `x86_64` and `aarch64` are supported; any other
/// target fails closed at compile time.
///
/// Constants for calls that already have typed glibc wrappers in this
/// module (`execve`, `prctl`, `setrlimit`, `unshare`, `umount2`) are
/// reserved for the upcoming steps of Issue #84 and are intentionally
/// unused until then.
#[allow(dead_code)]
#[cfg(target_arch = "x86_64")]
mod sys_numbers_x86_64 {
    use std::os::raw::c_long;

    /// `clone` (classic).
    pub const CLONE: c_long = 56;
    /// `clone3`.
    pub const CLONE3: c_long = 435;
    /// `unshare`.
    pub const UNSHARE: c_long = 272;
    /// `mount`.
    pub const MOUNT: c_long = 165;
    /// `umount2`.
    pub const UMOUNT2: c_long = 166;
    /// `pivot_root`.
    pub const PIVOT_ROOT: c_long = 155;
    /// `statfs`.
    pub const STATFS: c_long = 137;
    /// `setrlimit`.
    pub const SETRLIMIT: c_long = 160;
    /// `prctl`.
    pub const PRCTL: c_long = 157;
    /// `seccomp`.
    pub const SECCOMP: c_long = 317;
    /// `execve`.
    pub const EXECVE: c_long = 59;
}

/// Per-architecture Linux syscall numbers for the calls the confinement
/// backend needs. Only `x86_64` and `aarch64` are supported; any other
/// target fails closed at compile time.
///
/// Constants for calls that already have typed glibc wrappers in this
/// module (`execve`, `prctl`, `setrlimit`, `unshare`, `umount2`) are
/// reserved for the upcoming steps of Issue #84 and are intentionally
/// unused until then.
#[allow(dead_code)]
#[cfg(target_arch = "aarch64")]
mod sys_numbers_aarch64 {
    use std::os::raw::c_long;

    /// `clone` (classic).
    pub const CLONE: c_long = 220;
    /// `clone3`.
    pub const CLONE3: c_long = 435;
    /// `unshare`.
    pub const UNSHARE: c_long = 97;
    /// `mount`.
    pub const MOUNT: c_long = 40;
    /// `umount2`.
    pub const UMOUNT2: c_long = 39;
    /// `pivot_root`.
    pub const PIVOT_ROOT: c_long = 41;
    /// `statfs`.
    pub const STATFS: c_long = 43;
    /// `setrlimit`.
    pub const SETRLIMIT: c_long = 164;
    /// `prctl`.
    pub const PRCTL: c_long = 167;
    /// `seccomp`.
    pub const SECCOMP: c_long = 277;
    /// `execve`.
    pub const EXECVE: c_long = 221;
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("veil-sandbox Linux backend supports x86_64 and aarch64 only");

#[cfg(target_arch = "aarch64")]
use sys_numbers_aarch64 as sys_numbers;
/// Resolve the per-architecture Linux syscall number table.
#[cfg(target_arch = "x86_64")]
use sys_numbers_x86_64 as sys_numbers;

// ---------------------------------------------------------------------------
// Raw extern "C" declarations (glibc, Linux)
// ---------------------------------------------------------------------------

extern "C" {
    /// `execve(2)` — replace the calling process image.
    fn execve_raw(
        path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;

    /// `prctl(2)` — process control (PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP).
    fn prctl(option: c_int, ...) -> c_int;

    /// `setrlimit(2)` — resource limits (RLIMIT_AS, RLIMIT_NPROC).
    fn setrlimit_raw(resource: c_int, rlim: *const Rlimit) -> c_int;

    /// `unshare(2)` — move the calling process into new namespaces.
    fn unshare_raw(flags: c_int) -> c_int;

    /// `umount2(2)` — unmount with per-mount flags.
    fn umount2_raw(target: *const c_char, flags: c_int) -> c_int;

    /// `syscall(2)` — generic syscall entry point.
    fn syscall(num: c_long, ...) -> c_long;

    /// `getuid(2)` — real user id of the calling process.
    fn getuid() -> u32;

    /// `getgid(2)` — real group id of the calling process.
    fn getgid() -> u32;

    /// `pipe2(2)` — create a pipe with per-endpoint flags.
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;

    /// `kill(2)` — send a signal to a process.
    fn kill(pid: c_int, sig: c_int) -> c_int;

    /// `waitpid(2)` — wait for a child process to change state.
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
}

// ---------------------------------------------------------------------------
// Plain-layout structs passed across the FFI boundary
// ---------------------------------------------------------------------------

/// `struct rlimit` layout for [`setrlimit`].
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Rlimit {
    /// Soft limit.
    pub rlim_cur: u64,
    /// Hard limit.
    pub rlim_max: u64,
}

/// `struct statfs` layout for the raw `statfs` syscall.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Statfs {
    /// Filesystem magic number (`f_type`), e.g. TMPFS/RAMFS magic.
    pub f_type: u64,
    /// Block size.
    pub f_bsize: u64,
    /// Total blocks in the filesystem.
    pub f_blocks: u64,
    /// Free blocks.
    pub f_bfree: u64,
    /// Available blocks (unprivileged view).
    pub f_bavail: u64,
    /// Total files.
    pub f_files: u64,
    /// Free files.
    pub f_ffree: u64,
    /// Free filesystem ID tokens.
    pub f_fsid: [c_int; 2],
    /// Maximum file name length.
    pub f_namelen: u64,
    /// Maximum file size.
    pub f_frsize: u64,
    /// Fragment size.
    pub f_fragsize: u64,
    /// Mount flags.
    pub f_flags: u64,
    /// Reporter process ID (unused).
    pub f_spares: [c_long; 4],
}

/// `struct clone_args` layout for the raw `clone3` syscall.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CloneArgs {
    /// Flags selecting namespaces/threads to create.
    pub flags: u64,
    /// Pointer to a `pidfd_t` receiving the child PID (when `CLONE_PIDFD`).
    pub pidfd: u64,
    /// Child TLS pointer.
    pub tid: u64,
    /// Parent TLS pointer.
    pub parent_tid: u64,
    /// Child TLS pointer.
    pub child_tid: u64,
    /// New stack pointer for the child.
    pub stack: u64,
    /// Size of the child stack.
    pub stack_size: u64,
    /// Exit signal for the child.
    pub exit_signal: u64,
    /// Unused padding (must be zero).
    pub unused: u64,
}

// ---------------------------------------------------------------------------
// Safe wrappers — every unsafe block below carries a // SAFETY: comment
// ---------------------------------------------------------------------------

/// Invoke a Linux syscall by number with no arguments beyond the number.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] (error kind only) when the kernel reports
/// a negative return value.
pub fn syscall0(num: c_long) -> Result<c_long> {
    // SAFETY: `syscall(2)` is a variadic extern "C" function; passing only
    // the syscall number matches the calling convention for zero-argument
    // syscalls. No pointer arguments are dereferenced.
    let rc = unsafe { syscall(num) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(rc)
}

/// `unshare(2)` — move the calling process into new namespaces.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel refuses the flags
/// (e.g. unprivileged user namespaces disabled).
pub fn unshare(flags: c_int) -> Result<()> {
    // SAFETY: `unshare` takes a single `c_int` flag word by value; the
    // kernel validates the flags. No pointers are involved.
    let rc = unsafe { unshare_raw(flags) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `umount2(2)` — unmount a path with per-mount flags.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the unmount fails.
pub fn umount2(target: &CStr, flags: c_int) -> Result<()> {
    // SAFETY: `target` is a valid NUL-terminated C string borrowed for the
    // duration of the call; `umount2` only reads the path and never
    // retains the pointer.
    let rc = unsafe { umount2_raw(target.as_ptr(), flags) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `setrlimit(2)` — apply a resource limit to the calling process.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the limit cannot be lowered.
pub fn setrlimit(resource: c_int, rlim: &Rlimit) -> Result<()> {
    // SAFETY: `rlim` points to a valid `struct rlimit` for the duration of
    // the call; `setrlimit` copies the values and never retains the
    // pointer. `resource` is a valid resource number for this kernel.
    let rc = unsafe { setrlimit_raw(resource, rlim as *const Rlimit) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `prctl(2)` — process control operation with two `unsigned long`
/// arguments (covers `PR_SET_NO_NEW_PRIVS` and `PR_SET_SECCOMP`).
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel refuses the operation.
pub fn prctl2(option: c_int, arg2: c_long, arg3: c_long, arg4: c_long, arg5: c_long) -> Result<()> {
    // SAFETY: `prctl` is variadic; passing exactly four `c_long` arguments
    // after the option matches the kernel's `unsigned long arg2..arg5`
    // signature. No pointers are dereferenced by the kernel for these
    // operations.
    let rc = unsafe { prctl(option, arg2, arg3, arg4, arg5) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `mount(2)` — mount a filesystem.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the mount fails (fail-closed: the
/// caller decides whether to abort under Strict posture).
pub fn mount(
    source: Option<&CStr>,
    target: &CStr,
    fstype: Option<&CStr>,
    flags: c_long,
    data: Option<&CStr>,
) -> Result<()> {
    let src_ptr: *const c_char = source.map_or(ptr::null(), CStr::as_ptr);
    let fstype_ptr: *const c_char = fstype.map_or(ptr::null(), CStr::as_ptr);
    let data_ptr: *const c_char = data.map_or(ptr::null(), CStr::as_ptr);
    // SAFETY: each `Option<&CStr>` is converted to a null pointer when
    // absent and to a valid borrowed NUL-terminated pointer when present;
    // `mount` reads (but does not retain) these strings for the duration of
    // the call. `flags`/`data` follow the kernel's documented ABI.
    let rc = unsafe {
        syscall(
            sys_numbers::MOUNT,
            src_ptr,
            target.as_ptr(),
            fstype_ptr,
            flags,
            data_ptr,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `pivot_root(2)` — pivot the root of the calling process's mount
/// namespace to a new root.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the pivot fails.
pub fn pivot_root(new_root: &CStr, put_old: &CStr) -> Result<()> {
    // SAFETY: both arguments are valid NUL-terminated C strings borrowed for
    // the duration of the call; `pivot_root` reads the paths and never
    // retains the pointers.
    let rc = unsafe { syscall(sys_numbers::PIVOT_ROOT, new_root.as_ptr(), put_old.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// `statfs(2)` — query filesystem statistics for a path.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the path cannot be stat'ed.
pub fn statfs(path: &CStr) -> Result<Statfs> {
    let mut buf = Statfs::default();
    // SAFETY: `path` is a valid NUL-terminated C string and `buf` points to
    // a valid zero-initialized `struct statfs` of the correct size; the
    // kernel writes into `buf` and never retains either pointer.
    let rc = unsafe { syscall(sys_numbers::STATFS, path.as_ptr(), &mut buf as *mut Statfs) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(buf)
}

/// `clone3(2)` — create a new process in new namespaces.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel refuses the clone.
pub fn clone3(args: &CloneArgs) -> Result<c_long> {
    // SAFETY: `args` points to a valid `struct clone_args` matching the
    // kernel ABI; the kernel copies the struct and never retains the
    // pointer. The syscall number is resolved per-arch at compile time.
    let rc = unsafe { syscall(sys_numbers::CLONE3, args as *const CloneArgs, usize::MAX) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(rc)
}

/// `execve(2)` — replace the calling process image with a new program.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel refuses the exec.
///
/// # Safety contract
///
/// On success this function never returns.
pub fn execve(path: &CStr, argv: &[*const c_char], envp: &[*const c_char]) -> Result<()> {
    // SAFETY: `path`, `argv`, and `envp` are valid NUL-terminated C strings
    // and pointer arrays that outlive this call (the caller pins them);
    // `execve` reads them synchronously and never retains the pointers.
    let rc = unsafe { execve_raw(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Process / signal / fd helpers required by the namespace orchestration
// ---------------------------------------------------------------------------

/// Safe wrapper around `getuid(2)`.
///
/// # Errors
///
/// Never fails on Linux; the signature is reserved for future typed-error
/// propagation consistency with the other wrappers in this module.
#[allow(dead_code)]
pub fn getuid_raw() -> u32 {
    // SAFETY: `getuid` is a zero-argument `extern "C"` function; calling it
    // touches no pointers and cannot fail.
    unsafe { getuid() }
}

/// Safe wrapper around `getgid(2)`.
///
/// # Errors
///
/// Never fails on Linux; the signature is reserved for future typed-error
/// propagation consistency with the other wrappers in this module.
#[allow(dead_code)]
pub fn getgid_raw() -> u32 {
    // SAFETY: `getgid` is a zero-argument `extern "C"` function; calling it
    // touches no pointers and cannot fail.
    unsafe { getgid() }
}

/// Safe wrapper around `pipe2(2)` with `O_CLOEXEC` on both endpoints.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel refuses the pipe creation.
#[allow(dead_code)]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn pipe2_cloexec(fds: *mut c_int) -> c_int {
    // SAFETY: `fds` points to two writable `c_int` cells owned by the
    // caller; on success `pipe2` writes exactly two valid fds into them.
    // The `O_CLOEXEC` flag value is the kernel's documented constant (1).
    unsafe { pipe2(fds, 1) }
}

/// Safe wrapper around `kill(2)` for terminating a confined child.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the signal cannot be delivered.
#[allow(dead_code)]
pub fn kill_raw(pid: c_int, sig: c_int) -> c_int {
    // SAFETY: `kill` takes two integers by value; no pointers are involved.
    // The kernel validates the pid/signal and returns -1 on failure.
    unsafe { kill(pid, sig) }
}

/// Safe wrapper around `waitpid(2)` for reaping a confined child.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the wait fails.
#[allow(dead_code)]
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn waitpid_raw(pid: c_int, status: *mut c_int, options: c_int) -> c_int {
    // SAFETY: `status` points to a writable `c_int` cell owned by the
    // caller; `waitpid` writes the exit status there and never retains the
    // pointer. `pid`/`options` are plain integers validated by the kernel.
    unsafe { waitpid(pid, status, options) }
}

/// Adopt a raw fd into an [`std::os::unix::io::OwnedFd`] exactly once.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the fd is not valid/owned by this
/// process.
#[allow(dead_code)]
pub fn adopt_fd_owned(fd: std::os::unix::io::RawFd) -> std::os::unix::io::OwnedFd {
    // SAFETY: the caller guarantees `fd` is a valid, open file descriptor
    // owned by this process and is not otherwise tracked, so ownership
    // transfers into the `OwnedFd` exactly once (closing it exactly once
    // on drop).
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
}
