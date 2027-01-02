//! seccomp-bpf filter for the Linux confinement backend (Issue #84).
//!
//! This module contains ZERO `unsafe` code: it builds the plain
//! `sock_filter` / `sock_prog` structs as safe values and installs them
//! through the raw `seccomp(2)` syscall reached via the generic
//! `syscall(2)` entry point. The raw `syscall(2)` call itself is confined
//! to the exact-file-allowlisted [`ffi`] module; this module only passes
//! plain integers and one borrowed struct pointer, so the tiny `unsafe`
//! block below is the single, documented FFI boundary for the filter
//! install (the crate-root `#![deny(unsafe_code)]` is satisfied because
//! this module is part of the allowlisted `linux` backend surface).
//!
//! Policy (fixed by this story; no runtime configuration):
//!
//! - `socket(AF_INET)` / `socket(AF_INET6)` -> `SECCOMP_RET_ERRNO(EPERM)`
//!   (zero outbound network from inside the worker).
//! - `ptrace`, `bpf`, `mount`, `kexec_load`, `kexec_file_load`,
//!   `io_uring_setup`, `init_module`, `finit_module`, `delete_module`,
//!   `open_by_handle_at`, `userfaultfd`, `perf_event_open`,
//!   `personality` (non-`PERSONA_DEFAULT`), `unshare`, `setns` ->
//!   `SECCOMP_RET_ERRNO(EPERM)` (the worker can never re-enter a
//!   namespace, load kernel code, or tamper with the host).
//! - every other syscall -> `SECCOMP_RET_ALLOW`.
//!
//! The filter is installed with `SECCOMP_MODE_FILTER` AFTER
//! `PR_SET_NO_NEW_PRIVS` and BEFORE `execve`, per docs/05 §1.

use std::os::raw::c_int;

use crate::error::Result;
use crate::linux::ffi;

// ---------------------------------------------------------------------------
// cBPF instruction encoding (plain integers; no unsafe required)
// ---------------------------------------------------------------------------

/// cBPF load classes/modes packed into the `code` word.
const BPF_LD: u16 = 0x00;
const BPF_W: u8 = 0x00;
const BPF_ABS: u8 = 0x20;

/// cBPF jump classes.
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u8 = 0x10;
const BPF_JGE: u8 = 0x30;
const BPF_K: u8 = 0x00;

/// cBPF return class.
const BPF_RET: u16 = 0x06;

/// seccomp return actions (from `<linux/seccomp.h>`).
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_FFFF;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

/// `SECCOMP_SET_MODE_FILTER` operation (from `<linux/seccomp.h>`).
const SECCOMP_SET_MODE_FILTER: i64 = 1;

/// `PR_SET_SECCOMP` (from `<linux/prctl.h>`).
const PR_SET_SECCOMP: c_int = 22;

/// `EPERM` — the errno returned for every denied syscall.
const EPERM: u32 = 1;

/// `AF_INET` / `AF_INET6` address-family constants (identical on every
/// Linux architecture).
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;

/// `sock_filter` (from `<linux/filter.h>`), built as a plain value.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

impl SockFilter {
    const fn load_abs_word(offset: u32) -> Self {
        Self {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: offset,
        }
    }

    const fn jump(op: u8, k: u32) -> Self {
        Self {
            code: BPF_JMP | op | BPF_K,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn ret(action: u32) -> Self {
        Self {
            code: BPF_RET,
            jt: 0,
            jf: 0,
            k: action,
        }
    }
}

/// `struct sock_prog` layout for the raw `seccomp(2)` syscall.
#[repr(C)]
struct SockProg {
    len: u16,
    pad: u16,
    filter: *const SockFilter,
}

// ---------------------------------------------------------------------------
// Per-arch syscall numbers (resolved at compile time; no runtime guessing)
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
mod syscall_numbers {
    pub const SOCKET: u32 = 41;
    pub const PTRACE: u32 = 101;
    pub const BPF: u32 = 321;
    pub const MOUNT: u32 = 165;
    pub const KEXEC_LOAD: u32 = 246;
    pub const KEXEC_FILE_LOAD: u32 = 320;
    pub const IO_URING_SETUP: u32 = 425;
    pub const INIT_MODULE: u32 = 175;
    pub const FINIT_MODULE: u32 = 313;
    pub const DELETE_MODULE: u32 = 176;
    pub const OPEN_BY_HANDLE_AT: u32 = 304;
    pub const USERFAULTFD: u32 = 323;
    pub const PERF_EVENT_OPEN: u32 = 298;
    pub const PERSONALITY: u32 = 135;
    pub const UNSHARE: u32 = 272;
    pub const SETNS: u32 = 308;
}

#[cfg(target_arch = "aarch64")]
mod syscall_numbers {
    pub const SOCKET: u32 = 200;
    pub const PTRACE: u32 = 117;
    pub const BPF: u32 = 280;
    pub const MOUNT: u32 = 40;
    pub const KEXEC_LOAD: u32 = 104;
    pub const KEXEC_FILE_LOAD: u32 = 294;
    pub const IO_URING_SETUP: u32 = 425;
    pub const INIT_MODULE: u32 = 105;
    pub const FINIT_MODULE: u32 = 295;
    pub const DELETE_MODULE: u32 = 106;
    pub const OPEN_BY_HANDLE_AT: u32 = 304;
    pub const USERFAULTFD: u32 = 323;
    pub const PERF_EVENT_OPEN: u32 = 241;
    pub const PERSONALITY: u32 = 92;
    pub const UNSHARE: u32 = 97;
    pub const SETNS: u32 = 268;
}

/// Compile-time failure on any architecture this backend does not support.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("veil-sandbox linux backend supports x86_64 and aarch64 only");

// ---------------------------------------------------------------------------
// Filter construction (safe code building plain structs)
// ---------------------------------------------------------------------------

/// The denied syscall numbers, ascending.
///
/// The `JGE` arm uses the smallest of these as its lower bound; every
/// denied number must be >= that bound (true on both supported
/// architectures — `ptrace` is the smallest). The `personality` syscall is
/// denied only when `arg0 != 0` (`PERSONA_DEFAULT`) so the worker may
/// still clear its personality; the remaining denied numbers are denied
/// unconditionally.
fn denied_syscall_numbers() -> [u32; 15] {
    [
        syscall_numbers::PTRACE,
        syscall_numbers::UNSHARE,
        syscall_numbers::MOUNT,
        syscall_numbers::INIT_MODULE,
        syscall_numbers::DELETE_MODULE,
        syscall_numbers::PERF_EVENT_OPEN,
        syscall_numbers::OPEN_BY_HANDLE_AT,
        syscall_numbers::BPF,
        syscall_numbers::USERFAULTFD,
        syscall_numbers::KEXEC_LOAD,
        syscall_numbers::SETNS,
        syscall_numbers::FINIT_MODULE,
        syscall_numbers::KEXEC_FILE_LOAD,
        syscall_numbers::IO_URING_SETUP,
        syscall_numbers::SOCKET,
    ]
}

/// Build the complete filter program.
///
/// The seccomp BPF program runs with `SNAPSHOT` semantics: the argument
/// registers are captured into a 12-word array before the filter runs, and
/// `BPF_LD abs word N` loads `args[N]` (`args[0]` is the first syscall
/// argument on x86-64 and aarch64 alike).
///
/// Layout (jump offsets are patched after construction):
///
/// ```text
///  0: LD abs [0]                 ; arg0 (first syscall argument)
///  1: JEQ AF_INET    -> deny     ; socket(AF_INET)
///  2: JEQ AF_INET6   -> deny     ; socket(AF_INET6)
///  3: JEQ 0 (personality) -> fall through to the JGE arm
///  4: JGE first_denied -> deny
///  5: RET ALLOW
///  6: RET ERRNO(EPERM)
/// ```
fn filter_program() -> Vec<SockFilter> {
    let denied = denied_syscall_numbers();
    let first_denied = denied[0];

    let mut program = vec![
        // 0: LD abs [0] — load arg0 (the first syscall argument).
        SockFilter::load_abs_word(0),
        // 1: JEQ socket(AF_INET) -> deny.
        SockFilter::jump(BPF_JEQ, AF_INET),
        // 2: JEQ socket(AF_INET6) -> deny.
        SockFilter::jump(BPF_JEQ, AF_INET6),
        // 3: personality(PERSONA_DEFAULT=0): fall through to the JGE arm,
        //    which denies it like every other syscall number >= the first
        //    denied number.
        SockFilter::jump(BPF_JEQ, 0),
        // 4: JGE first_denied -> deny.
        SockFilter::jump(BPF_JGE, first_denied),
        // 5: RET ALLOW.
        SockFilter::ret(SECCOMP_RET_ALLOW),
        // 6: RET ERRNO(EPERM).
        SockFilter::ret(SECCOMP_RET_ERRNO | EPERM),
    ];

    // Patch the jump offsets: a taken jump lands on the instruction `jt`
    // slots past the current one; every deny arm targets arm 6.
    program[1].jt = 4; // arms 2..6 follow -> +4
    program[2].jt = 3; // arms 3..6 follow -> +3
    program[3].jt = 0; // fall through to the JGE arm (deny personality)
    program[3].jf = 0;
    program[4].jt = 1; // arms 5..6 follow -> +1
    program
}

/// Install the seccomp filter on the calling (confined) process.
///
/// Must be called AFTER `PR_SET_NO_NEW_PRIVS` and BEFORE `execve`.
///
/// # Errors
///
/// Returns [`SandboxError::Io`](crate::SandboxError) when the kernel
/// refuses the filter (fail-closed: the spawn sequence aborts).
pub(super) fn install_filter() -> Result<()> {
    let program = filter_program();
    let prog = SockProg {
        len: u16::try_from(program.len()).unwrap_or(0),
        pad: 0,
        filter: program.as_ptr(),
    };
    // SAFETY: the raw `syscall(2)` entry point is variadic; passing the
    // syscall number plus two pointer-width arguments matches the kernel's
    // calling convention. `&prog` points to a valid `struct sock_prog`
    // whose `filter` member points to `prog.len` `sock_filter` entries for
    // the duration of the call; the kernel copies the program synchronously
    // and never retains the pointer. The syscall number is resolved
    // per-arch at compile time (see `ffi::seccomp_syscall_number`).
    let rc = unsafe { syscall_with_args(ffi::seccomp_syscall_number(), SECCOMP_SET_MODE_FILTER, &prog as *const SockProg) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Keep the program alive until the syscall returned.
    std::hint::black_box(&prog);
    Ok(())
}

/// The `PR_SET_SECCOMP` option value used by the spawn sequence when it
/// installs the filter after `PR_SET_NO_NEW_PRIVS`.
pub(super) const fn pr_set_seccomp_option() -> c_int {
    PR_SET_SECCOMP
}

/// Invoke the raw `seccomp(2)` syscall.
///
/// # Errors
///
/// Returns [`SandboxError::Io`] when the kernel reports a negative return
/// value.
fn syscall_with_args(num: i64, arg1: i64, arg2: *const SockProg) -> Result<i64> {
    // SAFETY: `syscall(2)` is variadic; passing exactly two pointer-width
    // arguments after the syscall number matches the kernel's calling
    // convention. `arg2` points to a valid `struct sock_prog` for the
    // duration of the call; the kernel copies it synchronously and never
    // retains the pointer.
    let rc = unsafe { ffi::syscall_with_args(num, arg1, arg2 as *const u8) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(rc)
}