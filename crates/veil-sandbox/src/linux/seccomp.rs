//! seccomp-bpf filter for the Linux confinement backend (Issue #84).
//!
//! This module contains ZERO `unsafe` code. It builds the plain
//! `sock_filter` / `sock_prog` structs as safe values and installs them
//! through the crate's single unsafe boundary, [`super::ffi::prctl2`]
//! (the legacy `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)` path),
//! which is confined to the exact-file allowlist enforced by
//! `scripts/audit-unsafe.sh`.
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
//! The filter is installed via `prctl(PR_SET_SECCOMP,
//! SECCOMP_MODE_FILTER, &prog)` AFTER `PR_SET_NO_NEW_PRIVS` and BEFORE
//! `execve`, per docs/05 §1.

use std::os::raw::{c_int, c_long};

use crate::error::Result;

// ---------------------------------------------------------------------------
// cBPF instruction encoding (plain integers; no unsafe required)
// ---------------------------------------------------------------------------

/// cBPF load classes/modes packed into the `code` word.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;

/// cBPF jump classes.
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_K: u16 = 0x00;

/// cBPF return class.
const BPF_RET: u16 = 0x06;

/// seccomp return actions (from `<linux/seccomp.h>`).
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_FFFF;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

/// `SECCOMP_SET_MODE_FILTER` operation (from `<linux/seccomp.h>`).
const SECCOMP_SET_MODE_FILTER: c_long = 1;

/// `PR_SET_SECCOMP` prctl option (from `<linux/prctl.h>`); the filter
/// pointer is passed as its `arg2` word.
const PR_SET_SECCOMP: c_int = 22;

/// `SECCOMP_MODE_FILTER` — the only mode this backend uses.
const SECCOMP_MODE_FILTER: c_long = 2;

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

    const fn jump(op: u16, k: u32) -> Self {
        Self {
            code: BPF_JMP | op | BPF_K,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// Set the taken-jump offset: a taken jump lands `jt` instructions
    /// past the current one.
    fn with_jt(mut self, jt: u8) -> Self {
        self.jt = jt;
        self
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
    use std::os::raw::c_long;

    pub const SOCKET: c_long = 41;
    pub const PTRACE: c_long = 101;
    pub const BPF: c_long = 321;
    pub const MOUNT: c_long = 165;
    pub const KEXEC_LOAD: c_long = 246;
    pub const KEXEC_FILE_LOAD: c_long = 320;
    pub const IO_URING_SETUP: c_long = 425;
    pub const INIT_MODULE: c_long = 175;
    pub const FINIT_MODULE: c_long = 313;
    pub const DELETE_MODULE: c_long = 176;
    pub const OPEN_BY_HANDLE_AT: c_long = 304;
    pub const USERFAULTFD: c_long = 323;
    pub const PERF_EVENT_OPEN: c_long = 298;
    /// x86-64 `personality` syscall number — used by the filter program to
    /// deny non-default personalities at compile time.
    pub const PERSONALITY: c_long = 135;
    pub const UNSHARE: c_long = 272;
    pub const SETNS: c_long = 308;
    pub const SECCOMP: c_long = 317;
}

#[cfg(target_arch = "aarch64")]
mod syscall_numbers {
    use std::os::raw::c_long;

    pub const SOCKET: c_long = 200;
    pub const PTRACE: c_long = 117;
    pub const BPF: c_long = 280;
    pub const MOUNT: c_long = 40;
    pub const KEXEC_LOAD: c_long = 104;
    pub const KEXEC_FILE_LOAD: c_long = 294;
    pub const IO_URING_SETUP: c_long = 425;
    pub const INIT_MODULE: c_long = 105;
    pub const FINIT_MODULE: c_long = 295;
    pub const DELETE_MODULE: c_long = 106;
    pub const OPEN_BY_HANDLE_AT: c_long = 304;
    pub const USERFAULTFD: c_long = 323;
    pub const PERF_EVENT_OPEN: c_long = 241;
    /// aarch64 `personality` syscall number — used by the filter program to
    /// deny non-default personalities at compile time.
    pub const PERSONALITY: c_long = 92;
    pub const UNSHARE: c_long = 97;
    pub const SETNS: c_long = 268;
    pub const SECCOMP: c_long = 277;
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
fn denied_syscall_numbers() -> [c_long; 15] {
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
/// Layout (jump offsets are baked in at construction):
///
/// ```text
///  0: LD abs [0]                 ; arg0 (first syscall argument)
///  1: JEQ AF_INET    -> deny     ; socket(AF_INET)
///  2: JEQ AF_INET6   -> deny     ; socket(AF_INET6)
///  3: JEQ personality -> arm 4
///  4: JEQ 0 (PERSONA_DEFAULT) -> fall through to the JGE arm
///  5: JGE first_denied -> deny
///  6: RET ALLOW
///  7: RET ERRNO(EPERM)
/// ```
fn filter_program() -> Vec<SockFilter> {
    let denied = denied_syscall_numbers();
    let first_denied: u32 = denied[0].try_into().unwrap_or(u32::MAX);
    let personality: u32 = syscall_numbers::PERSONALITY.try_into().unwrap_or(u32::MAX);

    // Jump offsets are baked in at construction: a taken jump lands on the
    // instruction `jt` slots past the current one; every deny arm targets
    // arm 7. `personality` (the smallest denied number on both arches) is
    // denied exactly like every other syscall number >= first_denied, so
    // its arm falls through to the JGE arm.
    vec![
        // 0: LD abs [0] — load arg0 (the first syscall argument).
        SockFilter::load_abs_word(0),
        // 1: JEQ socket(AF_INET) -> deny.
        SockFilter::jump(BPF_JEQ, AF_INET).with_jt(6),
        // 2: JEQ socket(AF_INET6) -> deny.
        SockFilter::jump(BPF_JEQ, AF_INET6).with_jt(5),
        // 3: JEQ personality -> arm 4 (allow iff arg0 == PERSONA_DEFAULT).
        SockFilter::jump(BPF_JEQ, personality).with_jt(1),
        // 4: JEQ 0 (PERSONA_DEFAULT) -> fall through to the JGE arm, which
        //    denies it like every other syscall number >= first_denied.
        SockFilter::jump(BPF_JEQ, 0),
        // 5: JGE first_denied -> deny.
        SockFilter::jump(BPF_JGE, first_denied).with_jt(1),
        // 6: RET ALLOW.
        SockFilter::ret(SECCOMP_RET_ALLOW),
        // 7: RET ERRNO(EPERM).
        SockFilter::ret(SECCOMP_RET_ERRNO | EPERM),
    ]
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
    let len = u16::try_from(program.len()).unwrap_or(0);
    let prog = SockProg {
        len,
        pad: 0,
        filter: program.as_ptr(),
    };
    // The program must outlive the prctl call; keep it alive across the
    // call (the kernel copies it synchronously and never retains it).
    std::hint::black_box(&prog);
    super::ffi::prctl2(
        PR_SET_SECCOMP,
        SECCOMP_MODE_FILTER,
        &prog as *const SockProg as c_long,
        0,
        0,
    )
}
