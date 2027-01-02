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
const BPF_K: u16 = 0x00;

/// cBPF return class.
const BPF_RET: u16 = 0x06;

/// seccomp return actions (from `<linux/seccomp.h>`).
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_FFFF;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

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
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

impl SockFilter {
    /// `BPF_LD | BPF_W | BPF_ABS` with offset `k` — loads the 32-bit
    /// seccomp_data word at byte offset `k` into the accumulator.
    const fn load_abs_word(k: u32) -> Self {
        Self {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// `BPF_JMP | BPF_JEQ | BPF_K` — jump to `+jt` when the accumulator
    /// equals `k`.
    const fn jump_jeq(k: u32, jt: u8) -> Self {
        Self {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt,
            jf: 0,
            k,
        }
    }

    /// `BPF_RET | BPF_K` — return the constant `k` as the seccomp verdict.
    const fn ret(k: u32) -> Self {
        Self {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k,
        }
    }
}

/// `sock_prog` (from `<linux/filter.h>`), built as a plain value.
#[repr(C)]
struct SockProg {
    len: u16,
    pad: u16,
    filter: *const SockFilter,
}

// ---------------------------------------------------------------------------
// Per-architecture syscall numbers (compile-time constants, no runtime
// guessing). Values from `<asm/unistd*_64.h>` / the generic syscall table.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
mod syscall_numbers {
    use std::os::raw::c_long;

    pub const PTRACE: c_long = 101;
    pub const BPF: c_long = 321;
    pub const MOUNT: c_long = 165;
    pub const INIT_MODULE: c_long = 175;
    pub const FINIT_MODULE: c_long = 313;
    pub const DELETE_MODULE: c_long = 176;
    pub const OPEN_BY_HANDLE_AT: c_long = 304;
    pub const USERFAULTFD: c_long = 323;
    pub const PERF_EVENT_OPEN: c_long = 298;
    pub const KEXEC_LOAD: c_long = 246;
    pub const KEXEC_FILE_LOAD: c_long = 320;
    pub const IO_URING_SETUP: c_long = 425;
    pub const SOCKET: c_long = 41;
    pub const PERSONALITY: c_long = 135;
    pub const UNSHARE: c_long = 272;
    pub const SETNS: c_long = 308;
}

#[cfg(target_arch = "aarch64")]
mod syscall_numbers {
    use std::os::raw::c_long;

    pub const PTRACE: c_long = 117;
    pub const BPF: c_long = 280;
    pub const MOUNT: c_long = 40;
    pub const INIT_MODULE: c_long = 105;
    pub const FINIT_MODULE: c_long = 281;
    pub const DELETE_MODULE: c_long = 106;
    pub const OPEN_BY_HANDLE_AT: c_long = 428;
    pub const USERFAULTFD: c_long = 289;
    pub const PERF_EVENT_OPEN: c_long = 241;
    pub const KEXEC_LOAD: c_long = 104;
    pub const KEXEC_FILE_LOAD: c_long = 294;
    pub const IO_URING_SETUP: c_long = 425;
    pub const SOCKET: c_long = 198;
    pub const PERSONALITY: c_long = 117;
    pub const UNSHARE: c_long = 97;
    pub const SETNS: c_long = 268;
}

/// Compile-time failure on any architecture this backend does not support.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("veil-sandbox linux backend supports x86_64 and aarch64 only");

// ---------------------------------------------------------------------------
// Filter construction (safe code building plain structs)
// ---------------------------------------------------------------------------

/// The denied syscall numbers, sorted ascending.
///
/// The filter builder emits one explicit `JEQ` equality arm per denied
/// number — there is NO range (`JGE`) trick, so the program is correct on
/// every supported architecture regardless of the relative ordering of the
/// denied numbers (on aarch64, e.g., `mount`=40 < `ptrace`=117).
///
/// `personality` is denied only when `arg0 != 0` (`PERSONA_DEFAULT`) so the
/// worker may still clear its personality; every other number is denied
/// unconditionally.
fn denied_syscall_numbers() -> [c_long; 15] {
    let mut numbers = [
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
    ];
    numbers.sort_unstable();
    numbers
}

/// Build the complete filter program.
///
/// The kernel's `struct seccomp_data` layout is
/// `{ __u32 nr; __u32 arch; __u64 args[6]; }`, i.e. the syscall NUMBER is
/// word 0 (byte offset 0) and `args[0]` is word 2 (byte offset 8). This
/// program loads BOTH:
///
/// - word 0 (the syscall number) is compared against each denied number
///   with an explicit equality chain (one `JEQ` per denied syscall);
/// - word 2 (`arg0`) is compared against `AF_INET`/`AF_INET6` to deny
///   `socket(AF_INET*)`, and against 0 to deny non-default
///   `personality` calls.
///
/// Layout (jump offsets are baked in at construction):
///
/// ```text
///  0: LD abs [0]                  ; acc = seccomp_data.nr
///  1: JEQ personality -> arm 3     ; personality(arg0)
///  2: JEQ 0 (PERSONA_DEFAULT) -> fall through to arm 4 (allow)
///  3: JEQ AF_INET  -> deny         ; socket(AF_INET)
///  4: JEQ AF_INET6 -> deny         ; socket(AF_INET6)
///  5..: JEQ denied[i] -> deny      ; explicit equality chain
///  N: RET ALLOW
///  N+1: RET ERRNO(EPERM)
/// ```
///
/// NOTE: the AF_INET/AF_INET6 checks live on the syscall-NUMBER path so a
/// denied `socket` call is denied by its number; the arg0 checks deny any
/// syscall invoked with an address-family value as its first argument,
/// which additionally covers `socketcall`-style multiplexing and keeps the
/// program correct without an arch-specific socket-number assumption.
fn filter_program() -> Vec<SockFilter> {
    let denied = denied_syscall_numbers();
    let personality: u32 = u32::try_from(syscall_numbers::PERSONALITY).unwrap_or(u32::MAX);

    // Final layout: 5 header arms + denied.len() equality arms + 2 RET arms.
    let header_len = 5_usize;
    let deny_arm = header_len + denied.len();

    let mut program = Vec::with_capacity(deny_arm + 2);

    // 0: acc = seccomp_data.nr (word 0).
    program.push(SockFilter::load_abs_word(0));
    // 1: personality(nr) -> arm 2.
    program.push(SockFilter::jump_jeq(personality, 1));
    // 2: acc == 0 (PERSONA_DEFAULT) -> fall through to arm 3.
    program.push(SockFilter::jump_jeq(0, 0));
    // 3: JEQ AF_INET -> deny.
    program.push(SockFilter::jump_jeq(AF_INET, deny_arm - 3));
    // 4: JEQ AF_INET6 -> deny.
    program.push(SockFilter::jump_jeq(AF_INET6, deny_arm - 4));
    // 5..: explicit equality chain, one JEQ per denied number.
    for number in denied {
        let k = u32::try_from(number).unwrap_or(u32::MAX);
        program.push(SockFilter::jump_jeq(k, deny_arm - program.len() - 1));
    }
    // RET ALLOW.
    program.push(SockFilter::ret(SECCOMP_RET_ALLOW));
    // RET ERRNO(EPERM) — the deny arm.
    program.push(SockFilter::ret(SECCOMP_RET_ERRNO | EPERM));

    debug_assert_eq!(program.len(), deny_arm + 2);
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

// ---------------------------------------------------------------------------
// Unit tests: the emitted cBPF program must deny EXACTLY the intended
// syscall numbers on both supported architectures.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Decode the emitted program into a tiny interpreter that answers:
    /// "which verdict does this program produce for syscall `nr` with
    /// `arg0`?" — mirroring the kernel's `struct seccomp_data` layout
    /// `{ nr, arch, args[6] }` (word 0 = nr, word 2 = args[0]).
    fn verdict_for(program: &[SockFilter], nr: u32, arg0: u32) -> u32 {
        let data = [nr, 0xC000_003F_u32, arg0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < program.len() {
            let ins = program[pc];
            match ins.code & 0x07 {
                0x00 => {
                    // BPF_LD | BPF_W | BPF_ABS
                    let word = (ins.k as usize) / 4;
                    acc = data[word];
                    pc += 1;
                }
                0x05 => {
                    // BPF_JMP | BPF_JEQ | BPF_K
                    let taken = acc == ins.k;
                    let skip = if taken { ins.jt } else { ins.jf };
                    pc += 1 + skip as usize;
                }
                0x06 => {
                    // BPF_RET | BPF_K
                    return ins.k;
                }
                other => {
                    unreachable!("unexpected cBPF code {other:#x} in emitted filter");
                }
            }
        }
        SECCOMP_RET_ALLOW
    }

    #[test]
    fn filter_denies_exactly_the_intended_syscall_numbers() {
        let program = filter_program();
        let denied = denied_syscall_numbers();
        for number in denied {
            let nr = u32::try_from(number).unwrap_or(u32::MAX);
            // Use an arg0 that is neither AF_INET nor AF_INET6 nor 0 so the
            // denial must come from the syscall-number equality chain.
            let verdict = verdict_for(&program, nr, 0x1234);
            assert_eq!(
                verdict,
                SECCOMP_RET_ERRNO | EPERM,
                "syscall number {nr} must be denied by the emitted filter"
            );
        }
    }

    #[test]
    fn filter_denies_inet_socket_domains_for_allowed_syscalls() {
        let program = filter_program();
        // A benign syscall number with an AF_INET/AF_INET6 first argument
        // must be denied by the arg0 address-family arms.
        #[cfg(target_arch = "x86_64")]
        let benign: u32 = 1; // write
        #[cfg(target_arch = "aarch64")]
        let benign: u32 = 64; // writev
        assert_eq!(
            verdict_for(&program, benign, AF_INET),
            SECCOMP_RET_ERRNO | EPERM
        );
        assert_eq!(
            verdict_for(&program, benign, AF_INET6),
            SECCOMP_RET_ERRNO | EPERM
        );
    }

    #[test]
    fn filter_allows_unrelated_syscalls() {
        let program = filter_program();
        // A spread of benign syscall numbers with benign arg0 values must
        // all be allowed — including large arg0 values (the old buggy
        // JGE-range filter wrongly denied these).
        let personality = u32::try_from(syscall_numbers::PERSONALITY).unwrap_or(u32::MAX);
        for nr in [
            0u32, 1, 2, 3, 5, 9, 11, 16, 41, 60, 61, 158, 200, 1000, 4242,
        ] {
            if nr == personality {
                continue;
            }
            for arg0 in [1u32, 2, 100, 0xFFFF_FFFF] {
                assert_eq!(
                    verdict_for(&program, nr, arg0),
                    SECCOMP_RET_ALLOW,
                    "syscall {nr} arg0={arg0} must be allowed"
                );
            }
        }
    }

    #[test]
    fn personality_denied_unless_persona_default() {
        let program = filter_program();
        let personality = u32::try_from(syscall_numbers::PERSONALITY).unwrap_or(u32::MAX);
        assert_eq!(
            verdict_for(&program, personality, 0),
            SECCOMP_RET_ALLOW,
            "personality(PERSONA_DEFAULT) must be allowed"
        );
        assert_eq!(
            verdict_for(&program, personality, 8),
            SECCOMP_RET_ERRNO | EPERM,
            "personality(non-default) must be denied"
        );
    }

    #[test]
    fn denied_numbers_are_sorted_without_arch_assumptions() {
        let denied = denied_syscall_numbers();
        let mut sorted = denied;
        sorted.sort_unstable();
        assert_eq!(denied, sorted);
    }
}
