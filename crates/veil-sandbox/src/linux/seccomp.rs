//! seccomp-bpf filter for the Linux confinement backend (Issue #84).
//!
//! This module contains ZERO `unsafe` code. It builds a `Vec<libc::sock_filter>`
//! cBPF program as plain safe data and installs it through the crate's single
//! Linux unsafe boundary, [`super::ffi::install_seccomp_bpf`], which is
//! confined strictly to the exact-file allowlist enforced by
//! `scripts/audit-unsafe.sh`.
//!
//! Policy (fixed by `docs/architecture/05-os-sandboxing-ci-and-supply-chain.md` §2.1):
//!
//! 1. **Architecture check:** verify `seccomp_data.arch == EXPECTED_AUDIT_ARCH`
//!    (`AUDIT_ARCH_X86_64` or `AUDIT_ARCH_AARCH64`); kill process on mismatch
//!    (blocks 32-bit compat `int 0x80` syscall-table bypass). On `x86_64`,
//!    also kill x32 ABI syscalls (`nr >= 0x4000_0000`).
//! 2. **Unconditionally denied syscalls (`SECCOMP_RET_ERRNO(EPERM)`):**
//!    `ptrace`, `bpf`, `mount`, `umount2`, `pivot_root`, `kexec_load`,
//!    `kexec_file_load`, `io_uring_setup`, `init_module`, `finit_module`,
//!    `delete_module`, `open_by_handle_at`, `userfaultfd`, `perf_event_open`,
//!    `unshare`, `setns`, `swapon`, `swapoff`, `reboot`.
//! 3. **Outbound IP socket denial (`SECCOMP_RET_ERRNO(EPERM)`):**
//!    `socket(AF_INET, ...)` and `socket(AF_INET6, ...)` are denied while
//!    non-IP domains (e.g. `AF_UNIX`) remain allowed. Any call whose `args[0]`
//!    has non-zero upper 32 bits is denied fail-closed (the kernel truncates
//!    `args[0]` to a 32-bit `int` family, so `(1 << 32) | AF_INET` is an
//!    attack, not an allow).
//! 4. **Personality hardening (`SECCOMP_RET_ERRNO(EPERM)`):**
//!    `personality(persona)` is denied unless `persona == 0` (`PER_LINUX`) or
//!    `persona == 0xFFFF_FFFF` (read-only query).
//! 5. **Default verdict:** `SECCOMP_RET_ALLOW`.
//!
//! The filter is installed AFTER `PR_SET_NO_NEW_PRIVS` and BEFORE `execve`.

use crate::error::Result;

// ---------------------------------------------------------------------------
// Linux cBPF / seccomp ABI constants (verified against <linux/seccomp.h>,
// <linux/filter.h>, and <linux/audit.h>).
// ---------------------------------------------------------------------------

/// `BPF_LD | BPF_W | BPF_ABS`: load 32-bit word from `struct seccomp_data`.
const BPF_LD_W_ABS: u16 = 0x20;
/// `BPF_JMP | BPF_JEQ | BPF_K`: jump if accumulator == k.
const BPF_JMP_JEQ_K: u16 = 0x15;
/// `BPF_JMP | BPF_JGE | BPF_K`: jump if accumulator >= k (unsigned).
const BPF_JMP_JGE_K: u16 = 0x35;
/// `BPF_RET | BPF_K`: return constant verdict k.
const BPF_RET_K: u16 = 0x06;

/// Byte offsets inside `struct seccomp_data`:
/// `{ int nr; __u32 arch; __u64 instruction_pointer; __u64 args[6]; }`.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
/// Little-endian low 32 bits of `args[0]`.
#[cfg(target_endian = "little")]
const OFFSET_ARG0_LO: u32 = 16;
/// Little-endian high 32 bits of `args[0]`.
#[cfg(target_endian = "little")]
const OFFSET_ARG0_HI: u32 = 20;

#[cfg(not(target_endian = "little"))]
compile_error!("veil-sandbox Linux seccomp backend requires a little-endian target");

/// `SECCOMP_RET_KILL_PROCESS` — immediately terminate process on ABI/arch mismatch.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// `SECCOMP_RET_ERRNO` action bits.
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_ALLOW` — permit syscall.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
/// `SECCOMP_RET_ERRNO | EPERM` — deny syscall with `EPERM`.
pub const SECCOMP_DENY_EPERM: u32 = SECCOMP_RET_ERRNO | (libc::EPERM as u32);

/// `AUDIT_ARCH_X86_64 = EM_X86_64 (62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.
#[cfg(target_arch = "x86_64")]
pub const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E;

/// `AUDIT_ARCH_AARCH64 = EM_AARCH64 (183) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE`.
#[cfg(target_arch = "aarch64")]
pub const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7;

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("veil-sandbox Linux backend supports x86_64 and aarch64 only");

/// On x86_64, x32 ABI syscalls set bit 30 in `seccomp_data.nr`.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const AF_INET: u32 = libc::AF_INET as u32;
const AF_INET6: u32 = libc::AF_INET6 as u32;

const fn bpf_stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Unconditionally denied syscall numbers for the target architecture,
/// sourced directly from `libc::SYS_*` (kernel-header verified).
#[must_use]
pub fn unconditionally_denied_syscalls() -> Vec<u32> {
    let raw: &[libc::c_long] = &[
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_io_uring_setup,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_open_by_handle_at,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_reboot,
    ];
    let mut numbers: Vec<u32> = raw
        .iter()
        .filter_map(|&nr| u32::try_from(nr).ok())
        .collect();
    numbers.sort_unstable();
    numbers.dedup();
    numbers
}

/// Build the complete cBPF seccomp filter program.
///
/// The program layout is constructed cleanly with explicit label-offset
/// arithmetic (no hand-guessed magic jump distances):
///
/// 1. Check `seccomp_data.arch == EXPECTED_AUDIT_ARCH`, else `KILL_PROCESS`.
/// 2. Load `seccomp_data.nr`; on `x86_64`, reject `nr >= X32_SYSCALL_BIT`
///    with `KILL_PROCESS`.
/// 3. For each unconditionally denied syscall `nr`, jump to `DENY_EPERM`.
/// 4. If `nr == SYS_socket`, branch to the socket-domain check block:
///    deny when `arg0_hi != 0` (fail closed) or
///    `arg0_lo == AF_INET || arg0_lo == AF_INET6`, otherwise `ALLOW`.
/// 5. If `nr == SYS_personality`, branch to the personality check block:
///    allow when `arg0_hi == 0 && (arg0_lo == 0 || arg0_lo == 0xFFFF_FFFF)`,
///    otherwise `DENY_EPERM`.
/// 6. Terminal verdicts: `ALLOW`, `DENY_EPERM`, `KILL_PROCESS`.
#[must_use]
pub fn build_filter_program() -> Vec<libc::sock_filter> {
    let denied = unconditionally_denied_syscalls();
    let sys_socket = u32::try_from(libc::SYS_socket).unwrap_or(u32::MAX);
    let sys_personality = u32::try_from(libc::SYS_personality).unwrap_or(u32::MAX);

    // Block lengths (fixed and verified with debug_assert!):
    // - Preamble:
    //     [0] LD arch
    //     [1] JEQ EXPECTED_AUDIT_ARCH -> +1 (continue) / +0 (kill)
    //     [2] RET KILL_PROCESS
    //     [3] LD nr
    //   On x86_64:
    //     [4] JGE X32_SYSCALL_BIT -> +0 (kill) / +1 (continue)
    //     [5] RET KILL_PROCESS
    // - Unconditional deny chain: `denied.len()` instructions
    // - Dispatch to conditional blocks:
    //     JEQ SYS_socket      -> socket_block
    //     JEQ SYS_personality -> personality_block
    //     RET ALLOW
    // - socket_block (6 instructions):
    //     [0] LD arg0_hi
    //     [1] JEQ 0 -> +0 (check lo) / deny_idx (fail closed: the kernel
    //         truncates args[0] to a 32-bit int family, so non-zero upper
    //         32 bits with a lo==AF_INET/AF_INET6 shape is an attack)
    //     [2] LD arg0_lo
    //     [3] JEQ AF_INET  -> deny_idx
    //     [4] JEQ AF_INET6 -> deny_idx
    //     [5] RET ALLOW
    // - personality_block (6 instructions):
    //     [0] LD arg0_hi
    //     [1] JEQ 0 -> +0 (check lo) / deny_idx
    //     [2] LD arg0_lo
    //     [3] JEQ 0          -> allow_idx
    //     [4] JEQ 0xFFFF_FFFF -> allow_idx
    //     [5] RET DENY_EPERM
    // - Terminal verdicts (2 instructions):
    //     [allow_idx] RET ALLOW
    //     [deny_idx]  RET DENY_EPERM

    #[cfg(target_arch = "x86_64")]
    let preamble_len: usize = 6;
    #[cfg(target_arch = "aarch64")]
    let preamble_len: usize = 4;

    let deny_chain_start = preamble_len;
    let dispatch_start = deny_chain_start + denied.len();
    let socket_block_start = dispatch_start + 3;
    let personality_block_start = socket_block_start + 6;
    let allow_idx = personality_block_start + 6;
    let deny_idx = allow_idx + 1;
    let total_len = deny_idx + 1;

    // Helper: compute relative forward jump offset from `from_idx` to `to_idx`.
    let rel = |from_idx: usize, to_idx: usize| -> u8 {
        let delta = to_idx.saturating_sub(from_idx + 1);
        u8::try_from(delta).unwrap_or(u8::MAX)
    };

    let mut prog = Vec::with_capacity(total_len);

    // --- Preamble ---
    prog.push(bpf_stmt(BPF_LD_W_ABS, OFFSET_ARCH));
    prog.push(bpf_jump(BPF_JMP_JEQ_K, EXPECTED_AUDIT_ARCH, 1, 0));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    prog.push(bpf_stmt(BPF_LD_W_ABS, OFFSET_NR));
    #[cfg(target_arch = "x86_64")]
    {
        prog.push(bpf_jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1));
        prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_KILL_PROCESS));
    }
    debug_assert_eq!(prog.len(), deny_chain_start);

    // --- Unconditional deny chain ---
    for &nr in &denied {
        let here = prog.len();
        prog.push(bpf_jump(BPF_JMP_JEQ_K, nr, rel(here, deny_idx), 0));
    }
    debug_assert_eq!(prog.len(), dispatch_start);

    // --- Dispatch to conditional blocks ---
    let here = prog.len();
    prog.push(bpf_jump(
        BPF_JMP_JEQ_K,
        sys_socket,
        rel(here, socket_block_start),
        0,
    ));
    let here = prog.len();
    prog.push(bpf_jump(
        BPF_JMP_JEQ_K,
        sys_personality,
        rel(here, personality_block_start),
        0,
    ));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    debug_assert_eq!(prog.len(), socket_block_start);

    // --- socket_block (6 instructions) ---
    // Deny socket(AF_INET, ...) and socket(AF_INET6, ...); allow other domains.
    // Fail closed when the upper 32 bits of args[0] are non-zero: the kernel
    // truncates args[0] to a 32-bit int family, so a caller passing
    // (1 << 32) | AF_INET would otherwise bypass the deny.
    prog.push(bpf_stmt(BPF_LD_W_ABS, OFFSET_ARG0_HI));
    let here = prog.len();
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, rel(here, deny_idx)));
    prog.push(bpf_stmt(BPF_LD_W_ABS, OFFSET_ARG0_LO));
    let here = prog.len();
    prog.push(bpf_jump(BPF_JMP_JEQ_K, AF_INET, rel(here, deny_idx), 0));
    let here = prog.len();
    prog.push(bpf_jump(BPF_JMP_JEQ_K, AF_INET6, rel(here, deny_idx), 0));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    debug_assert_eq!(prog.len(), personality_block_start);

    // --- personality_block (6 instructions) ---
    // Allow personality(0) and personality(0xFFFF_FFFF); deny all other values.
    prog.push(bpf_stmt(BPF_LD_W_ABS, OFFSET_ARG0_HI));
    let here = prog.len();
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, 0, rel(here, deny_idx)));
    prog.push(bpf_stmt(BPF_LD_W_ABS, OFFSET_ARG0_LO));
    let here = prog.len();
    prog.push(bpf_jump(BPF_JMP_JEQ_K, 0, rel(here, allow_idx), 0));
    let here = prog.len();
    prog.push(bpf_jump(
        BPF_JMP_JEQ_K,
        0xFFFF_FFFF,
        rel(here, allow_idx),
        0,
    ));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_DENY_EPERM));
    debug_assert_eq!(prog.len(), allow_idx);

    // --- Terminal verdicts ---
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    prog.push(bpf_stmt(BPF_RET_K, SECCOMP_DENY_EPERM));
    debug_assert_eq!(prog.len(), total_len);

    prog
}

/// Install the seccomp-bpf filter on the calling process.
///
/// Must be called AFTER `PR_SET_NO_NEW_PRIVS` and BEFORE `execve`.
///
/// # Errors
///
/// Returns [`SandboxError::Io`](crate::SandboxError) when the kernel refuses
/// the filter (fail-closed: the spawn sequence aborts).
pub fn install_filter() -> Result<()> {
    let program = build_filter_program();
    super::ffi::install_seccomp_bpf(&program)
}

// ---------------------------------------------------------------------------
// Unit tests: pure-Rust cBPF interpreter verifying every branch & edge case
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust cBPF evaluator mirroring the Linux kernel's
    /// `struct seccomp_data` layout:
    /// - offset 0: `nr` (u32)
    /// - offset 4: `arch` (u32)
    /// - offset 8..16: `instruction_pointer` (u64)
    /// - offset 16..24: `args[0]` (u64, little-endian: lo at 16, hi at 20)
    fn eval_filter(program: &[libc::sock_filter], arch: u32, nr: u32, arg0: u64) -> Option<u32> {
        let arg0_lo = (arg0 & 0xFFFF_FFFF) as u32;
        let arg0_hi = (arg0 >> 32) as u32;
        let words: [u32; 16] = [
            nr, arch, 0, 0, arg0_lo, arg0_hi, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < program.len() {
            let ins = program[pc];
            match ins.code {
                BPF_LD_W_ABS => {
                    let word_idx = (ins.k as usize) / 4;
                    acc = *words.get(word_idx)?;
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    let skip = if acc == ins.k { ins.jt } else { ins.jf };
                    pc += 1 + usize::from(skip);
                }
                BPF_JMP_JGE_K => {
                    let skip = if acc >= ins.k { ins.jt } else { ins.jf };
                    pc += 1 + usize::from(skip);
                }
                BPF_RET_K => return Some(ins.k),
                _ => return None,
            }
        }
        None
    }

    #[test]
    fn wrong_architecture_is_killed_immediately() {
        let program = build_filter_program();
        // i386 compat audit arch (0x4000_0003) must be killed even for a benign nr.
        let verdict = eval_filter(&program, 0x4000_0003, 1, 0);
        assert_eq!(verdict, Some(SECCOMP_RET_KILL_PROCESS));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_syscall_bit_is_killed_on_x86_64() {
        let program = build_filter_program();
        let verdict = eval_filter(
            &program,
            EXPECTED_AUDIT_ARCH,
            X32_SYSCALL_BIT | (libc::SYS_read as u32),
            0,
        );
        assert_eq!(verdict, Some(SECCOMP_RET_KILL_PROCESS));
    }

    #[test]
    fn filter_denies_all_dangerous_syscalls_with_eperm() {
        let program = build_filter_program();
        let required_denied = [
            libc::SYS_ptrace,
            libc::SYS_bpf,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_kexec_load,
            libc::SYS_kexec_file_load,
            libc::SYS_io_uring_setup,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_open_by_handle_at,
            libc::SYS_userfaultfd,
            libc::SYS_perf_event_open,
            libc::SYS_unshare,
            libc::SYS_setns,
        ];
        for raw_nr in required_denied {
            let nr = u32::try_from(raw_nr).unwrap_or(u32::MAX);
            assert_eq!(
                eval_filter(&program, EXPECTED_AUDIT_ARCH, nr, 0x1234),
                Some(SECCOMP_DENY_EPERM),
                "syscall {nr} must be denied with EPERM"
            );
        }
    }

    #[test]
    fn filter_blocks_af_inet_and_af_inet6_sockets_but_allows_af_unix() {
        let program = build_filter_program();
        let sys_socket = u32::try_from(libc::SYS_socket).unwrap_or(u32::MAX);
        assert_eq!(
            eval_filter(
                &program,
                EXPECTED_AUDIT_ARCH,
                sys_socket,
                u64::from(AF_INET)
            ),
            Some(SECCOMP_DENY_EPERM),
            "socket(AF_INET) must be denied"
        );
        assert_eq!(
            eval_filter(
                &program,
                EXPECTED_AUDIT_ARCH,
                sys_socket,
                u64::from(AF_INET6)
            ),
            Some(SECCOMP_DENY_EPERM),
            "socket(AF_INET6) must be denied"
        );
        assert_eq!(
            eval_filter(
                &program,
                EXPECTED_AUDIT_ARCH,
                sys_socket,
                u64::from(libc::AF_UNIX as u32)
            ),
            Some(SECCOMP_RET_ALLOW),
            "socket(AF_UNIX) must remain allowed"
        );
    }

    #[test]
    fn filter_denies_socket_calls_with_nonzero_upper_arg0_bits() {
        // Regression for Issue #84 rework: the kernel truncates args[0] of
        // socket(2) to a 32-bit int family, so socket((1 << 32) | AF_INET)
        // reaches the kernel as socket(AF_INET). The filter must fail closed
        // whenever the upper 32 bits of args[0] are non-zero.
        let program = build_filter_program();
        let sys_socket = u32::try_from(libc::SYS_socket).unwrap_or(u32::MAX);
        let attack_arg0s = [
            (1u64 << 32) | u64::from(AF_INET),
            (1u64 << 32) | u64::from(AF_INET6),
            (0xFFFFu64 << 32) | u64::from(AF_INET),
            (0xFFFF_FFFFu64 << 32) | u64::from(AF_INET6),
        ];
        for arg0 in attack_arg0s {
            assert_eq!(
                eval_filter(&program, EXPECTED_AUDIT_ARCH, sys_socket, arg0),
                Some(SECCOMP_DENY_EPERM),
                "socket with arg0={arg0:#x} must be denied fail-closed"
            );
        }
        // Benign AF_UNIX with clean arg0 must still be allowed.
        assert_eq!(
            eval_filter(
                &program,
                EXPECTED_AUDIT_ARCH,
                sys_socket,
                u64::from(libc::AF_UNIX as u32)
            ),
            Some(SECCOMP_RET_ALLOW)
        );
    }

    #[test]
    fn filter_allows_benign_syscalls_even_with_af_inet_shaped_arg0() {
        let program = build_filter_program();
        let benign = [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_close,
            libc::SYS_openat,
            libc::SYS_mmap,
            libc::SYS_mprotect,
            libc::SYS_brk,
            libc::SYS_exit_group,
        ];
        for raw_nr in benign {
            let nr = u32::try_from(raw_nr).unwrap_or(u32::MAX);
            for arg0 in [
                0u64,
                u64::from(AF_INET),
                u64::from(AF_INET6),
                0xFFFF_FFFF_FFFF_FFFF,
            ] {
                assert_eq!(
                    eval_filter(&program, EXPECTED_AUDIT_ARCH, nr, arg0),
                    Some(SECCOMP_RET_ALLOW),
                    "benign syscall {nr} with arg0={arg0} must be allowed"
                );
            }
        }
    }

    #[test]
    fn personality_allows_default_and_query_but_denies_changes() {
        let program = build_filter_program();
        let sys_personality = u32::try_from(libc::SYS_personality).unwrap_or(u32::MAX);
        assert_eq!(
            eval_filter(&program, EXPECTED_AUDIT_ARCH, sys_personality, 0),
            Some(SECCOMP_RET_ALLOW)
        );
        assert_eq!(
            eval_filter(&program, EXPECTED_AUDIT_ARCH, sys_personality, 0xFFFF_FFFF),
            Some(SECCOMP_RET_ALLOW)
        );
        assert_eq!(
            eval_filter(&program, EXPECTED_AUDIT_ARCH, sys_personality, 0x0008),
            Some(SECCOMP_DENY_EPERM)
        );
        assert_eq!(
            eval_filter(&program, EXPECTED_AUDIT_ARCH, sys_personality, 1u64 << 32),
            Some(SECCOMP_DENY_EPERM)
        );
    }
}
