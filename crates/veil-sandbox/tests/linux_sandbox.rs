//! End-to-end Linux namespace, RAM-backed `tmpfs`, `rlimit`, `PR_SET_NO_NEW_PRIVS`,
//! and `seccomp-bpf` integration tests (Issue #84).
//!
//! Covers:
//! - Pure-Rust `seccomp-bpf` filter construction and unconditionally denied
//!   syscall set (the live kernel enforcement of `PR_SET_NO_NEW_PRIVS`,
//!   `RLIMIT_AS`, `RLIMIT_NPROC`, and `seccomp-bpf` in a forked child also
//!   runs in `crates/veil-sandbox/src/linux/ffi.rs` unit tests on every Linux
//!   host, even when AppArmor/Docker restricts unprivileged user namespaces).
//! - `statfs` RAM-backed verification (`TMPFS_MAGIC` / `RAMFS_MAGIC`) accepting
//!   real tmpfs (`/dev/shm`) and failing closed on non-RAM magics / disk paths.
//! - `LinuxLaunchConfig` and `LinuxNamespaceSandboxExecutor` policy validation,
//!   limit enforcement, and `Debug` redaction.
//! - Full end-to-end confined worker execution through `LinuxNamespaceSandboxExecutor`
//!   and `SandboxPostureManager`:
//!   - On hosts permitting unprivileged user namespaces: runs a real
//!     VMEM-authenticated probe asserting PID 1 (`CLONE_NEWPID`), empty env,
//!     loopback-only network (`CLONE_NEWNET`), `AF_INET`/`AF_INET6` `EPERM`,
//!     host `$HOME`/`Documents` invisibility (`pivot_root`), read-only `/usr`,
//!     size-bounded RAM-backed `tmpfs` `/tmp`, `NoNewPrivs=1`, `RLIMIT_AS`/
//!     `RLIMIT_NPROC`, `seccomp-bpf` `EPERM` on `ptrace`/`bpf`/`mount`/
//!     `kexec_load`/`io_uring_setup`, and zero leftover `/proc/<pid>` or
//!     private-root directories on `close()` and `Drop`.
//!   - On hosts where AppArmor or Docker restricts unprivileged user
//!     namespaces: verifies fail-closed `SandboxError::NativeBackendUnavailable`
//!     in `Strict` mode, zero leftover processes/private roots, and single
//!     pre-submission `PlatformAdaptive` fallback to `OsPipeSandboxExecutor`.

#![cfg(target_os = "linux")]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use veil_sandbox::error::SandboxError;
use veil_sandbox::executor::SandboxExecutor;
use veil_sandbox::linux::{
    seccomp, verify_ram_backed_magic, verify_ram_backed_path, LinuxLaunchConfig,
    LinuxNamespaceSandboxExecutor, DEFAULT_WORKER_MEMORY_LIMIT_BYTES, DEFAULT_WORKER_NPROC_LIMIT,
    RAMFS_MAGIC, TMPFS_MAGIC,
};
use veil_sandbox::policy::{BackendKind, IsolationMode, SandboxPolicy, MAX_FRAME_BYTES};
use veil_sandbox::posture::SandboxPostureManager;

static SCRIPT_SEQ: AtomicU64 = AtomicU64::new(0);

fn root_dir_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn root_dir_count() -> usize {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("veil-sandbox-root-")
        })
        .count()
}

fn expect_ok<T>(
    result: std::result::Result<T, impl std::fmt::Display>,
    context: &'static str,
) -> T {
    match result {
        Ok(value) => value,
        Err(err) => {
            #[allow(clippy::panic)]
            {
                panic!("expected success ({context}): {err}");
            }
        }
    }
}

fn expect_err<T>(result: veil_sandbox::Result<T>, context: &'static str) -> SandboxError {
    match result {
        Ok(_) => {
            #[allow(clippy::panic)]
            {
                panic!("expected an error: {context}");
            }
        }
        Err(err) => err,
    }
}

fn make_policy(
    executable: &str,
    isolation: IsolationMode,
    backend: BackendKind,
    max_scratch_bytes: u64,
) -> SandboxPolicy {
    expect_ok(
        SandboxPolicy::new(
            executable,
            isolation,
            backend,
            MAX_FRAME_BYTES,
            max_scratch_bytes,
            false,
        ),
        "policy construction",
    )
}

/// Temporary executable probe script removed automatically on Drop.
struct ProbeScript {
    dir: PathBuf,
    path: PathBuf,
}

impl ProbeScript {
    fn new_python(body: &str) -> Self {
        let seq = SCRIPT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("veil-linux-probe-{}-{seq}", std::process::id()));
        expect_ok(std::fs::create_dir_all(&dir), "create probe dir");
        let path = dir.join("probe.py");
        let content = format!("#!/usr/bin/python3\n{body}\n");
        expect_ok(std::fs::write(&path, content), "write probe script");
        expect_ok(
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)),
            "chmod probe script",
        );
        Self { dir, path }
    }

    fn executable(&self) -> &str {
        self.path.to_str().unwrap_or("/bin/false")
    }
}

impl Drop for ProbeScript {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn seccomp_filter_program_is_non_empty_and_covers_required_syscalls() {
    let denied = seccomp::unconditionally_denied_syscalls();
    for raw in [
        libc::SYS_ptrace,
        libc::SYS_bpf,
        libc::SYS_mount,
        libc::SYS_kexec_load,
        libc::SYS_io_uring_setup,
        libc::SYS_unshare,
        libc::SYS_setns,
    ] {
        let nr = expect_ok(u32::try_from(raw), "syscall nr fits u32");
        assert!(
            denied.contains(&nr),
            "required denied syscall {nr} missing from seccomp policy"
        );
    }
    let program = seccomp::build_filter_program();
    assert!(
        program.len() > denied.len() + 10,
        "seccomp filter program unexpectedly short: {}",
        program.len()
    );
}

#[test]
fn ram_backed_statfs_verification_accepts_tmpfs_and_rejects_disk_fs() {
    expect_ok(verify_ram_backed_magic(TMPFS_MAGIC), "TMPFS_MAGIC");
    expect_ok(verify_ram_backed_magic(RAMFS_MAGIC), "RAMFS_MAGIC");
    for disk_magic in [0xEF53_u64, 0x5846_5342, 0x794C_7630, 0x9123_683E] {
        assert_eq!(
            verify_ram_backed_magic(disk_magic),
            Err(SandboxError::NativeBackendUnavailable)
        );
    }

    // Real `/dev/shm` on Linux is tmpfs and must verify cleanly via statfs(2).
    let shm = Path::new("/dev/shm");
    if shm.is_dir() {
        expect_ok(verify_ram_backed_path(shm), "/dev/shm must be RAM-backed");
    }

    // Cargo manifest dir on a standard Linux disk filesystem fails closed
    // (skip the negative assertion only if the workspace itself lives on tmpfs).
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Ok(magic) = veil_sandbox::linux::ffi::statfs_magic(&expect_ok(
        std::ffi::CString::new(manifest_dir.as_os_str().as_encoded_bytes()),
        "manifest cstr",
    )) {
        if magic != TMPFS_MAGIC && magic != RAMFS_MAGIC {
            assert_eq!(
                verify_ram_backed_path(manifest_dir),
                Err(SandboxError::NativeBackendUnavailable),
                "disk-backed workspace path must fail closed"
            );
        }
    }
}

#[test]
fn launch_config_and_executor_enforce_policy_and_redact_paths() {
    let p = make_policy(
        "/secret/host/veil-lok-worker",
        IsolationMode::Strict,
        BackendKind::Native,
        2 * 1024 * 1024,
    );
    let cfg = expect_ok(
        LinuxLaunchConfig::from_policy(
            &p,
            DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
            DEFAULT_WORKER_NPROC_LIMIT,
        ),
        "launch config",
    );
    assert_eq!(cfg.executable, Path::new("/secret/host/veil-lok-worker"));
    assert_eq!(cfg.max_memory_bytes, DEFAULT_WORKER_MEMORY_LIMIT_BYTES);
    assert_eq!(cfg.max_processes, DEFAULT_WORKER_NPROC_LIMIT);
    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("<redacted>"), "debug: {dbg}");
    assert!(
        !dbg.contains("/secret/host/veil-lok-worker"),
        "debug leaked executable path: {dbg}"
    );

    assert_eq!(
        expect_err(
            LinuxNamespaceSandboxExecutor::with_limits(0, 64),
            "zero memory limit"
        ),
        SandboxError::InvalidPolicy("rlimit-as-zero")
    );
    assert_eq!(
        expect_err(
            LinuxNamespaceSandboxExecutor::with_limits(64 * 1024 * 1024, 0),
            "zero nproc limit"
        ),
        SandboxError::InvalidPolicy("rlimit-nproc-zero")
    );
}

#[test]
fn strict_posture_fails_closed_when_native_disabled_and_leaves_zero_residue() {
    let _guard = root_dir_lock();
    let before = root_dir_count();
    let manager = SandboxPostureManager::new(false);
    let p = make_policy(
        "/bin/cat",
        IsolationMode::Strict,
        BackendKind::Native,
        1024 * 1024,
    );
    let err = expect_err(manager.open_session(&p), "strict without native");
    assert_eq!(err, SandboxError::NativeBackendUnavailable);
    assert!(
        root_dir_count() <= before,
        "failed strict open left private-root residue"
    );
}

#[test]
fn adaptive_posture_works_with_native_or_pre_submission_fallback() {
    let _guard = root_dir_lock();
    let before = root_dir_count();
    let manager = SandboxPostureManager::new(true);
    let p = make_policy(
        "/bin/cat",
        IsolationMode::PlatformAdaptive,
        BackendKind::Native,
        1024 * 1024,
    );
    let mut session = expect_ok(manager.open_session(&p), "adaptive session");
    let payload = vec![0xA5u8; 1024];
    expect_ok(session.submit_document_frame(&payload), "submit");
    let bootstrap = expect_ok(session.read_response_frame(), "bootstrap echo");
    assert_eq!(
        bootstrap.payload().len(),
        veil_sandbox::vmem::CHANNEL_TOKEN_LEN
    );
    let echoed = expect_ok(session.read_response_frame(), "payload echo");
    assert_eq!(echoed.payload().as_slice(), payload.as_slice());
    expect_ok(session.close(), "close session");
    expect_ok(session.close(), "idempotent close");
    assert!(
        root_dir_count() <= before,
        "adaptive session left private-root residue"
    );
}

#[test]
fn reap_contract_on_close_and_drop_leaves_zero_orphans_and_zero_roots() {
    let _guard = root_dir_lock();
    let before = root_dir_count();
    let executor = LinuxNamespaceSandboxExecutor::new();
    let p = make_policy(
        "/bin/cat",
        IsolationMode::Strict,
        BackendKind::Native,
        1024 * 1024,
    );
    match executor.spawn(&p) {
        Ok(mut worker) => {
            let pid = worker.child_pid().unwrap_or(0);
            assert!(pid > 0, "confined worker must expose host PID");
            let payload = b"veil-linux-vmem-roundtrip";
            expect_ok(worker.submit_document_frame(payload), "submit");
            let bootstrap = expect_ok(worker.read_response_frame(), "bootstrap");
            assert_eq!(
                bootstrap.payload().len(),
                veil_sandbox::vmem::CHANNEL_TOKEN_LEN
            );
            let echoed = expect_ok(worker.read_response_frame(), "echo");
            assert_eq!(echoed.payload().as_slice(), payload.as_slice());
            expect_ok(worker.close(), "close");
            expect_ok(worker.close(), "idempotent close");
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "worker pid {pid} still present in /proc after close"
            );

            // Also verify Drop teardown leaves zero orphans or private roots.
            let drop_pid = {
                let mut w2 = expect_ok(executor.spawn(&p), "spawn second worker");
                let pid2 = w2.child_pid().unwrap_or(0);
                expect_ok(w2.submit_document_frame(b"drop-test"), "submit drop-test");
                pid2
            };
            assert!(
                !Path::new(&format!("/proc/{drop_pid}")).exists(),
                "worker pid {drop_pid} still present in /proc after Drop"
            );
        }
        Err(err) => {
            // Host forbids unprivileged user namespaces (e.g. AppArmor
            // `apparmor_restrict_unprivileged_userns=1` or Docker seccomp):
            // executor must fail closed with NativeBackendUnavailable.
            assert_eq!(
                err,
                SandboxError::NativeBackendUnavailable,
                "unexpected error when userns unavailable: {err}"
            );
        }
    }
    assert!(
        root_dir_count() <= before,
        "private-root residue left behind: before={before} after={}",
        root_dir_count()
    );
}

#[test]
fn confined_worker_enforces_namespaces_tmpfs_ro_mounts_seccomp_and_rlimits() {
    if !Path::new("/usr/bin/python3").is_file() {
        return;
    }
    let _guard = root_dir_lock();
    let before = root_dir_count();
    let host_home = std::env::var("HOME").unwrap_or_else(|_| "/home".to_owned());

    // Self-contained Python probe that speaks genuine authenticated VMEM over
    // stdin/stdout so the parent verifies every assertion non-vacuously.
    let probe_body = format!(
        r#"
import ctypes, errno, os, resource, socket, struct, sys

# 1. Read the 74-byte VMEM bootstrap frame (42-byte header + 32-byte token).
hdr = sys.stdin.buffer.read(42)
assert len(hdr) == 42 and hdr[:4] == b"VMEM", f"bad hdr: {{hdr!r}}"
plen = struct.unpack(">I", hdr[6:10])[0]
token = hdr[10:42]
body_tok = sys.stdin.buffer.read(plen)
assert body_tok == token, "bootstrap token mismatch"

lines = ["PROBE_OK"]
lines.append(f"PID={{os.getpid()}}")
lines.append(f"ENV_LEN={{len(os.environ)}}")

# Network interfaces inside CLONE_NEWNET.
ifaces = []
with open("/proc/net/dev", "r") as f:
    for line in f.readlines()[2:]:
        name = line.split(":", 1)[0].strip()
        if name:
            ifaces.append(name)
lines.append("NET_IFACES=" + ",".join(sorted(ifaces)))

# Host home / Documents invisibility after pivot_root.
host_home = {host_home:?}
lines.append(f"HOME_ABSENT={{int(not os.path.exists(host_home) and not os.path.exists('/home'))}}")

# Read-only /usr mount.
usr_ro = 0
try:
    with open("/usr/.veil_ro_probe", "wb") as f:
        f.write(b"x")
except OSError:
    usr_ro = 1
lines.append(f"USR_RO={{usr_ro}}")

# /tmp is RAM-backed tmpfs and size-bounded (1 MiB).
libc = ctypes.CDLL("libc.so.6", use_errno=True)
buf = ctypes.create_string_buffer(256)
rc = libc.statfs(b"/tmp", buf)
f_type = struct.unpack("q", buf.raw[:8])[0] if rc == 0 else -1
lines.append(f"TMP_IS_TMPFS={{int(f_type in (0x01021994, 0x858458f3))}}")

tmp_writable = 0
tmp_bounded = 0
try:
    with open("/tmp/ok.bin", "wb") as f:
        f.write(b"a" * 4096)
    tmp_writable = 1
except OSError:
    pass
try:
    with open("/tmp/oversize.bin", "wb") as f:
        f.write(b"b" * (2 * 1024 * 1024))
except OSError as e:
    if e.errno in (errno.ENOSPC, errno.EFBIG):
        tmp_bounded = 1
lines.append(f"TMP_WRITABLE={{tmp_writable}}")
lines.append(f"TMP_BOUNDED={{tmp_bounded}}")

# PR_SET_NO_NEW_PRIVS & RLIMIT checks.
nnp = "0"
with open("/proc/self/status", "r") as f:
    for line in f:
        if line.startswith("NoNewPrivs:"):
            nnp = line.split(":", 1)[1].strip()
lines.append(f"NO_NEW_PRIVS={{nnp}}")
as_soft, as_hard = resource.getrlimit(resource.RLIMIT_AS)
nproc_soft, nproc_hard = resource.getrlimit(resource.RLIMIT_NPROC)
lines.append(f"RLIMIT_AS_OK={{int(as_soft <= 512 * 1024 * 1024 and as_hard <= 512 * 1024 * 1024)}}")
lines.append(f"RLIMIT_NPROC_OK={{int(nproc_soft <= 64 and nproc_hard <= 64)}}")

# Outbound AF_INET / AF_INET6 socket denial via seccomp.
for label, fam in [("AF_INET", socket.AF_INET), ("AF_INET6", socket.AF_INET6)]:
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.close()
        lines.append(f"{{label}}=ALLOWED")
    except OSError as e:
        lines.append(f"{{label}}={{'EPERM' if e.errno == errno.EPERM else e.errno}}")

# Raw syscall probes for ptrace / bpf / mount / kexec_load / io_uring_setup.
import platform
arch = platform.machine()
if arch == "x86_64":
    syscalls = [("PTRACE", 101), ("BPF", 321), ("MOUNT", 165), ("KEXEC", 246), ("IO_URING", 425)]
    socket_nr = 41
else:
    syscalls = [("PTRACE", 117), ("BPF", 280), ("MOUNT", 40), ("KEXEC", 104), ("IO_URING", 425)]
    socket_nr = 198
for name, nr in syscalls:
    ctypes.set_errno(0)
    rc = libc.syscall(nr, 0, 0, 0, 0, 0)
    err = ctypes.get_errno()
    lines.append(f"SECCOMP_{{name}}={{'EPERM' if rc == -1 and err == errno.EPERM else f'rc={{rc}},err={{err}}'}}")

# Raw-syscall probes for high-bit-masked socket families: the kernel truncates
# the 64-bit domain argument to a 32-bit int, so (1<<32)|AF_INET reaches the
# kernel as plain AF_INET and must still be denied by the seccomp filter.
libc.syscall.restype = ctypes.c_long
for label, fam in [("SECCOMP_INET_HI", socket.AF_INET), ("SECCOMP_INET6_HI", socket.AF_INET6)]:
    ctypes.set_errno(0)
    masked = (1 << 32) | fam
    rc = libc.syscall(socket_nr, masked, socket.SOCK_STREAM, 0)
    err = ctypes.get_errno()
    lines.append(f"{{label}}={{'EPERM' if rc == -1 and err == errno.EPERM else f'rc={{rc}},err={{err}}'}}")

report = ("\n".join(lines) + "\n").encode("utf-8")
frame = b"VMEM\x01\x00" + struct.pack(">I", len(report)) + token + report
sys.stdout.buffer.write(frame)
sys.stdout.buffer.flush()
"#
    );

    let script = ProbeScript::new_python(&probe_body);
    let p = make_policy(
        script.executable(),
        IsolationMode::Strict,
        BackendKind::Native,
        1024 * 1024,
    );
    let manager = SandboxPostureManager::new(true);

    match manager.open_session(&p) {
        Ok(mut session) => {
            let frame = expect_ok(session.read_response_frame(), "authenticated probe report");
            let report = String::from_utf8_lossy(frame.payload()).into_owned();
            expect_ok(session.close(), "close probe session");

            assert!(
                report.starts_with("PROBE_OK\n"),
                "probe report missing sentinel: {report}"
            );
            for expected in [
                "PID=1",
                "ENV_LEN=0",
                "NET_IFACES=lo",
                "HOME_ABSENT=1",
                "USR_RO=1",
                "TMP_IS_TMPFS=1",
                "TMP_WRITABLE=1",
                "TMP_BOUNDED=1",
                "NO_NEW_PRIVS=1",
                "RLIMIT_AS_OK=1",
                "RLIMIT_NPROC_OK=1",
                "AF_INET=EPERM",
                "AF_INET6=EPERM",
                "SECCOMP_PTRACE=EPERM",
                "SECCOMP_BPF=EPERM",
                "SECCOMP_MOUNT=EPERM",
                "SECCOMP_KEXEC=EPERM",
                "SECCOMP_IO_URING=EPERM",
                "SECCOMP_INET_HI=EPERM",
                "SECCOMP_INET6_HI=EPERM",
            ] {
                assert!(
                    report.lines().any(|line| line == expected),
                    "missing expected sandbox assertion {expected:?} in report:\n{report}"
                );
            }
        }
        Err(err) => {
            // Host kernel/AppArmor/Docker forbids unprivileged user namespaces:
            // Strict posture must fail closed with NativeBackendUnavailable.
            assert_eq!(
                err,
                SandboxError::NativeBackendUnavailable,
                "unexpected error on userns-restricted host: {err}"
            );
        }
    }

    assert!(
        root_dir_count() <= before,
        "private-root residue left behind after probe: before={before} after={}",
        root_dir_count()
    );
}
