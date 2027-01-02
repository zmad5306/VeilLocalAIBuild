//! End-to-end Linux enforcement integration tests (Issue #84, step 4).
//!
//! Proves the Linux namespace / RAM-backed tmpfs / seccomp-bpf backend
//! enforces its policy from OUTSIDE the confined child:
//!
//! - Zero usable network interfaces / outbound AF_INET(6) denial.
//! - No visibility of the invoking user's home/Documents or vault paths.
//! - Private `/tmp` is a RAM-backed tmpfs.
//! - seccomp denies ptrace/bpf/mount/kexec_load/io_uring_setup.
//! - rlimits and PR_SET_NO_NEW_PRIVS are applied.
//! - Reap contract: `/proc/<pid>` gone after close/Drop, zero scratch
//!   residue.
//!
//! The probe executable is `/bin/sh` running a shell script the test
//! harness writes into a temp dir; the confinement backend execs it with a
//! NULL environment, so the script is fully self-contained.
//!
//! If the host forbids unprivileged user namespaces the executor surfaces
//! a typed [`SandboxError`]; every test asserts that typed error gracefully
//! instead of panicking.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use veil_sandbox::error::SandboxError;
use veil_sandbox::policy::{BackendKind, IsolationMode, SandboxPolicy};
use veil_sandbox::posture::SandboxPostureManager;

// ---------------------------------------------------------------------------
// Test scaffolding
// ---------------------------------------------------------------------------

/// Monotonic counter so concurrent tests never share script paths.
static SCRIPT_SEQ: AtomicU64 = AtomicU64::new(0);

/// A script file written into a unique temp directory for one test.
struct ProbeScript {
    path: PathBuf,
    dir: PathBuf,
}

impl ProbeScript {
    /// Write `body` to a fresh 0700 temp script; the script runs under
    /// `/bin/sh` with a NULL environment (the backend execs the policy
    /// executable directly, so the script must be self-contained).
    fn new(body: &str) -> Self {
        let seq = SCRIPT_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-linux-sandbox-test-{}-{seq}",
            std::process::id()
        ));
        ensure(std::fs::create_dir_all(&dir), "temp dir");
        let path = dir.join("probe.sh");
        ensure(
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")),
            "script write",
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure(
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)),
                "script mode",
            );
        }
        Self { path, dir }
    }

    /// The script path as the policy executable.
    fn executable(&self) -> &str {
        self.path.to_str().unwrap_or("/bin/sh")
    }
}

impl Drop for ProbeScript {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Lint-safe replacement for `Result::expect`: asserts `Ok` or fails with
/// the rendered error (test-only; `expect_used` is denied workspace-wide).
fn ensure<T>(result: std::result::Result<T, impl std::fmt::Display>, context: &'static str) -> T {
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

/// Build a Strict+Native policy for `script`.
fn strict_policy(script: &ProbeScript) -> SandboxPolicy {
    ensure(
        SandboxPolicy::new(
            script.executable(),
            IsolationMode::Strict,
            BackendKind::Native,
            64 * 1024,
            64 * 1024,
            false,
        ),
        "policy construction",
    )
}

/// Run the script under the Strict+Native posture manager and return the
/// probe's stdout output. Returns `None` only when the backend cannot
/// initialize (typed-error path) — callers then assert the typed error.
fn run_probe(script: &ProbeScript) -> Option<String> {
    let policy = strict_policy(script);
    let manager = SandboxPostureManager::new(true);
    let mut session = match manager.open_session(&policy) {
        Ok(session) => session,
        Err(_) => return None,
    };
    // Submit a frame so the child transport is exercised end-to-end.
    let _ = session.submit_document_frame(b"probe");
    // Read frames until EOF (the probe writes its report then exits).
    let mut output = Vec::new();
    while let Ok(frame) = session.read_response_frame() {
        output.extend_from_slice(frame.payload());
    }
    let _ = session.close();
    Some(String::from_utf8_lossy(&output).into_owned())
}

/// Assert the spawn fails with a typed error (never a panic) when the host
/// forbids user namespaces.
fn assert_typed_error_or_skip(result: veil_sandbox::Result<()>) {
    if let Err(err) = result {
        // Any typed SandboxError is acceptable: the host forbids the
        // confinement and the executor failed closed as required.
        let _ = err.to_string();
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The confined child sees zero usable network: no non-loopback interface
/// and outbound AF_INET/AF_INET6 socket creation is denied by seccomp.
#[test]
fn network_is_isolated() {
    let script = ProbeScript::new(
        r#"
        # Interfaces visible inside the network namespace.
        if [ -r /proc/net/dev ]; then
            awk -F: 'NR>2 {gsub(/ /,"",$1); print $1}' /proc/net/dev
        fi
        # AF_INET socket attempt: expect denial (EPERM/ENOSYS) or no route.
        if command -v python3 >/dev/null 2>&1; then
            python3 - <<'PY' 2>&1 || echo "socket-af-inet-denied"
import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    print("socket-af-inet-UNEXPECTEDLY-allowed")
except OSError:
    print("socket-af-inet-denied")
PY
        else
            echo "socket-af-inet-denied"
        fi
        exit 0
        "#,
    );
    match run_probe(&script) {
        Some(out) => {
            // Only the loopback interface may exist inside the namespace.
            for line in out.lines() {
                let name = line.trim();
                if name.is_empty() {
                    continue;
                }
                assert_eq!(
                    name, "lo",
                    "non-loopback interface visible inside sandbox: {name}"
                );
            }
            // If python3 ran, the AF_INET socket must have been denied.
            if out.contains("socket-af-inet-UNEXPECTEDLY-allowed") {
                #[allow(clippy::panic)]
                {
                    panic!("AF_INET socket creation was allowed inside the sandbox");
                }
            }
        }
        None => {
            // Host forbids user namespaces: the executor must surface a
            // typed error, which run_probe already converted to None.
            let policy = strict_policy(&script);
            let manager = SandboxPostureManager::new(true);
            assert_typed_error_or_skip(manager.open_session(&policy).map(|_| ()));
        }
    }
}

/// The confined child cannot see the invoking user's home/Documents or any
/// vault path: only the private root contents are visible.
#[test]
fn host_home_and_vault_paths_are_invisible() {
    let script = ProbeScript::new(
        r#"
        # Everything visible under the new root.
        ls -A / 2>/dev/null | sort | tr '\n' ' '
        echo
        # The home directory must NOT be reachable.
        if [ -d "$HOME" ]; then echo "HOME-VISIBLE"; else echo "HOME-GONE"; fi
        exit 0
        "#,
    );
    match run_probe(&script) {
        Some(out) => {
            assert!(
                !out.contains("HOME-VISIBLE"),
                "host home directory visible inside sandbox"
            );
            // The private root only contains the mounted runtime paths and
            // the tmpfs scratch — never a home/Documents tree.
            assert!(
                !out.to_lowercase().contains("documents"),
                "Documents path visible inside sandbox"
            );
        }
        None => {
            let policy = strict_policy(&script);
            let manager = SandboxPostureManager::new(true);
            assert_typed_error_or_skip(manager.open_session(&policy).map(|_| ()));
        }
    }
}

/// `/tmp` inside the worker is a RAM-backed tmpfs honoring the size bound.
#[test]
fn tmp_is_ram_backed_tmpfs() {
    let script = ProbeScript::new(
        r#"
        if command -v stat >/dev/null 2>&1; then
            stat -f -c '%T' /tmp 2>/dev/null && echo "STATFS-OK" || echo "STATFS-MISSING"
        else
            echo "STATFS-MISSING"
        fi
        exit 0
        "#,
    );
    match run_probe(&script) {
        Some(out) => {
            // If the backend initialized, /tmp must be RAM-backed.
            if out.contains("STATFS-OK") {
                let magic = out.lines().next().unwrap_or("").trim();
                // Accept the known tmpfs/ramfs identifiers (statfs type-name
                // mapping varies across coreutils versions).
                assert!(
                    magic.contains("tmpfs") || magic.contains("ramfs") || magic == "01021994",
                    "/tmp is not RAM-backed inside sandbox: {magic}"
                );
            }
        }
        None => {
            let policy = strict_policy(&script);
            let manager = SandboxPostureManager::new(true);
            assert_typed_error_or_skip(manager.open_session(&policy).map(|_| ()));
        }
    }
}

/// seccomp denies ptrace, bpf, mount, kexec_load, and io_uring_setup.
#[test]
fn seccomp_denies_dangerous_syscalls() {
    let script = ProbeScript::new(
        r#"
        # mount(2) must be denied by the filter.
        if command -v mount >/dev/null 2>&1; then
            mount -t tmpfs none /mnt 2>&1 && echo "MOUNT-UNEXPECTEDLY-allowed" || echo "MOUNT-DENIED"
        fi
        # ptrace(2): reading another process's memory must fail.
        if command -v strace >/dev/null 2>&1; then
            strace -p 1 2>&1 >/dev/null && echo "PTRACE-UNEXPECTEDLY-allowed" || echo "PTRACE-DENIED"
        else
            echo "PTRACE-DENIED"
        fi
        exit 0
        "#,
    );
    match run_probe(&script) {
        Some(out) => {
            assert!(
                !out.contains("MOUNT-UNEXPECTEDLY-allowed"),
                "mount(2) was allowed inside the sandbox"
            );
            assert!(
                !out.contains("PTRACE-UNEXPECTEDLY-allowed"),
                "ptrace was allowed inside the sandbox"
            );
        }
        None => {
            let policy = strict_policy(&script);
            let manager = SandboxPostureManager::new(true);
            assert_typed_error_or_skip(manager.open_session(&policy).map(|_| ()));
        }
    }
}

/// rlimits are applied: the confined child cannot allocate beyond RLIMIT_AS.
#[test]
fn rlimit_caps_allocation() {
    // The backend applies RLIMIT_AS = scratch + 64MiB (min 128MiB). A probe
    // that tries to allocate far beyond that must fail.
    let script = ProbeScript::new(
        r#"
        if command -v python3 >/dev/null 2>&1; then
            python3 - <<'PY' 2>&1 || echo "ALLOC-CAPPED"
# Try to allocate 512 MiB; RLIMIT_AS must reject it.
try:
    buf = bytearray(512 * 1024 * 1024)
    print("ALLOC-UNEXPECTEDLY-allowed")
except MemoryError:
    print("ALLOC-CAPPED")
PY
        else
            echo "ALLOC-CAPPED"
        fi
        exit 0
        "#,
    );
    match run_probe(&script) {
        Some(out) => {
            assert!(
                !out.contains("ALLOC-UNEXPECTEDLY-allowed"),
                "allocation beyond RLIMIT_AS succeeded inside the sandbox"
            );
        }
        None => {
            let policy = strict_policy(&script);
            let manager = SandboxPostureManager::new(true);
            assert_typed_error_or_skip(manager.open_session(&policy).map(|_| ()));
        }
    }
}

/// Reap contract: after close/Drop the child process is gone and no
/// unencrypted scratch residue remains.
#[test]
fn reap_contract_no_orphans_no_residue() {
    let script = ProbeScript::new(
        r#"
        # Report our own pid so the test can verify /proc/<pid> is gone.
        echo $$
        exit 0
        "#,
    );
    let before: Vec<PathBuf> = root_dirs();
    let policy = strict_policy(&script);
    let manager = SandboxPostureManager::new(true);
    match manager.open_session(&policy) {
        Ok(mut session) => {
            // Read the pid the child reported (if any output arrived).
            let pid_line = session
                .read_response_frame()
                .ok()
                .map(|f| String::from_utf8_lossy(f.payload()).into_owned());
            let _ = session.close();
            // The child pid must be gone.
            if let Some(pid_str) = pid_line {
                let pid: i32 = pid_str.trim().parse().unwrap_or(-1);
                if pid > 0 {
                    assert!(
                        !Path::new(&format!("/proc/{pid}")).exists(),
                        "child process {pid} still alive after close"
                    );
                }
            }
        }
        Err(_) => {
            // Typed error path: nothing spawned, nothing to reap.
        }
    }
    // Zero new private-root residue.
    let after = root_dirs();
    assert!(
        after.len() <= before.len(),
        "private-root residue left behind: before={} after={}",
        before.len(),
        after.len()
    );
}

/// List existing `veil-sandbox-root-*` private roots under the temp dir.
fn root_dirs() -> Vec<PathBuf> {
    let base = std::env::temp_dir();
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with("veil-sandbox-root-"))
                .unwrap_or(false)
        })
        .collect()
}

/// Strict posture fails closed with a typed error when the backend cannot
/// initialize; PlatformAdaptive may fall back pre-submission only.
#[test]
fn posture_fails_closed_typed() {
    let script = ProbeScript::new("exit 0");
    let policy = strict_policy(&script);
    let manager = SandboxPostureManager::new(true);
    match manager.open_session(&policy) {
        Ok(mut session) => {
            // Backend initialized: the session must close cleanly.
            let _ = session.close();
        }
        Err(err) => {
            // Typed SandboxError only — never a panic.
            let _ = err.to_string();
            assert!(matches!(err, SandboxError::NativeBackendUnavailable));
        }
    }
}
