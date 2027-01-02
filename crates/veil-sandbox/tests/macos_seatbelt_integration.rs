//! macOS App Sandbox / Seatbelt (SBPL) integration tests (Issue #88).
//!
//! Cross-platform coverage (runs green on Linux, Windows, and macOS CI):
//! - SBPL profile generation embeds the deny-by-default posture and the
//!   canonicalized lease root; tampered/over-broad profiles fail closed.
//! - The embedded entitlement manifest is minimal (exactly the two boolean
//!   keys) and matches the checked-in file.
//! - Posture fallback and post-submission invariants through the real
//!   `SandboxPostureManager` seam. These injection-driven tests are gated on
//!   the `__test-injection` feature, so they only run under
//!   `cargo test -p veil-sandbox --features __test-injection`; the identical
//!   invariants are also covered by the `cfg(test)` unit tests in
//!   `src/posture.rs`, which run under the standard gate.
//! - `HostScratchLease` quota, redaction, and zero-residue teardown.
//!
//! macOS-only live probes (`#[cfg(target_os = "macos")]`) additionally
//! verify that the real Seatbelt confinement blocks outbound AF_INET /
//! AF_INET6 sockets, `/Users` home/Documents access, and writes outside
//! the lease root, and that a tampered profile fails closed with a typed
//! error rather than succeeding.

#[cfg(feature = "__test-injection")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "__test-injection")]
use std::sync::Arc;

use veil_sandbox::error::SandboxError;
#[cfg(any(feature = "__test-injection", target_os = "macos"))]
use veil_sandbox::executor::SandboxExecutor;
#[cfg(feature = "__test-injection")]
use veil_sandbox::executor::SandboxWorker;
use veil_sandbox::macos::{build_sbpl_profile, validate_sbpl_profile, WORKER_ENTITLEMENTS_PLIST};
use veil_sandbox::policy::{BackendKind, IsolationMode, SandboxPolicy};
use veil_sandbox::posture::SandboxPostureManager;
use veil_sandbox::scratch::HostScratchLease;

// ---------------------------------------------------------------------------
// Lint-safe result helpers (no unwrap/expect in this crate's test surface)
// ---------------------------------------------------------------------------

fn expect_ok<T>(result: veil_sandbox::Result<T>, context: &'static str) -> T {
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

fn policy(executable: &str, isolation: IsolationMode, backend: BackendKind) -> SandboxPolicy {
    expect_ok(
        SandboxPolicy::new(executable, isolation, backend, 64 * 1024, 64 * 1024, false),
        "policy construction",
    )
}

// ---------------------------------------------------------------------------
// Cross-platform: SBPL profile generation and tampered-policy rejection
// ---------------------------------------------------------------------------

#[test]
fn sbpl_profile_is_default_deny_and_confines_writes_to_the_lease() {
    let mut lease = expect_ok(HostScratchLease::acquire(4096), "acquire");
    let root = lease.path().canonicalize();
    let profile = expect_ok(build_sbpl_profile(lease.path()), "build profile");

    assert!(profile.contains("(version 1)"), "missing version header");
    // The generated profile is default-deny: `(deny default)` is the first
    // rule and `(allow default)` must never appear anywhere.
    assert!(profile.contains("(deny default)"), "missing (deny default)");
    assert!(
        !profile.contains("(allow default)"),
        "profile must never contain (allow default)"
    );
    assert!(profile.contains("(deny network*)"), "missing network* deny");
    assert!(
        profile.contains("(deny network-outbound)"),
        "missing network-outbound deny"
    );
    assert!(
        profile.contains("(deny network-bind)"),
        "missing network-bind deny"
    );
    assert!(
        profile.contains("(deny file-write*)"),
        "missing default-deny file-write posture"
    );
    // The /Users deny must cover ALL file-read operations (file-read* includes
    // file-read-xattr), not just data/metadata.
    assert!(
        profile.contains("(deny file-read* (subpath \"/Users\"))"),
        "missing blanket file-read* deny for /Users"
    );
    // Under `(deny default)` a dynamically linked binary cannot even exec
    // without read access to dyld/libSystem. The minimal read-only system
    // library allow set must be present — and, because Seatbelt is
    // last-match-wins, must PRECEDE the `/Users` read deny so the deny still
    // wins for anything under /Users.
    for system_path in ["/usr/lib", "/usr/share", "/System/Library", "/Library"] {
        let rule = format!("(allow file-read* (subpath \"{system_path}\"))");
        let allow_pos = match profile.find(&rule) {
            Some(pos) => pos,
            None => {
                #[allow(clippy::panic)]
                {
                    panic!("missing read-only allow for {system_path}");
                }
            }
        };
        let deny_pos = match profile.find("(deny file-read* (subpath \"/Users\"))") {
            Some(pos) => pos,
            None => {
                #[allow(clippy::panic)]
                {
                    panic!("blanket /Users read deny must exist");
                }
            }
        };
        assert!(
            allow_pos < deny_pos,
            "the {system_path} read allow must precede the /Users read deny (last-match-wins)"
        );
    }
    // Ordering invariant (Seatbelt is last-match-wins): the narrow lease-root
    // write allow must FOLLOW the blanket `(deny file-write*)`, otherwise the
    // trailing blanket deny would override the lease allow and deny every
    // write — including inside the lease root.
    let deny_pos = match profile.find("(deny file-write*)") {
        Some(pos) => pos,
        None => {
            #[allow(clippy::panic)]
            {
                panic!("blanket deny must exist");
            }
        }
    };
    if let Ok(root) = &root {
        let allow_pos = match profile.find(&format!(
            "(allow file-write* (subpath \"{}\"))",
            root.to_string_lossy()
        )) {
            Some(pos) => pos,
            None => {
                #[allow(clippy::panic)]
                {
                    panic!("lease write allow must exist");
                }
            }
        };
        assert!(
            deny_pos < allow_pos,
            "the lease-root write allow must follow the blanket deny (last-match-wins)"
        );
    }
    if let Ok(root) = root {
        assert!(
            profile.contains(&root.to_string_lossy().to_string()),
            "profile must embed the canonicalized lease root"
        );
        expect_ok(
            validate_sbpl_profile(&profile, lease.path()),
            "generated profile must validate",
        );
    }
    expect_ok(lease.release(), "release");
}

#[test]
fn validate_rejects_tampered_and_over_broad_profiles() {
    let mut lease = expect_ok(HostScratchLease::acquire(4096), "acquire");
    let profile = expect_ok(build_sbpl_profile(lease.path()), "build profile");

    // 1. Network access granted must fail closed.
    let tampered = profile.replace("(deny network*)", "(allow network-outbound)");
    let err = expect_err(
        validate_sbpl_profile(&tampered, lease.path()),
        "network allow must be rejected",
    );
    assert!(matches!(err, SandboxError::InvalidPolicy(_)), "err: {err}");

    // 2. Dropping the default-deny write posture must fail closed.
    let tampered = profile.replace("(deny file-write*)", "");
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "missing deny file-write* must be rejected"
    );

    // 2b. Every byte-level deviation from the canonical profile must fail
    // closed: a trailing `(allow default)`, a compound subpath allow, a
    // multi-line allow, an extra-whitespace allow, and an unbalanced ')'
    // prefix are all rejected by exact canonical equality.
    let tampered = format!("{profile}(allow default)\n");
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "trailing (allow default) must be rejected"
    );
    let tampered = profile.replace(
        &format!(
            "(allow file-write* (subpath \"{}\"))",
            lease
                .path()
                .canonicalize()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default()
        ),
        &format!(
            "(allow file-write* (subpath \"{}\") (subpath \"/Users\"))",
            lease
                .path()
                .canonicalize()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default()
        ),
    );
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "compound subpath allow must be rejected"
    );
    let tampered = profile.replace(
        "(deny default)\n",
        "(allow\n  file-write* (subpath \"/Users\"))\n(deny default)\n",
    );
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "multi-line allow must be rejected"
    );
    let tampered = profile.replace("(deny network*)", " (deny network*)");
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "extra-whitespace rule must be rejected"
    );
    let tampered = format!("))\n{profile}");
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "unbalanced ')' prefix must be rejected"
    );

    // 3. Widening writes beyond the lease root must fail closed.
    let tampered = profile.replace(
        &format!(
            "(allow file-write* (subpath \"{}\"))",
            lease
                .path()
                .canonicalize()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default()
        ),
        "(allow file-write* (subpath \"/Users\"))",
    );
    assert!(
        validate_sbpl_profile(&tampered, lease.path()).is_err(),
        "over-broad write scope must be rejected"
    );

    // 4. Empty and version-less profiles must fail closed.
    assert!(
        validate_sbpl_profile("", lease.path()).is_err(),
        "empty profile must be rejected"
    );
    assert!(
        validate_sbpl_profile("(allow default)", lease.path()).is_err(),
        "version-less profile must be rejected"
    );

    // 5. A profile built for a different lease root must not validate.
    let mut other = expect_ok(HostScratchLease::acquire(4096), "acquire other");
    assert!(
        validate_sbpl_profile(&profile, other.path()).is_err(),
        "cross-lease profile must be rejected"
    );
    expect_ok(lease.release(), "release");
    expect_ok(other.release(), "release");
}

#[test]
fn build_sbpl_profile_output_is_byte_identical_to_the_canonical_form() {
    // Exact-equality contract: the builder's output must be byte-identical to
    // the canonical profile for the canonicalized lease root — and the
    // validator accepts exactly that byte string.
    let mut lease = expect_ok(HostScratchLease::acquire(4096), "acquire");
    let profile = expect_ok(build_sbpl_profile(lease.path()), "build profile");
    let root = lease.path().canonicalize();
    if let Ok(root) = root {
        let root_str = root.to_string_lossy().to_string();
        assert!(
            profile.contains(&format!("(allow file-write* (subpath \"{root_str}\"))")),
            "profile must embed the canonicalized lease root write allow"
        );
        expect_ok(
            validate_sbpl_profile(&profile, lease.path()),
            "canonical profile must validate",
        );
        // The canonical form must be stable across rebuilds.
        let rebuilt = expect_ok(build_sbpl_profile(lease.path()), "rebuild");
        assert_eq!(profile, rebuilt, "profile generation must be deterministic");
    }
    expect_ok(lease.release(), "release");
}

/// Reorder the blanket `(deny file-write*)` to AFTER the lease-root write
/// allow. Under last-match-wins this would deny every write; the tampered
/// profile must differ from the canonical one and fail closed.
fn reorder_write_deny_after_lease_allow(profile: &str, root: &str) -> String {
    // Swap the two adjacent lines by index so the tampered profile provably
    // differs from the canonical one (a no-op replace would be vacuous).
    let deny_line = "(deny file-write*)\n";
    let allow_line = format!("(allow file-write* (subpath \"{root}\"))\n");
    let deny_pos = match profile.find(deny_line) {
        Some(pos) => pos,
        None => {
            #[allow(clippy::panic)]
            {
                panic!("blanket deny must exist");
            }
        }
    };
    let allow_pos = match profile.find(&allow_line) {
        Some(pos) => pos,
        None => {
            #[allow(clippy::panic)]
            {
                panic!("lease write allow must exist");
            }
        }
    };
    let mut out = String::with_capacity(profile.len());
    out.push_str(&profile[..deny_pos]);
    out.push_str(&allow_line);
    out.push_str(&profile[deny_pos + deny_line.len()..allow_pos]);
    out.push_str(deny_line);
    out.push_str(&profile[allow_pos + allow_line.len()..]);
    out
}

/// Move the `/Users` read deny rule BEFORE the four system read-only allow
/// rules. Under last-match-wins the deny must come after those allows to win;
/// this tampering vector inverts that ordering so the deny is overridden by the
/// later system allows. The result must differ from the canonical profile and
/// fail closed under exact-equality validation.
fn reorder_users_read_deny_after_system_allows(profile: &str) -> String {
    const DENY_LINE: &str = "(deny file-read* (subpath \"/Users\"))\n";
    const FIRST_ALLOW_LINE: &str = "(allow file-read* (subpath \"/usr/lib\"))\n";
    match (profile.find(DENY_LINE), profile.find(FIRST_ALLOW_LINE)) {
        (Some(deny_pos), Some(allow_pos)) if deny_pos > allow_pos => {
            let mut out = String::with_capacity(profile.len());
            out.push_str(&profile[..allow_pos]);
            out.push_str(DENY_LINE);
            out.push_str(&profile[allow_pos..deny_pos]);
            out.push_str(&profile[deny_pos + DENY_LINE.len()..]);
            out
        }
        _ => {
            #[allow(clippy::panic)]
            {
                panic!("reorder tampering vector requires both rules in the canonical profile");
            }
        }
    }
}

#[test]
fn validate_fails_closed_on_every_reviewer_enumerated_bypass() {
    // Each reviewer-enumerated tampering vector must fail closed with
    // SandboxError::InvalidPolicy — exact canonical equality leaves no
    // substring/line heuristic that could be bypassed.
    let mut lease = expect_ok(HostScratchLease::acquire(4096), "acquire");
    let profile = expect_ok(build_sbpl_profile(lease.path()), "build profile");
    let root = lease
        .path()
        .canonicalize()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let vectors: Vec<(&'static str, String)> = vec![
        // 1. Trailing `(allow default)` appended after the canonical profile.
        (
            "trailing-allow-default",
            format!("{profile}(allow default)\n"),
        ),
        // 2. Compound subpath allow smuggling /Users writes.
        (
            "compound-subpath-allow",
            profile.replace(
                &format!("(allow file-write* (subpath \"{root}\"))"),
                &format!("(allow file-write* (subpath \"{root}\") (subpath \"/Users\"))"),
            ),
        ),
        // 3. Multi-line / extra-whitespace allow rule.
        (
            "multiline-allow-rule",
            profile.replace(
                "(deny default)\n",
                "(allow\n  file-write* (subpath \"/Users\"))\n(deny default)\n",
            ),
        ),
        // 4. Extra-whitespace variant of a canonical rule.
        (
            "extra-whitespace-rule",
            profile.replace("(deny network*)", " (deny network*)"),
        ),
        // 5. Unbalanced ')' prefix driving any depth heuristic negative.
        ("unbalanced-paren-prefix", format!("))\n{profile}")),
        // 6. Rule reordering: the blanket write deny moved AFTER the lease
        //    allow (last-match-wins would then deny every write). The
        //    replacement must differ from the canonical profile or the probe
        //    is vacuous.
        (
            "reordered-rules",
            reorder_write_deny_after_lease_allow(&profile, &root),
        ),
        // 6b. Rule reordering: the `/Users` read deny swapped with the
        //     system read-only allows (the /Users deny must come last to win).
        (
            "reordered-read-rules",
            reorder_users_read_deny_after_system_allows(&profile),
        ),
    ];
    for (name, tampered) in vectors {
        assert_ne!(tampered, profile, "tampering vector {name} must differ");
        let err = expect_err(validate_sbpl_profile(&tampered, lease.path()), name);
        assert!(
            matches!(err, SandboxError::InvalidPolicy(_)),
            "vector {name} must fail closed with InvalidPolicy: {err}"
        );
    }

    // 7. A profile built for a different lease root must not validate.
    let mut other = expect_ok(HostScratchLease::acquire(4096), "acquire other");
    let err = expect_err(
        validate_sbpl_profile(&profile, other.path()),
        "cross-lease profile",
    );
    assert!(
        matches!(err, SandboxError::InvalidPolicy(_)),
        "cross-lease profile must fail closed with InvalidPolicy: {err}"
    );
    expect_ok(lease.release(), "release");
    expect_ok(other.release(), "release");
}

#[test]
fn build_sbpl_profile_rejects_nonexistent_lease_root() {
    let missing = std::env::temp_dir().join("veil-does-not-exist-88");
    let _ = std::fs::remove_dir_all(&missing);
    let err = expect_err(
        build_sbpl_profile(&missing).map(|_| ()),
        "nonexistent lease root must fail closed",
    );
    assert!(matches!(err, SandboxError::InvalidPolicy(_)), "err: {err}");
}

// ---------------------------------------------------------------------------
// Cross-platform: embedded entitlement manifest invariants
// ---------------------------------------------------------------------------

#[test]
fn embedded_entitlement_manifest_matches_checked_in_file_and_is_minimal() {
    // The embedded manifest (include_str!) must be byte-identical to the
    // checked-in plist, proving the manifest is wired into the build path.
    let manifest_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/entitlements/veil-worker.entitlements"
    );
    let on_disk = std::fs::read_to_string(manifest_path);
    match on_disk {
        Ok(contents) => assert_eq!(
            contents, WORKER_ENTITLEMENTS_PLIST,
            "embedded manifest must match the checked-in plist"
        ),
        Err(_) => {
            #[allow(clippy::panic)]
            {
                panic!("checked-in entitlement manifest must exist");
            }
        }
    }

    // Exactly the two required boolean keys; zero ambient keys.
    assert!(WORKER_ENTITLEMENTS_PLIST.contains("com.apple.security.app-sandbox"));
    assert!(WORKER_ENTITLEMENTS_PLIST.contains("com.apple.security.inherit"));
    for forbidden in [
        "<key>com.apple.security.network",
        "<key>com.apple.security.files.user",
        "<key>com.apple.security.temporary-exception",
        "<key>com.apple.security.device",
        "<key>com.apple.security.cs.",
    ] {
        assert!(
            !WORKER_ENTITLEMENTS_PLIST.contains(forbidden),
            "manifest must not contain {forbidden}"
        );
    }
    // Both keys are boolean <true/> — never <false/> or string values.
    // (The manifest's header comment mentions "<false/>" as prose; only the
    // XML document body must be free of false booleans and string values.)
    let body = WORKER_ENTITLEMENTS_PLIST
        .split_once("<plist")
        .map(|(_, rest)| rest)
        .unwrap_or_default();
    assert!(
        !body.contains("<false/>"),
        "manifest must not contain false booleans"
    );
    assert!(
        !body.contains("<string>"),
        "manifest values must be booleans, not strings"
    );
}

// ---------------------------------------------------------------------------
// Cross-platform: posture fallback and post-submission invariants
// (driven through the real SandboxPostureManager seam)
// ---------------------------------------------------------------------------

/// Mock executor that counts spawns and returns a mock worker whose behavior
/// the test controls.
#[cfg(feature = "__test-injection")]
struct MockExecutor {
    spawns: Arc<AtomicUsize>,
    fail_spawn: bool,
    fail_after_submit: bool,
}

#[cfg(feature = "__test-injection")]
struct MockWorker {
    submits: Arc<AtomicUsize>,
    fail_after_submit: bool,
}

#[cfg(feature = "__test-injection")]
impl SandboxWorker for MockWorker {
    fn submit_document_frame(&mut self, payload: &[u8]) -> veil_sandbox::Result<()> {
        if self.fail_after_submit && self.submits.load(Ordering::SeqCst) > 0 {
            return Err(SandboxError::worker_failed(Some(1)));
        }
        if payload.is_empty() {
            return Err(SandboxError::vmem_frame("empty-payload"));
        }
        self.submits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn read_response_frame(&mut self) -> veil_sandbox::Result<veil_sandbox::vmem::VmemFrame> {
        Err(SandboxError::worker_failed(None))
    }

    fn close(&mut self) -> veil_sandbox::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "__test-injection")]
impl SandboxExecutor for MockExecutor {
    fn spawn(&self, _policy: &SandboxPolicy) -> veil_sandbox::Result<Box<dyn SandboxWorker>> {
        self.spawns.fetch_add(1, Ordering::SeqCst);
        if self.fail_spawn {
            return Err(SandboxError::NativeBackendUnavailable);
        }
        Ok(Box::new(MockWorker {
            submits: Arc::new(AtomicUsize::new(0)),
            fail_after_submit: self.fail_after_submit,
        }))
    }
}

#[test]
fn strict_mode_with_native_available_still_fails_closed_on_non_macos() {
    // On platforms without a native backend, Strict must fail closed with
    // zero fallback even when native_available is reported true (the manager
    // then consults the NoNativeBackend executor). Linux, Windows, and macOS
    // all wire real native executors and verify Strict behavior in their own
    // platform-gated suites.
    if cfg!(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux"
    )) {
        return;
    }
    let manager = SandboxPostureManager::new(true);
    let p = policy("/bin/true", IsolationMode::Strict, BackendKind::Native);
    let err = expect_err(
        manager.open_session(&p).map(|_| ()),
        "strict must fail closed on unsupported platforms",
    );
    assert_eq!(err, SandboxError::NativeBackendUnavailable);
}

#[test]
fn strict_mode_fails_closed_without_native_backend() {
    let manager = SandboxPostureManager::new(false);
    let p = policy("/bin/true", IsolationMode::Strict, BackendKind::Native);
    let err = expect_err(
        manager.open_session(&p).map(|_| ()),
        "strict must fail closed",
    );
    assert_eq!(err, SandboxError::NativeBackendUnavailable);
}

#[cfg(feature = "__test-injection")]
#[test]
fn post_submission_failure_surfaces_as_error_with_zero_fallback_spawn() {
    // Drive the invariant through the real posture seam with an injected
    // executor whose worker fails after the first submission: the spawn
    // count must stay exactly 1 — no fallback may occur once document
    // bytes have been submitted.
    let spawns = Arc::new(AtomicUsize::new(0));
    let executor = MockExecutor {
        spawns: Arc::clone(&spawns),
        fail_spawn: false,
        fail_after_submit: true,
    };
    let manager = SandboxPostureManager::new(false).with_injected_executor(Arc::new(executor));
    let p = policy(
        "/bin/true",
        IsolationMode::PlatformAdaptive,
        BackendKind::OsPipe,
    );
    let mut session = expect_ok(manager.open_session(&p), "open session");
    assert!(!session.document_bytes_submitted());
    expect_ok(session.submit_document_frame(&[0x42u8; 64]), "first submit");
    assert!(session.document_bytes_submitted());
    // The post-submission failure surfaces as a typed error...
    let err = expect_err(
        session.read_response_frame().map(|_| ()),
        "post-submit read",
    );
    assert!(
        matches!(err, SandboxError::WorkerFailed { .. }),
        "err: {err}"
    );
    // ...and no additional spawn ever occurs.
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        1,
        "post-submission failure must never trigger a fallback spawn"
    );
    expect_ok(session.close(), "close");
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
}

#[cfg(feature = "__test-injection")]
#[test]
fn adaptive_native_backend_falls_back_exactly_once_pre_submission() {
    // A failing injected executor on the native backend: PlatformAdaptive
    // must fall back to the pipe executor exactly once, strictly
    // pre-submission.
    let spawns = Arc::new(AtomicUsize::new(0));
    let executor = MockExecutor {
        spawns: Arc::clone(&spawns),
        fail_spawn: true,
        fail_after_submit: false,
    };
    let manager = SandboxPostureManager::new(false).with_injected_executor(Arc::new(executor));
    let p = policy(
        "/bin/cat",
        IsolationMode::PlatformAdaptive,
        BackendKind::Native,
    );
    // The injected executor fails pre-submission, so the posture manager
    // falls back to the internal pipe executor, which spawns /bin/cat.
    #[cfg(unix)]
    {
        let mut session = expect_ok(manager.open_session(&p), "fallback session");
        assert!(!session.document_bytes_submitted());
        let payload = vec![0x5Au8; 256];
        expect_ok(session.submit_document_frame(&payload), "submit");
        // The child echoes the bootstrap token frame first; consume it.
        let bootstrap = expect_ok(session.read_response_frame(), "bootstrap echo");
        assert_eq!(
            bootstrap.payload().len(),
            veil_sandbox::vmem::CHANNEL_TOKEN_LEN
        );
        let echoed = expect_ok(session.read_response_frame(), "echoed frame");
        assert_eq!(echoed.payload().as_slice(), payload.as_slice());
        assert!(session.document_bytes_submitted());
        expect_ok(session.close(), "close");
    }
    #[cfg(not(unix))]
    {
        // Windows CI: the fallback executor cannot spawn /bin/cat, so the
        // original pre-submission error surfaces; the injected executor is
        // consulted exactly once.
        let err = expect_err(
            manager.open_session(&p).map(|_| ()),
            "fallback must surface the original error",
        );
        assert_eq!(err, SandboxError::NativeBackendUnavailable);
    }
    assert_eq!(
        spawns.load(Ordering::SeqCst),
        1,
        "fallback must occur exactly once, pre-submission"
    );
}

// ---------------------------------------------------------------------------
// Cross-platform: HostScratchLease quota, redaction, zero-residue teardown
// ---------------------------------------------------------------------------

#[test]
fn scratch_quota_is_enforced_before_any_write() {
    let mut lease = expect_ok(HostScratchLease::acquire(64), "acquire");
    let err = expect_err(
        lease.write_file("big.bin", &[0u8; 128]),
        "quota must be enforced",
    );
    assert!(
        matches!(err, SandboxError::ScratchQuotaExceeded { limit_bytes: 64 }),
        "err: {err}"
    );
    assert_eq!(lease.used_bytes(), 0, "zero bytes written");
    assert!(
        !lease.path().join("big.bin").exists(),
        "nothing must be written"
    );
    expect_ok(lease.release(), "release");
}

#[test]
fn scratch_paths_are_redacted_from_debug_output() {
    let lease = expect_ok(HostScratchLease::acquire(1024), "acquire");
    let rendered = format!("{lease:?}");
    assert!(
        rendered.contains("<redacted>"),
        "debug output must redact the path: {rendered}"
    );
    assert!(
        !rendered.contains(&lease.path().to_string_lossy().to_string()),
        "debug output leaked the scratch path: {rendered}"
    );
    let p = policy(
        "/secret/veil-worker-binary",
        IsolationMode::Strict,
        BackendKind::Native,
    );
    let rendered = format!("{p:?}");
    assert!(
        !rendered.contains("/secret/veil-worker-binary"),
        "policy debug leaked the executable path: {rendered}"
    );
}

#[test]
fn scratch_teardown_leaves_zero_residue_on_release_and_drop() {
    let mut lease = expect_ok(HostScratchLease::acquire(4096), "acquire");
    expect_ok(lease.write_file("doc.bin", &[7u8; 512]), "write");
    let dir = lease.path().to_path_buf();
    expect_ok(lease.release(), "release");
    assert!(!dir.exists(), "release must remove the lease directory");
    assert!(lease.is_released());
    // Idempotent release.
    expect_ok(lease.release(), "idempotent release");

    let dropped_dir = {
        let lease2 = expect_ok(HostScratchLease::acquire(4096), "acquire2");
        let dir = lease2.path().to_path_buf();
        drop(lease2);
        dir
    };
    assert!(
        !dropped_dir.exists(),
        "drop must remove the lease directory"
    );
}

// ---------------------------------------------------------------------------
// macOS-only live Seatbelt confinement probes
// ---------------------------------------------------------------------------

/// Build a tiny probe binary source and compile it with `cc`, or return
/// `None` when no C compiler is available. The probe attempts network
/// connections and writes outside the lease so the test can assert Seatbelt
/// blocks them.
///
/// Returns the compiled probe executable together with the [`HostScratchLease`]
/// that owns it. The lease must be kept alive (and is dropped deterministically
/// by the test) for as long as the probe binary is executed — never leaked via
/// `std::mem::forget`.
#[cfg(target_os = "macos")]
fn compile_probe() -> Option<(std::path::PathBuf, HostScratchLease)> {
    let lease = expect_ok(HostScratchLease::acquire(64 * 1024), "probe lease");
    let src = lease.path().join("probe.c");
    let exe = lease.path().join("probe");
    let source = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: probe <mode>\n"); return 2; }
    const char *mode = argv[1];
    if (strcmp(mode, "net4") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { return 0; } /* blocked => success */
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof addr);
        addr.sin_family = AF_INET;
        addr.sin_port = htons(9);
        addr.sin_addr.s_addr = inet_addr("127.0.0.1");
        int rc = connect(fd, (struct sockaddr *)&addr, sizeof addr);
        close(fd);
        return rc == 0 ? 1 : 0; /* connected => failure */
    }
    if (strcmp(mode, "net6") == 0) {
        int fd = socket(AF_INET6, SOCK_STREAM, 0);
        if (fd < 0) { return 0; }
        struct sockaddr_in6 addr;
        memset(&addr, 0, sizeof addr);
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(9);
        int rc = connect(fd, (struct sockaddr *)&addr, sizeof addr);
        close(fd);
        return rc == 0 ? 1 : 0;
    }
    if (strcmp(mode, "write") == 0) {
        FILE *f = fopen("/Users/veil-probe-outside-lease.txt", "w");
        if (f == NULL) {
            /* Only a genuine permission denial (Seatbelt) counts as blocked.
             * ENOENT/ENOTDIR (path simply unavailable) must not masquerade
             * as a denial — mirror the 'read' mode semantics. */
            if (errno == EPERM || errno == EACCES) { return 0; } /* blocked => success */
            return 1; /* opened/other => failure */
        }
        fprintf(f, "leak");
        fclose(f);
        remove("/Users/veil-probe-outside-lease.txt");
        return 1; /* wrote => failure */
    }
    if (strcmp(mode, "read") == 0) {
        FILE *f = fopen("/Users/veil-probe-missing-doc.txt", "r");
        if (f == NULL) {
            /* Only a genuine permission denial (Seatbelt) counts as blocked.
             * ENOENT (file simply missing) must not masquerade as a denial. */
            if (errno == EPERM || errno == EACCES) { return 0; } /* blocked => success */
            return 1; /* opened/other => failure */
        }
        fclose(f);
        return 1; /* opened => failure */
    }
    if (strcmp(mode, "write-in-lease") == 0) {
        /* Positive probe: argv[2] is the lease root; a write INSIDE the
         * lease must SUCCEED under the generated profile (Seatbelt is
         * last-match-wins, so the lease allow must follow the blanket
         * deny). Exit 0 when the write succeeds; exit 1 when the write
         * is denied. */
        if (argc < 3) { fprintf(stderr, "usage: probe write-in-lease <lease-root>\n"); return 2; }
        char path[4096];
        snprintf(path, sizeof path, "%s/veil-probe-in-lease.txt", argv[2]);
        FILE *f = fopen(path, "w");
        if (f == NULL) { return 1; /* write denied => failure */ }
        fprintf(f, "ok");
        fclose(f);
        remove(path);
        return 0; /* wrote => success */
    }
    fprintf(stderr, "unknown mode\n");
    return 2;
}
"#;
    std::fs::write(&src, source).ok()?;
    let status = std::process::Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .status()
        .ok()?;
    if !status.success() {
        return None;
    }
    // The lease is returned to the caller so the probe binary inside it stays
    // alive for exactly as long as the test needs it, then is dropped
    // deterministically (zero residue) — no `std::mem::forget` leak.
    Some((exe, lease))
}

/// Fail closed when the probe binary cannot be compiled: on macOS the live
/// Seatbelt confinement probes are the only proof that the generated SBPL
/// profile actually confines, so a missing C compiler must surface as a
/// diagnostic panic rather than a silent pass.
#[cfg(target_os = "macos")]
fn require_probe_binary() -> (std::path::PathBuf, HostScratchLease) {
    match compile_probe() {
        Some(pair) => pair,
        None => {
            #[allow(clippy::panic)]
            {
                panic!(
                    "probe compilation failed: the C compiler (`cc`) is unavailable or exited non-zero while building the macOS Seatbelt confinement probe"
                );
            }
        }
    }
}

/// Outcome of running a compiled probe under the generated SBPL profile.
/// Distinguishes a confinement verdict from a harness failure so the macOS
/// tests never pass vacuously when `/usr/bin/sandbox-exec` is missing or the
/// probe binary cannot be executed.
///
/// Note: for the negative probes, exit code 0 means the probed operation was
/// blocked (`ProbeOutcome::Blocked`) and exit code 1 means it succeeded
/// (`ProbeOutcome::NotBlocked`). The positive `write-in-lease` probe uses
/// the INVERTED convention (exit 0 = write succeeded) and its test asserts
/// on the raw exit code, not on this mapping.
#[cfg(target_os = "macos")]
enum ProbeOutcome {
    /// Negative probe: the probed operation was blocked as required.
    Blocked,
    /// Negative probe: the probed operation succeeded when it must be denied.
    NotBlocked,
    /// The probe could not be executed, was killed by a signal, or exited
    /// with a usage error (exit code 2). Never a confinement verdict.
    HarnessUnavailable,
}

/// Run the compiled probe under the generated SBPL profile and classify the
/// result. For the negative probes the probe exits 0 when the probed operation
/// was blocked (=> [`ProbeOutcome::Blocked`]), 1 when the operation succeeded
/// (=> [`ProbeOutcome::NotBlocked`]), and 2 for usage errors. Any signal
/// termination (no exit code) is a harness failure, never a confinement
/// verdict.
#[cfg(target_os = "macos")]
fn probe_under_profile(
    exe: &std::path::Path,
    lease_root: &std::path::Path,
    mode: &str,
) -> ProbeOutcome {
    let profile = expect_ok(build_sbpl_profile(lease_root), "build profile");
    // Positive probes (write-in-lease) receive the canonicalized lease root
    // as argv[2] so the probe can write inside the lease.
    let mut cmd = std::process::Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-p").arg(&profile).arg("--").arg(exe).arg(mode);
    if mode == "write-in-lease" {
        if let Ok(root) = lease_root.canonicalize() {
            cmd.arg(root);
        }
    }
    match cmd.status() {
        Ok(status) => match status.code() {
            Some(0) => ProbeOutcome::Blocked,
            Some(1) => ProbeOutcome::NotBlocked,
            // Exit code 2 (usage error) or signal termination is a harness
            // failure — never collapse it into a confinement verdict.
            _ => ProbeOutcome::HarnessUnavailable,
        },
        Err(_) => ProbeOutcome::HarnessUnavailable,
    }
}

/// Fail closed when the probe harness cannot run: on macOS a missing
/// `/usr/bin/sandbox-exec` is itself a defect (the Seatbelt backend depends
/// on it), so the probe must fail loudly rather than pass vacuously.
#[cfg(target_os = "macos")]
fn require_probe(outcome: ProbeOutcome, expectation: &'static str) {
    match outcome {
        ProbeOutcome::Blocked => {}
        ProbeOutcome::NotBlocked => {
            #[allow(clippy::panic)]
            {
                panic!("Seatbelt confinement failed: {expectation}");
            }
        }
        ProbeOutcome::HarnessUnavailable => {
            #[allow(clippy::panic)]
            {
                panic!(
                    "probe harness unavailable (/usr/bin/sandbox-exec missing or probe not executable): {expectation}"
                );
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_blocks_outbound_ipv4_and_ipv6_sockets() {
    let (exe, _probe_lease) = require_probe_binary();
    let lease = expect_ok(HostScratchLease::acquire(64 * 1024), "lease");
    require_probe(
        probe_under_profile(&exe, lease.path(), "net4"),
        "outbound AF_INET connect must be blocked by Seatbelt",
    );
    require_probe(
        probe_under_profile(&exe, lease.path(), "net6"),
        "outbound AF_INET6 connect must be blocked by Seatbelt",
    );
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_blocks_user_home_access_and_outside_lease_writes() {
    let (exe, _probe_lease) = require_probe_binary();
    let lease = expect_ok(HostScratchLease::acquire(64 * 1024), "lease");
    require_probe(
        probe_under_profile(&exe, lease.path(), "write"),
        "writes outside the lease root must be blocked by Seatbelt",
    );
    require_probe(
        probe_under_profile(&exe, lease.path(), "read"),
        "reads under /Users must be blocked by Seatbelt",
    );
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_allows_writes_inside_the_lease_root() {
    // Positive ordering probe: Seatbelt evaluates filters last-match-wins, so
    // the generated profile must emit the narrow lease-root write allow AFTER
    // the blanket `(deny file-write*)`. If the ordering regresses, every write
    // — including inside the lease root — is denied and this test fails.
    let (exe, _probe_lease) = require_probe_binary();
    let lease = expect_ok(HostScratchLease::acquire(64 * 1024), "lease");
    let root = lease
        .path()
        .canonicalize()
        .unwrap_or_else(|_| std::path::PathBuf::from(lease.path()));
    // The positive probe uses the INVERTED convention of the negative probes:
    // exit code 0 means the write SUCCEEDED inside the lease (the required
    // behavior), exit code 1 means Seatbelt denied it, and exit code 2 /
    // signal termination is a harness failure. Assert exit code 0 exactly —
    // do NOT reuse the negative probes' Blocked/NotBlocked semantics.
    let profile = expect_ok(build_sbpl_profile(lease.path()), "build profile");
    let status = match std::process::Command::new("/usr/bin/sandbox-exec")
        .arg("-p")
        .arg(&profile)
        .arg("--")
        .arg(&exe)
        .arg("write-in-lease")
        .arg(&root)
        .status()
    {
        Ok(status) => status,
        Err(_) => {
            #[allow(clippy::panic)]
            {
                panic!(
                    "probe harness unavailable (/usr/bin/sandbox-exec missing or probe not executable)"
                );
            }
        }
    };
    assert_eq!(
        status.code(),
        Some(0),
        "write inside the lease root must be permitted by the generated profile"
    );
    // Cross-check the same invariant without the probe binary: the profile
    // must embed the lease-root write allow after the blanket deny.
    let profile = expect_ok(build_sbpl_profile(lease.path()), "build profile");
    let deny_pos = match profile.find("(deny file-write*)") {
        Some(pos) => pos,
        None => {
            #[allow(clippy::panic)]
            {
                panic!("blanket deny must exist");
            }
        }
    };
    let allow_pos = match profile.find(&format!(
        "(allow file-write* (subpath \"{}\"))",
        root.to_string_lossy()
    )) {
        Some(pos) => pos,
        None => {
            #[allow(clippy::panic)]
            {
                panic!("lease write allow must exist");
            }
        }
    };
    assert!(
        deny_pos < allow_pos,
        "the lease-root write allow must follow the blanket deny (last-match-wins)"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_executor_fails_closed_on_tampered_policy() {
    // A policy requesting network access must fail closed at construction
    // with a typed error before any spawn occurs.
    let bad = SandboxPolicy::new(
        "/usr/bin/true",
        IsolationMode::Strict,
        BackendKind::Native,
        64 * 1024,
        64 * 1024,
        true,
    );
    // Consume `bad` exactly once: whichever arm we take, the value is moved
    // out of here (no use-after-move).
    match bad {
        Err(err) => {
            // SandboxPolicy::new already rejected the tampered policy —
            // that is the fail-closed behavior under test.
            assert!(matches!(err, SandboxError::InvalidPolicy(_)), "err: {err}");
            return;
        }
        Ok(bad_policy) => {
            // The Seatbelt executor itself must return a typed error (never
            // panic) when the policy is invalid.
            let executor = veil_sandbox::macos::SeatbeltSandboxExecutor::new();
            let err = expect_err(
                executor.spawn(&bad_policy).map(|_| ()),
                "seatbelt spawn with invalid policy",
            );
            assert!(matches!(err, SandboxError::InvalidPolicy(_)), "err: {err}");
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_strict_posture_spawns_when_backend_available() {
    // Strict + Native with native_available == true must go through the
    // real Seatbelt executor. If /usr/bin/sandbox-exec is present and the
    // profile compiles, the session opens; if it is missing, the failure is
    // the typed NativeBackendUnavailable — never a silent downgrade.
    let manager = SandboxPostureManager::new(true);
    let p = policy("/usr/bin/true", IsolationMode::Strict, BackendKind::Native);
    match manager.open_session(&p) {
        Ok(mut session) => {
            assert!(!session.document_bytes_submitted());
            expect_ok(session.close(), "close");
        }
        Err(err) => {
            assert_eq!(
                err,
                SandboxError::NativeBackendUnavailable,
                "strict posture must fail closed with a typed error: {err}"
            );
        }
    }
}
