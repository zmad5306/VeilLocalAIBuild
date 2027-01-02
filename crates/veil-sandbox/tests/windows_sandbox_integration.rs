//! Windows-only integration tests for `AppContainerSandboxExecutor`,
//! `AppContainerLaunchConfig`, protected-DACL `HostScratchLease`,
//! `HiddenDesktop`, `JobObject`, and `SandboxPostureManager` integration.
//!
//! Gated with `#![cfg(target_os = "windows")]` so Linux and macOS builds stay
//! clean while `windows-latest` CI executes every assertion against real Win32
//! primitives and `x86_64-pc-windows-msvc` cross-checks compile-time seams.

#![cfg(target_os = "windows")]

use veil_sandbox::error::SandboxError;
use veil_sandbox::executor::SandboxExecutor;
use veil_sandbox::policy::{BackendKind, IsolationMode, SandboxPolicy, MAX_FRAME_BYTES};
use veil_sandbox::posture::SandboxPostureManager;
use veil_sandbox::scratch::HostScratchLease;
use veil_sandbox::windows::ffi::{
    apply_session_scratch_dacl, audit_path_dacl, current_user_sid_string, AppContainerProfile,
    HiddenDesktop, JobObject,
};
use veil_sandbox::windows::{
    AppContainerLaunchConfig, AppContainerSandboxExecutor, DEFAULT_WORKER_ACTIVE_PROCESS_LIMIT,
    DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
};

macro_rules! expect_ok {
    ($value:expr, $context:expr) => {
        match $value {
            Ok(value) => value,
            Err(err) => {
                #[allow(clippy::panic)]
                {
                    panic!("expected success ({}): {}", $context, err);
                }
            }
        }
    };
}

macro_rules! expect_err {
    ($value:expr, $context:expr) => {
        match $value {
            Err(err) => err,
            Ok(_) => {
                #[allow(clippy::panic)]
                {
                    panic!("expected an error: {}", $context);
                }
            }
        }
    };
}

fn scratch_dir_count() -> usize {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return 0;
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("veil-scratch-")
        })
        .count()
}

fn policy(executable: &str, isolation: IsolationMode, backend: BackendKind) -> SandboxPolicy {
    expect_ok!(
        SandboxPolicy::new(
            executable,
            isolation,
            backend,
            MAX_FRAME_BYTES,
            64 * 1024,
            false
        ),
        "valid policy"
    )
}

#[test]
fn launch_config_maps_all_policy_fields_and_redacts_executable() {
    let p = policy(
        r"C:\secret\veil-lok-worker.exe",
        IsolationMode::Strict,
        BackendKind::Native,
    );
    let config = expect_ok!(
        AppContainerLaunchConfig::from_policy(
            &p,
            DEFAULT_WORKER_MEMORY_LIMIT_BYTES,
            DEFAULT_WORKER_ACTIVE_PROCESS_LIMIT,
        ),
        "launch config"
    );
    assert_eq!(config.executable.to_string_lossy(), p.executable());
    assert_eq!(config.isolation, IsolationMode::Strict);
    assert_eq!(config.backend, BackendKind::Native);
    assert_eq!(config.max_frame_bytes, MAX_FRAME_BYTES);
    assert_eq!(config.max_scratch_bytes, 64 * 1024);
    assert_eq!(config.max_memory_bytes, DEFAULT_WORKER_MEMORY_LIMIT_BYTES);
    assert_eq!(
        config.max_active_processes,
        DEFAULT_WORKER_ACTIVE_PROCESS_LIMIT
    );

    let debug = format!("{config:?}");
    assert!(debug.contains("<redacted>"), "debug: {debug}");
    assert!(
        !debug.contains("veil-lok-worker.exe"),
        "debug leaked executable path: {debug}"
    );
}

#[test]
fn launch_config_and_executor_reject_zero_job_limits() {
    let p = policy(
        r"C:\Windows\System32\cmd.exe",
        IsolationMode::Strict,
        BackendKind::Native,
    );
    assert_eq!(
        expect_err!(
            AppContainerLaunchConfig::from_policy(&p, 0, 1),
            "zero memory limit"
        ),
        SandboxError::InvalidPolicy("job-memory-limit-zero")
    );
    assert_eq!(
        expect_err!(
            AppContainerLaunchConfig::from_policy(&p, 1024 * 1024, 0),
            "zero active process limit"
        ),
        SandboxError::InvalidPolicy("job-active-process-limit-zero")
    );
    assert_eq!(
        expect_err!(
            AppContainerSandboxExecutor::with_limits(0, 1),
            "executor zero memory limit"
        ),
        SandboxError::InvalidPolicy("job-memory-limit-zero")
    );
    assert_eq!(
        expect_err!(
            AppContainerSandboxExecutor::with_limits(1024 * 1024, 0),
            "executor zero process limit"
        ),
        SandboxError::InvalidPolicy("job-active-process-limit-zero")
    );
}

#[test]
fn host_scratch_lease_has_owner_only_protected_dacl_and_cleans_up() {
    let owner_sid = expect_ok!(current_user_sid_string(), "current user sid");
    let before = scratch_dir_count();
    let dir = {
        let mut lease = expect_ok!(HostScratchLease::acquire(4096), "acquire lease");
        let audit = expect_ok!(audit_path_dacl(lease.path()), "audit lease dacl");
        assert!(audit.dacl_present, "DACL must be present");
        assert!(audit.dacl_protected, "DACL must be protected");
        assert_eq!(audit.inherited_ace_count, 0, "zero inherited ACEs");
        assert_eq!(audit.ace_count, 1, "exactly one ACE (owner only)");
        assert_eq!(audit.trustee_sids, vec![owner_sid.clone()]);

        expect_ok!(lease.write_file("secret.bin", &[0x5Au8; 128]), "write");
        let file_path = expect_ok!(lease.resolve("secret.bin"), "resolve");
        let file_audit = expect_ok!(audit_path_dacl(&file_path), "audit file dacl");
        assert!(file_audit.dacl_protected, "file DACL must be protected");
        assert_eq!(file_audit.inherited_ace_count, 0, "zero inherited ACEs");
        assert_eq!(file_audit.trustee_sids, vec![owner_sid]);

        let path = lease.path().to_path_buf();
        expect_ok!(lease.release(), "release");
        path
    };
    assert!(!dir.exists(), "lease dir must be removed after release");
    assert!(scratch_dir_count() <= before);
}

#[test]
fn host_scratch_lease_cleans_up_on_panic_unwind() {
    // Capture the exact lease directory before panicking, then prove that
    // `HostScratchLease::drop` removes it during stack unwinding — no
    // explicit `drop(lease)` and no global scratch-dir count deltas.
    let captured: std::sync::Arc<std::sync::OnceLock<std::path::PathBuf>> =
        std::sync::Arc::new(std::sync::OnceLock::new());
    let captured_inner = std::sync::Arc::clone(&captured);
    let panicked = std::panic::catch_unwind(move || {
        let mut lease = expect_ok!(HostScratchLease::acquire(4096), "acquire");
        expect_ok!(lease.write_file("doc.bin", &[0xAAu8; 64]), "write");
        let _ = captured_inner.set(lease.path().to_path_buf());
        // No explicit drop: `HostScratchLease::drop` must run during
        // stack unwinding and remove the exact directory.
        #[allow(clippy::panic)]
        {
            panic!("simulated worker panic");
        }
    });
    assert!(panicked.is_err());
    let dir = captured.get().unwrap_or_else(|| {
        #[allow(clippy::panic)]
        {
            panic!("lease path must be captured before the panic")
        }
    });
    assert!(
        !dir.exists(),
        "lease dir {} must be removed during unwinding",
        dir.display()
    );
}

#[test]
fn app_container_profile_hidden_desktop_and_job_object_primitives() {
    let profile_a = expect_ok!(
        AppContainerProfile::create("VeilTestProfile-A"),
        "profile A"
    );
    let profile_b = expect_ok!(
        AppContainerProfile::create("VeilTestProfile-B"),
        "profile B"
    );
    let sid_a = expect_ok!(profile_a.sid().to_sddl_string(), "sid A");
    let sid_b = expect_ok!(profile_b.sid().to_sddl_string(), "sid B");
    assert!(sid_a.starts_with("S-1-15-2-"), "unexpected SID: {sid_a}");
    assert!(sid_b.starts_with("S-1-15-2-"), "unexpected SID: {sid_b}");
    assert_ne!(sid_a, sid_b, "sessions must get distinct AppContainer SIDs");

    let lease = expect_ok!(HostScratchLease::acquire(4096), "session lease");
    expect_ok!(
        apply_session_scratch_dacl(lease.path(), &profile_a),
        "apply session scratch dacl"
    );
    let owner_sid = expect_ok!(current_user_sid_string(), "owner sid");
    let audit = expect_ok!(audit_path_dacl(lease.path()), "audit session dacl");
    assert!(audit.dacl_present && audit.dacl_protected);
    assert_eq!(audit.inherited_ace_count, 0);
    assert_eq!(audit.ace_count, 2);
    assert!(audit.trustee_sids.contains(&owner_sid));
    assert!(audit.trustee_sids.contains(&sid_a));

    let desktop = expect_ok!(HiddenDesktop::create("VeilTestHiddenDesktop"), "desktop");
    assert!(!desktop.raw().is_null());

    assert_eq!(
        expect_err!(JobObject::create(0, 1), "zero memory"),
        SandboxError::NativeSandbox("job_object_limits")
    );
    assert_eq!(
        expect_err!(JobObject::create(16 * 1024 * 1024, 0), "zero procs"),
        SandboxError::NativeSandbox("job_object_limits")
    );
    let _job = expect_ok!(JobObject::create(64 * 1024 * 1024, 1), "job object");
}

#[test]
fn strict_posture_fails_closed_when_native_unavailable_or_spawn_fails() {
    let unavailable = SandboxPostureManager::new(false);
    let p = policy(
        r"C:\nonexistent\veil-lok-worker.exe",
        IsolationMode::Strict,
        BackendKind::Native,
    );
    assert_eq!(
        expect_err!(unavailable.open_session(&p), "strict unavailable"),
        SandboxError::NativeBackendUnavailable
    );

    let before = scratch_dir_count();
    let available = SandboxPostureManager::new(true);
    let err = expect_err!(available.open_session(&p), "strict spawn failure");
    assert_eq!(err, SandboxError::NativeSandbox("process_spawn"));
    assert!(
        scratch_dir_count() <= before,
        "failed strict spawn must leave zero residual scratch dirs"
    );
}

#[test]
fn adaptive_posture_fails_cleanly_pre_submission_when_fallback_cannot_spawn() {
    let before = scratch_dir_count();
    let manager = SandboxPostureManager::new(true);
    let p = policy(
        r"C:\nonexistent\veil-lok-worker.exe",
        IsolationMode::PlatformAdaptive,
        BackendKind::Native,
    );
    let err = expect_err!(manager.open_session(&p), "both native and fallback fail");
    assert_eq!(err, SandboxError::NativeSandbox("process_spawn"));
    assert!(
        scratch_dir_count() <= before,
        "failed adaptive startup must leave zero residual scratch dirs"
    );
}

#[cfg(feature = "__test-injection")]
#[test]
fn adaptive_posture_falls_back_pre_submission_only() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use veil_sandbox::error::Result;
    use veil_sandbox::executor::SandboxWorker;
    use veil_sandbox::vmem::VmemFrame;

    struct PostSubmitFailWorker;
    impl SandboxWorker for PostSubmitFailWorker {
        fn submit_document_frame(&mut self, _payload: &[u8]) -> Result<()> {
            Ok(())
        }

        fn read_response_frame(&mut self) -> Result<VmemFrame> {
            Err(SandboxError::worker_failed(Some(1)))
        }

        fn close(&mut self) -> Result<()> {
            Ok(())
        }
    }

    struct CountingExecutor(Arc<AtomicUsize>);
    impl SandboxExecutor for CountingExecutor {
        fn spawn(&self, _policy: &SandboxPolicy) -> Result<Box<dyn SandboxWorker>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(PostSubmitFailWorker))
        }
    }

    let spawns = Arc::new(AtomicUsize::new(0));
    let manager = SandboxPostureManager::new(true)
        .with_injected_executor(Arc::new(CountingExecutor(Arc::clone(&spawns))));
    let p = policy(
        r"C:\nonexistent\veil-lok-worker.exe",
        IsolationMode::PlatformAdaptive,
        BackendKind::Native,
    );
    let mut session = expect_ok!(manager.open_session(&p), "open session");
    expect_ok!(session.submit_document_frame(b"doc-bytes"), "submit");
    assert!(session.document_bytes_submitted());
    assert!(matches!(
        expect_err!(session.read_response_frame(), "post-submit failure"),
        SandboxError::WorkerFailed { .. }
    ));
    assert_eq!(spawns.load(Ordering::SeqCst), 1);
    expect_ok!(session.close(), "close");
}

#[test]
fn app_container_executor_spawns_isolated_worker_and_cleans_up() {
    let before = scratch_dir_count();
    let executor = AppContainerSandboxExecutor::new();
    let p = policy(
        r"C:\Windows\System32\cmd.exe",
        IsolationMode::Strict,
        BackendKind::Native,
    );
    let mut worker = expect_ok!(executor.spawn(&p), "spawn cmd.exe in AppContainer");
    assert!(worker.child_pid().unwrap_or(0) > 0);
    expect_ok!(worker.close(), "close worker");
    expect_ok!(worker.close(), "idempotent close");
    assert!(
        scratch_dir_count() <= before,
        "worker close must remove scratch directory"
    );
}
