//! macOS App Sandbox / Seatbelt (SBPL) confinement backend.
//!
//! This module implements the [`SandboxExecutor`] / [`SandboxWorker`] seams
//! for `BackendKind::Native` on macOS using **zero unsafe code**: the worker
//! is launched through `/usr/bin/sandbox-exec -p <profile> -- <executable>`
//! via `std::process::Command` under `#[cfg(target_os = "macos")]`.
//!
//! Pure-Rust SBPL helpers ([`build_sbpl_profile`], [`validate_sbpl_profile`])
//! and the embedded entitlement manifest ([`WORKER_ENTITLEMENTS_PLIST`]) are
//! available on every platform so the profile surface is unit-tested on Linux
//! and Windows CI runners without Apple tooling.
//!
//! The generated profile is **default-deny**: `(deny default)` is the first
//! rule, followed by a minimal explicit runtime allow set (process exec, Mach
//! lookups, sysctl reads, self-targeted signals, and read-only access to the
//! system dynamic-library paths — dyld/libSystem — so a dynamically linked
//! worker can exec at all under `(deny default)`), and then the blanket
//! network, `/Users` read, and file-write denies. The narrow lease-root
//! allows are emitted LAST because Seatbelt is last-match-wins; the `/Users`
//! read deny still wins over the system read-only allows because it is
//! emitted after them.
//!
//! # Intentional trade-off
//!
//! `(allow process-exec)` and `(allow mach-lookup)` are deliberately
//! **unscoped** (any executable, any Mach service). Scoping them to exact
//! paths/service names is deferred until the real `veil-lok-worker` macOS CI
//! harness can validate a tightened rule set against actual dyld/libSystem
//! behavior; leaving them unscoped keeps the worker able to exec at all under
//! `(deny default)` without risking a fail-closed lockout on Apple toolchain
//! drift. The high-risk surfaces — `network*`, all `file-write*` outside the
//! lease root, and `/Users` reads — remain denied regardless.

use std::path::{Path, PathBuf};

use crate::error::{Result, SandboxError};
#[cfg(target_os = "macos")]
use crate::policy::SandboxPolicy;
#[cfg(target_os = "macos")]
use crate::scratch::HostScratchLease;
#[cfg(target_os = "macos")]
use crate::vmem::VmemChannel;

/// The minimal macOS App Sandbox entitlement manifest for the isolated
/// document worker, embedded into the build via `include_str!` so the
/// checked-in plist at `crates/veil-sandbox/entitlements/veil-worker.entitlements`
/// is wired into the macOS build path (never dead config).
///
/// Invariant (enforced fail-closed by `scripts/verify-macos-entitlements.sh`):
/// exactly two boolean `<true/>` keys — `com.apple.security.app-sandbox` and
/// `com.apple.security.inherit`. Zero `network.*`, `files.user-*`,
/// `temporary-exception.*`, `device.*`, or `cs.*` keys.
pub const WORKER_ENTITLEMENTS_PLIST: &str =
    include_str!("../../entitlements/veil-worker.entitlements");

/// Escape a value destined for an SBPL `(subpath "...")` string literal.
///
/// Rejects NUL and rejects/replaces nothing silently: control characters,
/// quotes, and backslashes are escaped with backslash sequences so a hostile
/// lease path can never terminate the SBPL string literal early.
fn escape_sbpl_string(value: &str) -> Result<String> {
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '\0' => return Err(SandboxError::invalid_policy("nul-in-sbpl-path")),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                // Escape any remaining control character as \xNN so it can
                // never smuggle SBPL syntax into the profile. Control
                // characters are always < 0x20, so the conversion is total;
                // `try_from` keeps it that way without a lint suppression.
                let byte = u8::try_from(u32::from(c))
                    .map_err(|_| SandboxError::invalid_policy("control-char-out-of-range"))?;
                out.push_str(&format!("\\x{byte:02x}"));
            }
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Reject values that must never appear in the SBPL profile at all.
fn reject_unsafe_sbpl_value(value: &str) -> Result<()> {
    if value.contains('\0') {
        return Err(SandboxError::invalid_policy("nul-in-sbpl-path"));
    }
    if value.contains('"') || value.contains('\\') || value.contains('(') || value.contains(')') {
        return Err(SandboxError::invalid_policy("sbpl-syntax-in-path"));
    }
    if value.chars().any(char::is_control) {
        return Err(SandboxError::invalid_policy("control-char-in-sbpl-path"));
    }
    Ok(())
}

/// Canonicalize the lease root for embedding in the SBPL profile.
///
/// The profile restricts writes to the canonicalized lease root, so the path
/// must exist and be resolvable to a real, absolute directory before it is
/// embedded.
fn canonical_lease_root(lease_root: &Path) -> Result<PathBuf> {
    let canonical = lease_root
        .canonicalize()
        .map_err(|_| SandboxError::invalid_policy("lease-root-not-canonicalizable"))?;
    if !canonical.is_dir() {
        return Err(SandboxError::invalid_policy("lease-root-not-a-directory"));
    }
    let raw = canonical
        .to_str()
        .ok_or_else(|| SandboxError::invalid_policy("lease-root-not-utf8"))?;
    reject_unsafe_sbpl_value(raw)?;
    Ok(canonical)
}

/// Build the canonical Seatbelt (SBPL) confinement profile for a document
/// worker whose scratch lease root canonicalizes to `root_escaped` (already
/// SBPL-escaped).
///
/// The profile is **default-deny**: `(deny default)` is the first rule, so
/// every operation is denied unless an explicit allow below grants it. The
/// minimal runtime allow set covers only what a sandboxed child needs to
/// exec and run (`process-exec`, `mach-lookup`, `sysctl-read`,
/// self-targeted signals, and read-only access to the system dynamic-library
/// paths `/usr/lib`, `/usr/share`, `/System/Library`, and `/Library` so
/// dyld/libSystem can be mapped by a dynamically linked worker). Network
/// operations, `/Users` reads, and all file writes outside the canonicalized
/// [`HostScratchLease`](crate::HostScratchLease) root remain denied.
fn canonical_profile(root_escaped: &str) -> String {
    // Rule ORDERING is security-critical: Seatbelt evaluates filters with
    // last-match-wins, so the default-deny posture must be emitted FIRST and
    // the narrow lease-root allows LAST. A trailing blanket `(deny file-write*)`
    // after the lease allow would override it and deny every write — including
    // inside the lease root.
    format!(
        r#"(version 1)
(deny default)
(allow process-exec)
(allow mach-lookup)
(allow sysctl-read)
(allow signal (target self))
(allow file-read* (subpath "/usr/lib"))
(allow file-read* (subpath "/usr/share"))
(allow file-read* (subpath "/System/Library"))
(allow file-read* (subpath "/Library"))
(deny network*)
(deny network-outbound)
(deny network-bind)
(deny file-read* (subpath "/Users"))
(deny file-write*)
(allow file-write* (subpath "{root_escaped}"))
(allow file-read-data file-read-metadata (subpath "{root_escaped}"))
"#
    )
}

/// Build the Seatbelt (SBPL) confinement profile for a document worker.
///
/// The generated profile is version 1, denies by default (`(deny default)`),
/// denies all network operations (`network*`, `network-outbound`,
/// `network-bind`), denies reading under `/Users`, and restricts all writes
/// to the canonicalized [`HostScratchLease`](crate::HostScratchLease) root.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] when the lease root cannot be
/// canonicalized or contains characters that could smuggle SBPL syntax.
pub fn build_sbpl_profile(lease_root: &Path) -> Result<String> {
    let root = canonical_lease_root(lease_root)?;
    let root_str = escape_sbpl_string(&root.to_string_lossy())?;
    let profile = canonical_profile(&root_str);
    validate_sbpl_profile(&profile, lease_root)?;
    Ok(profile)
}

/// Validate that an SBPL profile is byte-identical to the exact canonical
/// policy this crate generates for `lease_root`.
///
/// The check is exact canonical equality against
/// [`canonical_profile`]: any deviation — a trailing `(allow default)`, a
/// compound subpath allow, a multi-line or extra-whitespace rule, an
/// unbalanced paren, a reordered rule, or a profile built for a different
/// lease root — fails closed with
/// [`SandboxError::InvalidPolicy`]. This eliminates every substring/line
/// heuristic bypass a prefix-based check could suffer.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] when the profile is not the
/// canonical profile for `lease_root`.
pub fn validate_sbpl_profile(profile: &str, lease_root: &Path) -> Result<()> {
    let root = canonical_lease_root(lease_root)?;
    let root_escaped = escape_sbpl_string(&root.to_string_lossy())?;
    if profile == canonical_profile(&root_escaped) {
        return Ok(());
    }
    Err(SandboxError::invalid_policy("sbpl-profile-not-canonical"))
}

/// macOS Seatbelt executor: launches document workers under an SBPL profile
/// via `/usr/bin/sandbox-exec`.
///
/// Fails closed with [`SandboxError::NativeBackendUnavailable`] when
/// `/usr/bin/sandbox-exec` is missing or the SBPL profile cannot be compiled
/// — never silently downgrades to a weaker isolation posture.
#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeatbeltSandboxExecutor;

#[cfg(target_os = "macos")]
impl SeatbeltSandboxExecutor {
    /// Construct the Seatbelt executor.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "macos")]
impl crate::executor::SandboxExecutor for SeatbeltSandboxExecutor {
    fn spawn(&self, policy: &SandboxPolicy) -> Result<Box<dyn crate::executor::SandboxWorker>> {
        policy.validate()?;
        let sandbox_exec = Path::new("/usr/bin/sandbox-exec");
        if !sandbox_exec.is_file() {
            return Err(SandboxError::NativeBackendUnavailable);
        }
        let mut lease = HostScratchLease::acquire(policy.max_scratch_bytes())?;
        let profile = match build_sbpl_profile(lease.path()) {
            Ok(profile) => profile,
            Err(err) => {
                let _ = lease.release();
                return Err(err);
            }
        };
        let child = std::process::Command::new(sandbox_exec)
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .arg(policy.executable())
            .env_clear()
            .current_dir(lease.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(_) => {
                // Startup failure: leave zero residue before surfacing it.
                let _ = lease.release();
                return Err(SandboxError::NativeBackendUnavailable);
            }
        };
        let channel = match VmemChannel::new(policy.max_frame_bytes()) {
            Ok(channel) => channel,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = lease.release();
                return Err(err);
            }
        };
        let mut stdin = match child.stdin.take() {
            Some(stdin) => stdin,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = lease.release();
                return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
            }
        };
        // Bootstrap: transmit the 256-bit channel token over the anonymous
        // stdin pipe (never via argv or environment variables).
        if let Err(err) = channel.write_frame(&mut stdin, channel.token().as_bytes()) {
            let _ = child.kill();
            let _ = child.wait();
            let _ = lease.release();
            return Err(err);
        }
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = lease.release();
                return Err(SandboxError::Io(std::io::ErrorKind::NotConnected));
            }
        };
        Ok(Box::new(crate::executor::OsPipeWorker::new(
            child, stdin, stdout, lease, channel,
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::HostScratchLease;

    fn match_err<T>(result: Result<T>, context: &'static str) -> SandboxError {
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

    fn match_ok<T>(result: Result<T>, context: &'static str) -> T {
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

    #[test]
    fn embedded_entitlement_manifest_is_minimal() {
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
    }

    #[test]
    fn build_sbpl_profile_is_default_deny_and_confines_writes() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let profile = match_ok(build_sbpl_profile(lease.path()), "profile");
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny default)"));
        assert!(!profile.contains("(allow default)"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny network-outbound)"));
        assert!(profile.contains("(deny network-bind)"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("/Users"));
        // Ordering invariant (Seatbelt is last-match-wins): the blanket
        // `(deny file-write*)` must precede the lease-root write allow.
        let deny_pos = match profile.find("(deny file-write*)") {
            Some(pos) => pos,
            None => {
                #[allow(clippy::panic)]
                {
                    panic!("blanket deny must exist");
                }
            }
        };
        let root = lease.path().canonicalize().ok();
        if let Some(root) = root {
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
                "the lease-root write allow must follow the blanket deny"
            );
            assert!(
                profile.contains(&root.to_string_lossy().to_string()),
                "profile must embed the lease root"
            );
        }
        match_ok(lease.release(), "release");
    }

    #[test]
    fn validate_sbpl_profile_accepts_generated_profile() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let profile = match_ok(build_sbpl_profile(lease.path()), "profile");
        match_ok(
            validate_sbpl_profile(&profile, lease.path()),
            "generated profile must validate",
        );
        match_ok(lease.release(), "release");
    }

    #[test]
    fn validate_sbpl_profile_rejects_tampered_profiles() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let profile = match_ok(build_sbpl_profile(lease.path()), "profile");
        // Tampering that widens access must fail closed.
        let tampered = profile.replace("(deny network*)", "(allow network-outbound)");
        let err = match_err(
            validate_sbpl_profile(&tampered, lease.path()),
            "network allow must be rejected",
        );
        assert!(
            matches!(err, SandboxError::InvalidPolicy(_)),
            "error: {err}"
        );
        // Dropping the default-deny write posture must fail closed.
        let tampered = profile.replace("(deny file-write*)", "");
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "missing deny file-write* must be rejected"
        );
        // An empty profile must fail closed.
        assert!(
            validate_sbpl_profile("", lease.path()).is_err(),
            "empty profile must be rejected"
        );
        match_ok(lease.release(), "release");
    }

    #[test]
    fn validate_rejects_every_review_bypass_variant() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let profile = match_ok(build_sbpl_profile(lease.path()), "profile");
        let root = lease
            .path()
            .canonicalize()
            .ok()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        // 1. Trailing `(allow default)` appended after the canonical profile.
        let tampered = format!("{profile}(allow default)\n");
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "trailing (allow default) must be rejected"
        );

        // 2. Compound subpath allow smuggling /Users writes.
        let tampered = profile.replace(
            &format!("(allow file-write* (subpath \"{root}\"))"),
            &format!("(allow file-write* (subpath \"{root}\") (subpath \"/Users\"))"),
        );
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "compound subpath allow must be rejected"
        );

        // 3. Multi-line allow rule injected after the version header.
        let tampered = profile.replace(
            "(version 1)",
            "(version 1)\n(allow\n  file-write* (subpath \"/Users\"))",
        );
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "multi-line allow must be rejected"
        );

        // 4. Extra-whitespace variant of a canonical rule.
        let tampered = profile.replace("(deny network*)", "(deny  network*)");
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "extra-whitespace allow must be rejected"
        );

        // 5. Unbalanced ')' prefix driving any depth heuristic negative.
        let tampered = format!(")))\n{profile}");
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "unbalanced ')' prefix must be rejected"
        );

        // 6. Rule reordering: blanket deny removed entirely.
        let tampered = profile.replace("(deny file-write*)\n", "");
        assert!(
            validate_sbpl_profile(&tampered, lease.path()).is_err(),
            "dropped blanket deny must be rejected"
        );

        // 7. Empty profile must fail closed.
        assert!(
            validate_sbpl_profile("", lease.path()).is_err(),
            "empty profile must be rejected"
        );
        match_ok(lease.release(), "release");
    }

    #[test]
    fn build_sbpl_profile_rejects_nul_lease_root() {
        // A path containing a NUL can never be canonicalized; the builder
        // must fail closed rather than embed it.
        let bad = Path::new("/tmp/veil\0evil");
        let err = match_err(build_sbpl_profile(bad), "nul lease root");
        assert!(
            matches!(err, SandboxError::InvalidPolicy(_)),
            "error: {err}"
        );
    }
}
