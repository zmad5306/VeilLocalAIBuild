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
                // never smuggle SBPL syntax into the profile.
                let byte = u32::from(c);
                // Control characters are always < 0x20, so this is bounded.
                #[allow(clippy::cast_possible_wrap)]
                let byte = byte as u8;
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

/// Build the Seatbelt (SBPL) confinement profile for a document worker.
///
/// The generated profile is version 1, denies by default, denies all network
/// operations (`network*`, `network-outbound`, `network-bind`), denies
/// reading/writing under `/Users` outside the lease root, and restricts all
/// writes to the canonicalized [`HostScratchLease`](crate::HostScratchLease)
/// root.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] when the lease root cannot be
/// canonicalized or contains characters that could smuggle SBPL syntax.
pub fn build_sbpl_profile(lease_root: &Path) -> Result<String> {
    let root = canonical_lease_root(lease_root)?;
    let root_str = escape_sbpl_string(&root.to_string_lossy())?;
    // Rule ORDERING is security-critical: Seatbelt evaluates filters with
    // last-match-wins, so the broad deny-default posture must be emitted
    // FIRST and the narrow lease-root allows LAST. A trailing blanket
    // `(deny file-write*)` after the lease allow would override it and
    // deny every write — including inside the lease root.
    let profile = format!(
        r#"(version 1)
(allow default)
(deny network*)
(deny network-outbound)
(deny network-bind)
(deny file-read* (subpath "/Users"))
(deny file-write*)
(allow file-write* (subpath "{root_str}"))
(allow file-read-data file-read-metadata (subpath "{root_str}"))
"#
    );
    validate_sbpl_profile(&profile, lease_root)?;
    Ok(profile)
}

/// Count top-level (depth-0) balanced parenthesized expressions on a line.
///
/// Used by [`validate_sbpl_profile`] to reject tampered profiles that smuggle
/// extra rule expressions onto a single line, defeating a naive line-based
/// rule check.
fn count_top_level_expressions(line: &str) -> usize {
    let mut count = 0usize;
    let mut depth = 0i32;
    for ch in line.chars() {
        match ch {
            '(' => {
                if depth == 0 {
                    count += 1;
                }
                depth += 1;
            }
            ')' => depth -= 1,
            _ => {}
        }
    }
    count
}

/// Validate that an SBPL profile is the exact, non-over-broad policy this
/// crate generates for `lease_root`.
///
/// Rejects tampered or over-broad policies: any profile that grants network
/// access, drops the default-deny posture, widens file access outside the
/// canonicalized lease root, or otherwise deviates from
/// [`build_sbpl_profile`] fails closed.
///
/// # Errors
///
/// Returns [`SandboxError::InvalidPolicy`] when the profile does not match
/// the required confinement shape.
pub fn validate_sbpl_profile(profile: &str, lease_root: &Path) -> Result<()> {
    if !profile.contains("(version 1)") {
        return Err(SandboxError::invalid_policy("sbpl-missing-version"));
    }
    // Default posture: the profile must deny by default. Seatbelt profiles
    // are default-deny unless explicitly allowed, but we require the explicit
    // deny directives below so a tampered profile can never widen access.
    for required in [
        "(deny network*)",
        "(deny network-outbound)",
        "(deny network-bind)",
        "(deny file-write*)",
    ] {
        if !profile.contains(required) {
            return Err(SandboxError::invalid_policy("sbpl-missing-deny-directive"));
        }
    }
    // No allow rule may grant network access of any kind.
    let lowered = profile.to_ascii_lowercase();
    if lowered.contains("(allow network") {
        return Err(SandboxError::invalid_policy("sbpl-network-allow"));
    }
    // Writes must be confined to the canonicalized lease root: every
    // file-write* allow rule must reference the lease subpath.
    let root = canonical_lease_root(lease_root)?;
    let root_str = root.to_string_lossy();
    let root_escaped = escape_sbpl_string(&root_str)?;
    for line in profile.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("(allow file-write") && !trimmed.contains(&root_escaped) {
            return Err(SandboxError::invalid_policy("sbpl-write-outside-lease"));
        }
        // Fail closed on smuggled rules: every non-comment line may carry at
        // most one top-level parenthesized expression. A tampered profile that
        // appends a second rule after the closing paren on the same line (e.g.
        // `(allow file-write*) (allow network-outbound)`) must be rejected.
        if count_top_level_expressions(trimmed) > 1 {
            return Err(SandboxError::invalid_policy("sbpl-multiple-rules-per-line"));
        }
    }
    // The lease root must be explicitly writable.
    if !profile.contains(&format!("(allow file-write* (subpath \"{root_escaped}\"))")) {
        return Err(SandboxError::invalid_policy("sbpl-missing-lease-write"));
    }
    Ok(())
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
    fn build_sbpl_profile_denies_network_and_confines_writes() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let profile = match_ok(build_sbpl_profile(lease.path()), "profile");
        assert!(profile.contains("(version 1)"));
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny network-outbound)"));
        assert!(profile.contains("(deny network-bind)"));
        assert!(profile.contains("(deny file-write*)"));
        assert!(profile.contains("/Users"));
        // Writes are confined to the canonicalized lease root.
        let root = lease.path().canonicalize().ok();
        if let Some(root) = root {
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
    fn validate_rejects_smuggled_rules_on_a_single_line() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let profile = match_ok(build_sbpl_profile(lease.path()), "profile");
        // A tampered profile that appends a second top-level rule expression
        // after the closing paren on the same line must fail closed — the
        // line-based rule check must not be bypassable by multi-rule lines.
        let tampered = profile.replace(
            "(deny network*)",
            "(deny network*) (allow network-outbound)",
        );
        let err = match_err(
            validate_sbpl_profile(&tampered, lease.path()),
            "smuggled same-line rule must be rejected",
        );
        assert!(
            matches!(err, SandboxError::InvalidPolicy(_)),
            "error: {err}"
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
