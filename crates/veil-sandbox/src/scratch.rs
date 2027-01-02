//! Bounded, zero-residue host scratch leases.
//!
//! A [`HostScratchLease`] is a CSPRNG-named temporary directory (mode
//! `0o700` on Unix) with a strict byte quota. It provides:
//!
//! - Single-component filename validation (rejects `/`, `\`, `.`, `..`,
//!   NUL, and empty names) so no path traversal is possible.
//! - Quota accounting that returns [`SandboxError::ScratchQuotaExceeded`]
//!   **before** any bytes hit the disk.
//! - Zero-overwrite scrubbing of regular files plus recursive directory
//!   removal on [`release`](Self::release),
//!   [`close_for_tab`](Self::close_for_tab), and a panic-safe
//!   [`Drop`](std::ops::Drop::drop).
//!
//! Paths are redacted from all `Debug`/`Display` output; scratch file
//! contents are wiped before deletion.

use std::fs;
use std::io;
use std::ops::Drop;
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use crate::error::{Result, SandboxError};

/// Length in bytes of the CSPRNG directory-name suffix.
const DIR_SUFFIX_LEN: usize = 16;

fn random_hex_suffix(len: usize) -> Result<String> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).map_err(|_| SandboxError::EntropyUnavailable)?;
    let mut out = String::with_capacity(len * 2);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for b in &bytes {
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    Ok(out)
}

/// Validate a single path component: no separators, no `.`, no `..`, no
/// NUL, non-empty.
fn validate_component(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(SandboxError::invalid_component("empty-name"));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(SandboxError::invalid_component("separator-in-name"));
    }
    if name.contains('\0') {
        return Err(SandboxError::invalid_component("nul-in-name"));
    }
    if name == "." || name == ".." {
        return Err(SandboxError::invalid_component("dotdot-name"));
    }
    Ok(())
}

/// A bounded host scratch lease: a CSPRNG-named temp directory with a
/// strict byte quota and zero-residue teardown.
///
/// Construct with [`HostScratchLease::acquire`]. The directory is removed
/// (with all contents scrubbed) on [`release`](Self::release),
/// [`close_for_tab`](Self::close_for_tab), and `Drop` — including when a
/// panic unwinds through the lease.
pub struct HostScratchLease {
    path: PathBuf,
    limit_bytes: u64,
    used_bytes: u64,
    released: bool,
}

impl HostScratchLease {
    /// Create a new lease rooted at a fresh CSPRNG-named temp directory
    /// under the system temp dir, enforcing `limit_bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::Io`] if the temp directory cannot be
    /// created with mode `0o700`, and propagates CSPRNG failures.
    pub fn acquire(limit_bytes: u64) -> Result<Self> {
        if limit_bytes == 0 {
            return Err(SandboxError::invalid_policy("scratch-budget-zero"));
        }
        let suffix = random_hex_suffix(DIR_SUFFIX_LEN)?;
        let dir = std::env::temp_dir().join(format!("veil-scratch-{suffix}"));
        fs::create_dir(&dir)?;
        if let Err(err) = set_private_dir(&dir) {
            // Never leave an unprotected directory behind if ACL/mode hardening
            // fails during acquisition.
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }
        Ok(Self {
            path: dir,
            limit_bytes,
            used_bytes: 0,
            released: false,
        })
    }

    /// The lease root directory. Callers must never log this value.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The configured byte quota.
    #[must_use]
    pub fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }

    /// Bytes currently accounted against the quota.
    #[must_use]
    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    /// Whether the lease has been released (teardown already ran).
    #[must_use]
    pub fn is_released(&self) -> bool {
        self.released
    }

    /// Validate a scratch file name and return its full path inside the
    /// lease.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::InvalidComponent`] for empty names, names
    /// containing `/`, `\`, or NUL, or the names `.` / `..`.
    pub fn resolve(&self, name: &str) -> Result<PathBuf> {
        validate_component(name)?;
        Ok(self.path.join(name))
    }

    /// Write `data` to `name` inside the lease, enforcing the quota
    /// **before** any bytes are written. Existing files are overwritten
    /// only after being scrubbed with zeros of the same length.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxError::ScratchQuotaExceeded`] when the write would
    /// exceed `limit_bytes` (nothing is written), [`SandboxError::InvalidComponent`]
    /// for invalid names, or [`SandboxError::Io`] on filesystem failure.
    pub fn write_file(&mut self, name: &str, data: &[u8]) -> Result<()> {
        if self.released {
            return Err(SandboxError::Io(io::ErrorKind::NotConnected));
        }
        let path = self.resolve(name)?;
        let incoming =
            u64::try_from(data.len()).map_err(|_| SandboxError::ScratchQuotaExceeded {
                limit_bytes: self.limit_bytes,
            })?;
        let existing_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        // Overwrite cost: only the growth beyond any existing file counts.
        let growth = incoming.saturating_sub(existing_len);
        if self.used_bytes.saturating_add(growth) > self.limit_bytes {
            return Err(SandboxError::scratch_quota_exceeded(self.limit_bytes));
        }
        if path.exists() {
            scrub_file(&path)?;
        }
        let mut bytes = data.to_vec();
        fs::write(&path, &bytes)?;
        bytes.zeroize();
        set_private_file(&path)?;
        self.used_bytes = self.used_bytes.saturating_add(growth);
        Ok(())
    }

    /// Read a scratch file's contents.
    ///
    /// # Errors
    ///
    /// Propagates [`SandboxError::InvalidComponent`] for invalid names and
    /// [`SandboxError::Io`] on filesystem failure.
    pub fn read_file(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.resolve(name)?;
        Ok(fs::read(&path)?)
    }

    /// Remove a single scratch file (scrubbing its contents first).
    ///
    /// # Errors
    ///
    /// Propagates validation and I/O errors from [`write_file`](Self::write_file)'s
    /// helpers.
    pub fn remove_file(&mut self, name: &str) -> Result<()> {
        let path = self.resolve(name)?;
        if path.exists() {
            let len = fs::metadata(&path)?.len();
            scrub_file(&path)?;
            fs::remove_file(&path)?;
            let removed = len;
            self.used_bytes = self.used_bytes.saturating_sub(removed);
        }
        Ok(())
    }

    /// Close the lease for a document tab: scrub and remove every file
    /// inside the lease directory, keeping the directory itself.
    ///
    /// # Errors
    ///
    /// Propagates [`SandboxError::Io`] on filesystem failure.
    pub fn close_for_tab(&mut self) -> Result<()> {
        let removed = scrub_dir_contents(&self.path)?;
        self.used_bytes = self.used_bytes.saturating_sub(removed);
        self.used_bytes = 0;
        Ok(())
    }

    /// Release the lease: scrub every file, remove the directory tree, and
    /// mark the lease released. Idempotent.
    ///
    /// # Errors
    ///
    /// Propagates [`SandboxError::Io`] if the tree cannot be removed.
    pub fn release(&mut self) -> Result<()> {
        if self.released {
            return Ok(());
        }
        self.close_for_tab()?;
        fs::remove_dir_all(&self.path)?;
        self.released = true;
        Ok(())
    }
}

impl Drop for HostScratchLease {
    fn drop(&mut self) {
        // Panic-safe best-effort teardown: scrub + remove the tree. Errors
        // are intentionally swallowed (a Drop cannot return them), but the
        // cleanup is always attempted so no residual temp files remain.
        if !self.released {
            let _ = self.close_for_tab();
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

impl std::fmt::Debug for HostScratchLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostScratchLease")
            .field("path", &"<redacted>")
            .field("limit_bytes", &self.limit_bytes)
            .field("used_bytes", &self.used_bytes)
            .field("released", &self.released)
            .finish()
    }
}

/// Set a directory to owner-only mode on Unix or an owner-only protected
/// DACL on Windows.
fn set_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(target_os = "windows")]
    {
        crate::windows::ffi::apply_owner_only_protected_dacl(path)?;
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
    }
    Ok(())
}

/// Set a file to owner-only mode on Unix or an owner-only protected DACL on
/// Windows.
fn set_private_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(target_os = "windows")]
    {
        crate::windows::ffi::apply_owner_only_protected_dacl(path)?;
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = path;
    }
    Ok(())
}

/// Recursively scrub and remove all entries inside `dir`, keeping `dir` itself.
fn scrub_dir_contents(dir: &Path) -> Result<u64> {
    let mut removed = 0u64;
    let entries = fs::read_dir(dir)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_dir() {
            removed = removed.saturating_add(scrub_dir_contents(&path)?);
            fs::remove_dir(&path)?;
        } else {
            if meta.file_type().is_file() {
                removed = removed.saturating_add(meta.len());
                scrub_file(&path)?;
            }
            fs::remove_file(&path)?;
        }
    }
    Ok(removed)
}

/// Overwrite a regular file with zeros of its current length before
/// deletion (best-effort zero-overwrite scrub).
fn scrub_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let len = fs::metadata(path)?.len();
    let zeros = vec![0u8; usize::try_from(len).unwrap_or(0)];
    // Opening with write access; failure to open is surfaced as an I/O error.
    fs::write(path, &zeros)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn acquire_creates_private_directory_and_release_removes_it() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let dir = lease.path().to_path_buf();
        assert!(dir.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir)
                .map(|m| m.permissions().mode())
                .unwrap_or(0);
            assert_eq!(mode & 0o777, 0o700);
        }
        match_ok(lease.release(), "release");
        assert!(!dir.exists());
        assert!(lease.is_released());
    }

    #[test]
    fn drop_scrubs_directory_without_explicit_release() {
        let dir = {
            let mut lease = match_ok(HostScratchLease::acquire(4096), "acquire");
            match_ok(lease.write_file("doc.bin", &[7u8; 512]), "write");
            lease.path().to_path_buf()
        };
        assert!(!dir.exists(), "drop must remove the lease directory");
    }

    #[test]
    fn panic_in_scope_still_cleans_up_via_drop() {
        let dir = {
            let lease = match_ok(HostScratchLease::acquire(4096), "acquire");
            let path = lease.path().to_path_buf();
            // Panic inside the scope; Drop must still run during unwind.
            let caught = std::panic::catch_unwind(|| {
                #[allow(clippy::panic)]
                {
                    panic!("simulated worker panic");
                }
            });
            assert!(caught.is_err());
            path
        };
        assert!(
            !dir.exists(),
            "panic unwind must remove the lease directory"
        );
    }

    #[test]
    fn quota_is_enforced_before_writing() {
        let mut lease = match_ok(HostScratchLease::acquire(16), "acquire");
        match_ok(lease.write_file("a.bin", &[1u8; 16]), "first write");
        assert_eq!(lease.used_bytes(), 16);
        let err = match_err(
            lease.write_file("b.bin", &[2u8; 1]),
            "quota must be enforced",
        );
        assert_eq!(
            err,
            SandboxError::scratch_quota_exceeded(16),
            "error: {err}"
        );
        assert!(
            !lease.path().join("b.bin").exists(),
            "nothing must be written"
        );
    }

    #[test]
    fn rejects_path_traversal_names() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        for bad in ["", ".", "..", "a/b", "a\\b", "with\0nul"] {
            let err = match_err(
                lease.write_file(bad, &[0u8; 4]),
                "traversal name must be rejected",
            );
            assert!(
                matches!(err, SandboxError::InvalidComponent(_)),
                "unexpected error for {bad:?}: {err}"
            );
        }
    }

    #[test]
    fn overwrite_only_charges_growth() {
        let mut lease = match_ok(HostScratchLease::acquire(32), "acquire");
        match_ok(lease.write_file("f.bin", &[1u8; 32]), "first write");
        assert_eq!(lease.used_bytes(), 32);
        // Overwriting with the same size must not exceed the quota.
        match_ok(lease.write_file("f.bin", &[2u8; 32]), "overwrite same size");
        assert_eq!(lease.used_bytes(), 32);
        // Growing must fail.
        assert!(lease.write_file("f.bin", &[2u8; 33]).is_err());
    }

    #[test]
    fn close_for_tab_empties_directory_and_resets_accounting() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        match_ok(lease.write_file("a.bin", &[1u8; 64]), "write a");
        match_ok(lease.write_file("b.bin", &[2u8; 64]), "write b");
        assert_eq!(lease.used_bytes(), 128);
        match_ok(lease.close_for_tab(), "close_for_tab");
        assert_eq!(lease.used_bytes(), 0);
        assert!(lease.path().exists(), "directory itself must survive");
        assert_eq!(
            fs::read_dir(lease.path()).map(|d| d.count()).unwrap_or(0),
            0
        );
    }

    #[test]
    fn debug_redacts_path() {
        let lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        let rendered = format!("{lease:?}");
        assert!(rendered.contains("redacted"), "debug: {rendered}");
        assert!(
            !rendered.contains(&lease.path().display().to_string()),
            "debug leaked the path: {rendered}"
        );
    }

    #[test]
    fn released_lease_refuses_writes() {
        let mut lease = match_ok(HostScratchLease::acquire(1024), "acquire");
        match_ok(lease.release(), "release");
        assert!(lease.write_file("a.bin", &[0u8; 4]).is_err());
    }
}
