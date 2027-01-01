//! `HostScratchLease` — an owner-only scratch directory with bounded,
//! zero-overwrite cleanup.
//!
//! The lease owns a uniquely named private directory (`0o700` on Unix) for the
//! lifetime of an isolated document worker. On explicit [`close`](Self::close)
//! or `Drop`, every regular file inside is overwritten with zeros before being
//! removed, and the directory tree is deleted. Cleanup is idempotent and
//! tolerates already-removed state so `close()` followed by `Drop` is safe.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroize;

use crate::error::{Result, SandboxError};

/// Number of random bytes used to derive the unpredictable lease directory
/// name.
const NAME_ENTROPY_BYTES: usize = 16;

/// Bytes written per zero-overwrite pass over a scratch file.
const WIPE_CHUNK: usize = 4096;

/// An owner-only scratch directory lease for isolated document processing.
///
/// The directory is created with `0o700` permissions on Unix (owner-only) and
/// is uniquely named via the OS CSPRNG so multiple concurrent leases never
/// collide. Dropping the lease wipes and removes every regular file it holds.
pub struct HostScratchLease {
    path: Option<PathBuf>,
}

impl HostScratchLease {
    /// Create a fresh, uniquely named, owner-only scratch directory under the
    /// system temporary directory.
    pub fn new() -> Result<Self> {
        let base = std::env::temp_dir();
        let name = random_lease_name()?;
        let path = base.join(name);

        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).map_err(|err| {
            // A collision is effectively impossible (CSPRNG name); fail closed
            // with a redacted I/O error rather than reusing an existing path.
            map_dir_create_error(err)
        })?;

        Ok(Self { path: Some(path) })
    }

    /// The absolute path of the lease directory while the lease is open.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Create (or truncate) a named regular file inside the lease.
    ///
    /// The file name must be a single path component (no separators, not `.`
    /// or `..`). Existing content is truncated so callers can write fresh
    /// plaintext; the file is zero-overwritten on cleanup.
    pub fn create_file(&self, name: &str) -> Result<File> {
        let dir = self.open_dir()?;
        validate_scratch_name(name)?;
        let path = dir.join(name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        Ok(file)
    }

    /// Close the lease: wipe and remove every regular file, then remove the
    /// directory tree. Idempotent — a second call (or `Drop`) is a no-op.
    pub fn close(&mut self) -> Result<()> {
        match self.path.take() {
            Some(path) => wipe_and_remove_tree(&path),
            None => Ok(()),
        }
    }

    fn open_dir(&self) -> Result<&Path> {
        self.path
            .as_deref()
            .ok_or(SandboxError::StrictSandboxUnavailable)
    }
}

impl Default for HostScratchLease {
    fn default() -> Self {
        // Fall back to a closed lease when construction fails is not possible
        // without a Result; Default is provided for completeness by creating
        // a lease and tolerating failure via a closed (no-op) lease.
        match Self::new() {
            Ok(lease) => lease,
            Err(_) => Self { path: None },
        }
    }
}

impl Drop for HostScratchLease {
    fn drop(&mut self) {
        // Best-effort cleanup: errors during Drop cannot be returned, but the
        // wipe-and-remove is idempotent and close() remains the authoritative
        // path for callers that need typed error propagation.
        let _ = self.close();
    }
}

fn random_lease_name() -> Result<String> {
    let mut bytes = vec![0u8; NAME_ENTROPY_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| SandboxError::RngFailure)?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    bytes.zeroize();
    Ok(format!("veil-scratch-{hex}"))
}

fn validate_scratch_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(SandboxError::invalid_scratch_name("empty name"));
    }
    if name == "." || name == ".." {
        return Err(SandboxError::invalid_scratch_name("dot name"));
    }
    if name.contains('/') || name.contains('\\') || name.contains(std::path::MAIN_SEPARATOR) {
        return Err(SandboxError::invalid_scratch_name("path separator"));
    }
    Ok(())
}

/// Overwrite every regular file under `dir` with zeros, then remove the tree.
fn wipe_and_remove_tree(dir: &Path) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SandboxError::Io(err)),
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(SandboxError::Io(err)),
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(ft) => ft,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(SandboxError::Io(err)),
        };
        if file_type.is_file() {
            zero_overwrite_file(&path)?;
            if let Err(err) = std::fs::remove_file(&path) {
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(SandboxError::Io(err));
                }
            }
        }
    }

    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(SandboxError::Io(err)),
    }
}

/// Bounded zero-overwrite of a regular file before deletion.
fn zero_overwrite_file(path: &Path) -> Result<()> {
    let mut file = match OpenOptions::new().write(true).open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SandboxError::Io(err)),
    };
    let len = match file.metadata() {
        Ok(meta) => meta.len(),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SandboxError::Io(err)),
    };

    let zeros = vec![0u8; WIPE_CHUNK.min(len as usize).max(1)];
    let mut written = 0u64;
    while written < len {
        let chunk = zeros.len().min((len - written) as usize);
        let chunk_slice = &zeros[..chunk];
        match file.write_all(chunk_slice) {
            Ok(()) => written += chunk as u64,
            Err(err) => return Err(SandboxError::Io(err)),
        }
    }
    if let Err(err) = file.sync_all() {
        return Err(SandboxError::Io(err));
    }
    Ok(())
}

fn map_dir_create_error(err: io::Error) -> SandboxError {
    SandboxError::Io(err)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn creates_private_unique_directories() {
        let a = HostScratchLease::new().expect("lease a");
        let b = HostScratchLease::new().expect("lease b");
        let pa = a.path().expect("path a").to_path_buf();
        let pb = b.path().expect("path b").to_path_buf();
        assert_ne!(pa, pb);
        assert!(pa.is_dir());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&pa)
                .map(|m| m.permissions().mode() & 0o777)
                .expect("metadata");
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn create_file_writes_and_close_wipes() {
        let mut lease = HostScratchLease::new().expect("lease");
        let dir = lease.path().expect("path").to_path_buf();
        {
            let mut f = lease.create_file("doc.bin").expect("file");
            f.write_all(b"secret plaintext").expect("write");
            f.sync_all().expect("sync");
        }
        let content = {
            let mut buf = Vec::new();
            File::open(dir.join("doc.bin"))
                .and_then(|mut f| f.read_to_end(&mut buf))
                .expect("read back");
            buf
        };
        assert_eq!(content, b"secret plaintext");

        lease.close().expect("close");
        assert!(!dir.exists());
        // Idempotent second close is a no-op.
        lease.close().expect("idempotent close");
    }

    #[test]
    fn drop_removes_residual_files() {
        let dir = {
            let lease = HostScratchLease::new().expect("lease");
            let dir = lease.path().expect("path").to_path_buf();
            let mut f = lease.create_file("tmp.bin").expect("file");
            f.write_all(b"data").expect("write");
            drop(f);
            dir
        };
        assert!(!dir.exists());
    }

    #[test]
    fn rejects_invalid_file_names() {
        let lease = HostScratchLease::new().expect("lease");
        assert!(lease.create_file("").is_err());
        assert!(lease.create_file("..").is_err());
        assert!(lease.create_file("nested/name").is_err());
    }
}
