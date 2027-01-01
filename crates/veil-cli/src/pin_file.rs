//! Hardened local pin-file I/O shared by every `veil-cli` trust pin store.
//!
//! Security contract (fail-closed everywhere):
//!
//! - **Path validation:** empty paths, `..` traversal components, NUL/control
//!   characters, symlink targets (and symlinked parents), and non-regular files
//!   are rejected with [`CliError::SymlinkOrTraversal`] before any I/O.
//! - **`O_NOFOLLOW`:** every read open carries `O_NOFOLLOW | O_NONBLOCK` on
//!   Unix, so a symlink/FIFO swap can never redirect I/O.
//! - **Mode `0o600`:** writes stage to a fresh `create_new(true)` + `0o600`
//!   temp file, `sync_all()` it, then publish via `rename()` — never an
//!   in-place overwrite.
//! - **Hard 4 MiB ceiling:** reads are bounded with `take(limit + 1)` and
//!   writes reject oversized payloads with [`CliError::PinCapExceeded`].
//! - **Exclusive OS lockfile:** a pure safe-Rust RAII guard
//!   ([`PinFileLock`]) using `create_new(true)` + `0o600` + `O_NOFOLLOW`;
//!   contention fails closed with [`std::io::ErrorKind::AlreadyExists`] — no
//!   `fs2`/`fd-lock` dependency, no `unsafe`.
//! - **Corrupt data fails closed:** malformed/truncated JSON maps to
//!   [`CliError::PinFileCorrupt`]; pin stores never silently reset.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::Serialize;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use crate::error::{CliError, PinCapKind, Result};

/// Hard ceiling on any single pin file: 4 MiB.
pub const MAX_PIN_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Default bounded retry budget for exclusive lockfile contention.
pub const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// Poll interval while waiting for an exclusive lockfile.
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Permission mode for pin files: owner read/write only (`0o600`).
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// `O_NOFOLLOW` open flag: fail the open if the final component is a symlink.
#[cfg(unix)]
const NOFOLLOW: i32 = libc::O_NOFOLLOW;

/// `O_NONBLOCK` open flag: never block on opening FIFOs/devices.
#[cfg(unix)]
const NONBLOCK: i32 = libc::O_NONBLOCK;

/// Raw `EEXIST` errno.
#[cfg(unix)]
const EEXIST_ERRNO: i32 = libc::EEXIST;

/// Raw `ELOOP` errno.
#[cfg(unix)]
const ELOOP_ERRNO: i32 = libc::ELOOP;

/// Raw `ENOTDIR` errno.
#[cfg(unix)]
const ENOTDIR_ERRNO: i32 = libc::ENOTDIR;

/// Raw `EISDIR` errno.
#[cfg(unix)]
const EISDIR_ERRNO: i32 = libc::EISDIR;

/// Whether a Windows path prefix is an accepted local-disk prefix: a plain
/// drive letter (`C:`) or its `\\?\` verbatim-disk spelling is accepted; UNC,
/// device, and every other verbatim/non-disk prefix is a traversal hazard.
///
/// `std::path::PrefixComponent` and `std::path::Prefix` exist on ALL hosts, so
/// this exact code type-checks on Linux CI with no `#[cfg(windows)]` gate. On
/// Unix, `Path::components()` simply never yields `Component::Prefix`.
fn is_accepted_windows_prefix(prefix: &std::path::PrefixComponent<'_>) -> bool {
    use std::path::Prefix;
    matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
}

/// Whether a path component is a traversal hazard: empty, `..`, an
/// absolute/root component, or ANY Windows prefix. [`validate_path`] consumes
/// the single permitted leading `(Prefix(Disk|VerbatimDisk), RootDir)` pair
/// before this check runs, so every remaining `Component::Prefix(_)` —
/// including a non-leading or UNC/device disk prefix — is rejected here
/// unconditionally.
fn is_traversal_component(component: &Component) -> bool {
    match component {
        Component::ParentDir | Component::RootDir => true,
        Component::Prefix(_) => true,
        Component::Normal(_) | Component::CurDir => false,
    }
}

/// Validate a pin-file path before any filesystem I/O.
///
/// Rejects empty paths, `..` traversal components, and NUL/control characters
/// in any component. Symlinked targets and parents are rejected separately by
/// [`ensure_no_symlinks`] using `symlink_metadata`.
///
/// Absolute paths are accepted ONLY when they stay anchored: a leading
/// `RootDir` (or, on Windows, a single leading disk prefix followed by a
/// `RootDir`) must be followed by at least one real component. A bare root, a
/// bare drive letter, any `..` component, UNC/device/verbatim-non-disk
/// prefixes, and non-UTF-8 segments are traversal hazards.
///
/// # Errors
///
/// Returns [`CliError::SymlinkOrTraversal`] when the path is empty or carries
/// a traversal/NUL/control-character component.
fn validate_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Err(CliError::SymlinkOrTraversal);
    }
    let mut components = path.components().peekable();
    // A single leading Windows disk prefix is permitted only when directly
    // followed by a RootDir and at least one real component (e.g.
    // `C:\Users\name\pin.json`). Bare drives, UNC, device, and verbatim
    // non-disk prefixes remain hazards via `is_traversal_component`. This
    // code compiles on every host (std::path::PrefixComponent exists on all
    // platforms); on Unix the branch simply never fires.
    if let Some(Component::Prefix(prefix)) = components.peek() {
        if is_accepted_windows_prefix(prefix) {
            let _ = components.next();
            if !matches!(components.peek(), Some(Component::RootDir)) {
                return Err(CliError::SymlinkOrTraversal);
            }
            let _ = components.next();
            if components.peek().is_none() {
                return Err(CliError::SymlinkOrTraversal);
            }
        }
    }
    // A leading RootDir is permitted only when followed by real components.
    if matches!(components.peek(), Some(Component::RootDir)) {
        let _ = components.next();
        if components.peek().is_none() {
            return Err(CliError::SymlinkOrTraversal);
        }
    }
    let mut checked = 0usize;
    for component in components {
        if is_traversal_component(&component) {
            return Err(CliError::SymlinkOrTraversal);
        }
        if let Component::Normal(raw) = component {
            let Some(text) = raw.to_str() else {
                // Non-UTF-8 components are rejected: they cannot be validated
                // for NUL/control characters and are a classic obfuscation
                // vector.
                return Err(CliError::SymlinkOrTraversal);
            };
            if text.chars().any(char::is_control) {
                return Err(CliError::SymlinkOrTraversal);
            }
        }
        checked += 1;
    }
    if checked == 0 {
        return Err(CliError::SymlinkOrTraversal);
    }
    Ok(())
}

/// Pure, host-independent matcher for the exact canonical macOS root aliases:
/// only `/var -> private/var` and `/tmp -> private/tmp` (exact `Path`
/// equality, never stringly-typed) may be followed. Every other link —
/// including a `/var` pointing elsewhere or a `/var/folders` child — is a
/// traversal hazard.
#[cfg(target_os = "macos")]
fn is_macos_canonical_root_symlink(link: &Path, target: &Path) -> bool {
    const ALLOWED: [(&str, &str); 2] = [("/var", "private/var"), ("/tmp", "private/tmp")];
    ALLOWED
        .iter()
        .any(|(l, t)| link == Path::new(l) && target == Path::new(t))
}
/// Whether a resolved symlink is an exact, canonical OS root alias that may be
/// followed: on macOS only [`is_macos_canonical_root_symlink`]; every other
/// link is rejected.
fn is_allowed_symlink_target(link: &Path, target: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        is_macos_canonical_root_symlink(link, target)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (link, target);
        false
    }
}

/// Reject symlink targets and symlinked parents.
///
/// Uses `symlink_metadata` (never follows links) on every ancestor of `path`,
/// then on the final component when it exists. Any symlink maps to
/// [`CliError::SymlinkOrTraversal`], except the exact canonical OS root
/// aliases permitted by [`is_allowed_symlink_target`] (macOS `/var` and
/// `/tmp` only).
fn ensure_no_symlinks(path: &Path) -> Result<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        let Ok(meta) = std::fs::symlink_metadata(&current) else {
            // Missing component: nothing to follow. The subsequent open
            // (O_NOFOLLOW on Unix) is the authoritative check.
            continue;
        };
        if meta.file_type().is_symlink() {
            let target = std::fs::read_link(&current).map_err(map_io_error)?;
            if !is_allowed_symlink_target(&current, &target) {
                return Err(CliError::SymlinkOrTraversal);
            }
        }
    }
    Ok(())
}

/// Whether an I/O error deterministically signals a path-traversal hazard
/// (`ELOOP`/`ENOTDIR`/`EISDIR` on Unix).
fn is_path_traversal_errno(err: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        matches!(
            err.raw_os_error(),
            Some(code) if code == ELOOP_ERRNO || code == ENOTDIR_ERRNO || code == EISDIR_ERRNO
        )
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// Map a raw I/O error onto the fail-closed [`CliError`] surface.
fn map_io_error(err: std::io::Error) -> CliError {
    if is_path_traversal_errno(&err) {
        return CliError::SymlinkOrTraversal;
    }
    CliError::Io(err)
}

/// Whether an I/O error deterministically signals lock contention (`EEXIST` on
/// Unix). Rust maps `EEXIST` to [`ErrorKind::AlreadyExists`], but matching the
/// raw errno as well keeps the check robust across libc mappings.
fn is_lock_contention(err: &std::io::Error) -> bool {
    if err.kind() == ErrorKind::AlreadyExists {
        return true;
    }
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(EEXIST_ERRNO)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

/// RAII guard for the exclusive OS lockfile of a pin file.
///
/// The lock is a sibling `<path>.lock` file created with `create_new(true)` +
/// `0o600` + `O_NOFOLLOW` (pure safe Rust — no `fs2`/`fd-lock`, no `unsafe`).
/// Creation failure with `ErrorKind::AlreadyExists` means another process
/// holds the lock and fails closed. The lock is released (file removed) on
/// drop; a failed acquire leaves no residue.
#[derive(Debug)]
pub struct PinFileLock {
    lock_path: PathBuf,
    held: bool,
}

impl PinFileLock {
    /// Acquire the exclusive lockfile for `path`, retrying contention until
    /// `timeout` elapses.
    ///
    /// # Errors
    ///
    /// - [`std::io::ErrorKind::AlreadyExists`] when the lock remains held
    ///   after `timeout` elapses (fail-closed; never steals the lock).
    /// - [`CliError::SymlinkOrTraversal`] when `path` fails validation or a
    ///   lockfile/symlink hazard is detected.
    /// - [`CliError::Io`] for any other I/O failure.
    pub fn acquire(path: &Path, timeout: Duration) -> Result<Self> {
        validate_path(path)?;
        ensure_no_symlinks(path)?;
        let lock_path = lock_path_for(path);
        // A symlinked `<path>.lock` is a traversal hazard, not mere lock
        // contention: reject it immediately instead of spinning until timeout.
        if let Ok(meta) = std::fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() {
                return Err(CliError::SymlinkOrTraversal);
            }
        }
        let deadline = Instant::now() + timeout;
        loop {
            match try_create_lock(&lock_path) {
                Ok(()) => break,
                Err(err) if is_lock_contention(&err) => {
                    if Instant::now() >= deadline {
                        return Err(CliError::Io(err));
                    }
                    std::thread::sleep(LOCK_POLL_INTERVAL);
                }
                Err(err) => return Err(map_io_error(err)),
            }
        }
        Ok(Self {
            lock_path,
            held: true,
        })
    }

    /// Whether this guard currently holds the lock.
    #[must_use]
    pub fn is_held(&self) -> bool {
        self.held
    }
}

impl Drop for PinFileLock {
    fn drop(&mut self) {
        if self.held {
            // Best-effort release: the lock file is advisory-only. A failed
            // removal is never surfaced (the guard is dropping) and never
            // panics. NOTE: there is no stale-lock reclamation in `acquire` —
            // if a process dies while holding the lock, the `<path>.lock`
            // residue persists and every subsequent acquire fails closed with
            // `ErrorKind::AlreadyExists` until an operator removes the lock
            // file manually. This is deliberate: stealing a lock could allow
            // two writers to race a pin store.
            let _ = std::fs::remove_file(&self.lock_path);
        }
    }
}

/// Derive the lockfile path for a pin file: `<path>.lock` (sibling).
fn lock_path_for(path: &Path) -> PathBuf {
    let mut locked = path.as_os_str().to_os_string();
    locked.push(".lock");
    PathBuf::from(locked)
}

/// Create the lockfile exclusively: `create_new(true)` + `0o600` +
/// `O_NOFOLLOW | O_NONBLOCK` on Unix.
fn try_create_lock(lock_path: &Path) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(FILE_MODE).custom_flags(NOFOLLOW | NONBLOCK);
    }
    let file = opts.open(lock_path)?;
    file.sync_all()?;
    Ok(())
}

/// Open an existing pin file for reading with fail-closed checks.
///
/// Validates the path (empty/traversal/NUL/control), rejects symlink targets
/// and symlinked parents, opens with `O_NOFOLLOW | O_NONBLOCK` on Unix, and
/// verifies the target is a regular file.
fn open_pin_file_for_read(path: &Path) -> Result<File> {
    validate_path(path)?;
    ensure_no_symlinks(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(NOFOLLOW | NONBLOCK);
    }
    let file = opts.open(path).map_err(map_io_error)?;
    let meta = file.metadata().map_err(map_io_error)?;
    if !meta.is_file() {
        return Err(CliError::SymlinkOrTraversal);
    }
    Ok(file)
}

/// Read a pin file as bounded JSON (`MAX_PIN_FILE_BYTES` ceiling) and
/// deserialize it.
///
/// # Errors
///
/// - [`CliError::SymlinkOrTraversal`] for symlink/traversal/non-regular paths.
/// - [`CliError::PinCapExceeded`] when the file exceeds the hard ceiling.
/// - [`CliError::PinFileCorrupt`] when the content is not canonical JSON of
///   type `T` (fail-closed — never silently resets).
/// - [`CliError::Io`] for any other I/O failure.
pub fn read_pin_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let mut file = open_pin_file_for_read(path)?;
    let mut buf = Vec::new();
    // Bounded read: stop at limit + 1 bytes and fail closed on overflow.
    (&mut file)
        .take((MAX_PIN_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(map_io_error)?;
    if buf.len() > MAX_PIN_FILE_BYTES {
        return Err(CliError::pin_cap_exceeded(
            PinCapKind::Size,
            MAX_PIN_FILE_BYTES,
        ));
    }
    serde_json::from_slice::<T>(&buf).map_err(|_| CliError::PinFileCorrupt)
}

/// Atomically write `value` as JSON to `path`: `create_new(true)` + `0o600` +
/// `O_NOFOLLOW` temp file, `sync_all()`, then `rename()` publish.
///
/// # Errors
///
/// - [`CliError::PinCapExceeded`] when the serialized payload exceeds the
///   hard 4 MiB ceiling (fails closed — never truncates).
/// - [`CliError::SymlinkOrTraversal`] for symlink/traversal/non-regular paths.
/// - [`CliError::Io`] for any other I/O failure.
pub fn write_pin_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut buf = Vec::new();
    serde_json::to_writer(&mut buf, value).map_err(|_| CliError::PinFileCorrupt)?;
    if buf.len() > MAX_PIN_FILE_BYTES {
        return Err(CliError::pin_cap_exceeded(
            PinCapKind::Size,
            MAX_PIN_FILE_BYTES,
        ));
    }
    validate_path(path)?;
    ensure_no_symlinks(path)?;

    // Unique staging temp name per write (pid + nanotime + process counter):
    // concurrent or crashed writers can never collide on, or clobber, a shared
    // `<path>.tmp`.
    let tmp_path = tmp_path_for(path);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(FILE_MODE).custom_flags(NOFOLLOW);
    }
    let mut file = match opts.open(&tmp_path).map_err(map_io_error) {
        Ok(file) => file,
        Err(err) => {
            // Best-effort cleanup of the staging file on any failure.
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }
    };
    #[cfg(unix)]
    {
        // Enforce 0o600 on the OPEN FILE DESCRIPTOR before sync_all: a
        // path-based chmod after drop would race with hostile renames/swaps.
        file.set_permissions(std::fs::Permissions::from_mode(FILE_MODE))
            .map_err(map_io_error)?;
    }
    if let Err(err) = file.write_all(&buf).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(map_io_error(err));
    }
    drop(file);
    std::fs::rename(&tmp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&tmp_path);
        map_io_error(err)
    })?;
    Ok(())
}

/// Process-wide counter guaranteeing unique staging temp names.
static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Derive a unique staging temp path for a pin file:
/// `<path>.tmp.<pid>.<nanos>.<counter>`.
fn tmp_path_for(path: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{}.{nanos}.{seq}", std::process::id()));
    PathBuf::from(tmp)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde::{Deserialize, Serialize};

    use super::*;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Create a fresh per-test temp directory, failing the test (never
    /// panicking with `unwrap`) on any I/O error.
    fn temp_dir(tag: &str) -> std::io::Result<PathBuf> {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "veil-cli-pin-file-test-{}-{tag}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Sample {
        value: u64,
        label: String,
    }

    fn sample() -> Sample {
        Sample {
            value: 42,
            label: "public-only".to_owned(),
        }
    }

    /// Create a symlink, ignoring "already exists" races between tests.
    #[cfg(unix)]
    fn make_symlink(src: &Path, dst: &Path) -> crate::error::Result<()> {
        match std::os::unix::fs::symlink(src, dst) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    #[test]
    fn rejects_empty_paths() {
        assert_eq!(
            read_pin_json::<Sample>(Path::new("")).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        assert_eq!(
            write_pin_json_atomic(Path::new(""), &sample()).err(),
            Some(CliError::SymlinkOrTraversal)
        );
    }

    #[test]
    fn rejects_dotdot_traversal_components() -> crate::error::Result<()> {
        let dir = temp_dir("traversal")?;
        let path = dir.join("..").join("escape.json");
        assert_eq!(
            read_pin_json::<Sample>(&path).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let path2 = PathBuf::from("./a/../b.json");
        // `.` normalizes away via components(); `..` is rejected.
        assert_eq!(
            read_pin_json::<Sample>(&path2).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_nul_and_control_characters() -> crate::error::Result<()> {
        let dir = temp_dir("control")?;
        let path = dir.join("bad\u{0}name.json");
        assert_eq!(
            read_pin_json::<Sample>(&path).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let path2 = dir.join("bad\u{1}ctrl.json");
        assert_eq!(
            read_pin_json::<Sample>(&path2).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_targets_and_parents() -> crate::error::Result<()> {
        let dir = temp_dir("symlink")?;
        let real = dir.join("real.json");
        write_pin_json_atomic(&real, &sample())?;
        let link = dir.join("link.json");
        make_symlink(&real, &link)?;
        assert_eq!(
            read_pin_json::<Sample>(&link).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        assert_eq!(
            write_pin_json_atomic(&link, &sample()).err(),
            Some(CliError::SymlinkOrTraversal)
        );

        // Symlinked parent directory must also be rejected.
        let sub = dir.join("subdir");
        std::fs::create_dir_all(&sub)?;
        let link_parent = dir.join("linkparent");
        make_symlink(&sub, &link_parent)?;
        let through = link_parent.join("pin.json");
        assert_eq!(
            read_pin_json::<Sample>(&through).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_non_regular_files() -> crate::error::Result<()> {
        let dir = temp_dir("nonregular")?;
        // A directory is not a regular file.
        let subdir = dir.join("adir.json");
        std::fs::create_dir_all(&subdir)?;
        assert!(read_pin_json::<Sample>(&subdir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn round_trips_json_and_enforces_0600_on_unix() -> crate::error::Result<()> {
        let dir = temp_dir("roundtrip")?;
        let path = dir.join("pin.json");
        write_pin_json_atomic(&path, &sample())?;
        let loaded: Sample = read_pin_json(&path)?;
        assert_eq!(loaded, sample());

        #[cfg(unix)]
        {
            let meta = std::fs::metadata(&path)?;
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "pin file mode must be 0600");
        }
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn corrupt_and_truncated_json_fail_closed() -> crate::error::Result<()> {
        let dir = temp_dir("corrupt")?;
        let path = dir.join("pin.json");
        write_pin_json_atomic(&path, &sample())?;

        // Truncated JSON.
        std::fs::write(&path, br#"{"value":42,"l"#)?;
        assert_eq!(
            read_pin_json::<Sample>(&path).err(),
            Some(CliError::PinFileCorrupt)
        );

        // Wrong shape.
        std::fs::write(&path, br#"{"totally":"wrong"}"#)?;
        assert_eq!(
            read_pin_json::<Sample>(&path).err(),
            Some(CliError::PinFileCorrupt)
        );

        // Empty file.
        std::fs::write(&path, b"")?;
        assert_eq!(
            read_pin_json::<Sample>(&path).err(),
            Some(CliError::PinFileCorrupt)
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn read_ceiling_rejects_oversized_files() -> crate::error::Result<()> {
        let dir = temp_dir("oversize")?;
        let path = dir.join("pin.json");
        // Write a file larger than the hard ceiling directly (bypassing the
        // writer guard) to prove the bounded read fails closed.
        let big = vec![b'a'; MAX_PIN_FILE_BYTES + 1];
        std::fs::write(&path, &big)?;
        assert_eq!(
            read_pin_json::<Sample>(&path).err(),
            Some(CliError::pin_cap_exceeded(
                PinCapKind::Size,
                MAX_PIN_FILE_BYTES
            ))
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn write_ceiling_rejects_oversized_payloads() -> crate::error::Result<()> {
        let dir = temp_dir("write-oversize")?;
        let path = dir.join("pin.json");
        let big = Sample {
            value: 1,
            label: "x".repeat(MAX_PIN_FILE_BYTES + 1),
        };
        assert_eq!(
            write_pin_json_atomic(&path, &big).err(),
            Some(CliError::pin_cap_exceeded(
                PinCapKind::Size,
                MAX_PIN_FILE_BYTES
            ))
        );
        // No file (and no temp file) may have been published.
        assert!(!path.exists());
        assert!(std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .all(|e| e.file_name() != "pin.json.tmp"));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn lockfile_is_exclusive_and_released_on_drop() -> crate::error::Result<()> {
        let dir = temp_dir("lock")?;
        let path = dir.join("pin.json");
        let lock = PinFileLock::acquire(&path, Duration::from_millis(0))?;
        assert!(lock.is_held());
        // A second acquire with no timeout must fail closed with AlreadyExists.
        let err = PinFileLock::acquire(&path, Duration::ZERO).err();
        assert!(matches!(err, Some(CliError::Io(ref e)) if e.kind() == ErrorKind::AlreadyExists));
        drop(lock);
        // After release, acquiring again succeeds.
        assert!(PinFileLock::acquire(&path, Duration::from_secs(1)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn lockfile_acquire_rejects_traversal_paths() -> crate::error::Result<()> {
        assert_eq!(
            PinFileLock::acquire(Path::new(""), Duration::ZERO).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let dir = temp_dir("lock-traversal")?;
        let bad = dir.join("..").join("pin.json");
        assert_eq!(
            PinFileLock::acquire(&bad, Duration::ZERO).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_lockfile_is_rejected_immediately() -> crate::error::Result<()> {
        let dir = temp_dir("lock-symlink")?;
        let path = dir.join("pin.json");
        let target = dir.join("evil-target");
        let lock_path = dir.join("pin.json.lock");
        make_symlink(&target, &lock_path)?;
        let start = std::time::Instant::now();
        // Must fail closed with SymlinkOrTraversal immediately — never spin
        // through the full 5s contention timeout.
        assert_eq!(
            PinFileLock::acquire(&path, Duration::from_secs(5)).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        assert!(start.elapsed() < Duration::from_secs(1));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn rejects_bare_root_paths() -> crate::error::Result<()> {
        // A bare root is a traversal hazard on every host: there is no real
        // component to anchor the path.
        assert_eq!(
            read_pin_json::<Sample>(Path::new("/")).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        assert_eq!(
            write_pin_json_atomic(Path::new("/"), &sample()).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        assert_eq!(
            PinFileLock::acquire(Path::new("/"), Duration::ZERO).err(),
            Some(CliError::SymlinkOrTraversal)
        );
        Ok(())
    }

    #[test]
    fn rejects_non_utf8_path_segments() -> crate::error::Result<()> {
        // Non-UTF-8 segments cannot be validated for NUL/control characters
        // and are rejected as traversal hazards.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let dir = temp_dir("non-utf8")?;
            let bad = dir.join(std::ffi::OsStr::from_bytes(b"bad\xff\xfe.json"));
            assert_eq!(
                read_pin_json::<Sample>(&bad).err(),
                Some(CliError::SymlinkOrTraversal)
            );
            assert_eq!(
                write_pin_json_atomic(&bad, &sample()).err(),
                Some(CliError::SymlinkOrTraversal)
            );
            assert_eq!(
                PinFileLock::acquire(&bad, Duration::ZERO).err(),
                Some(CliError::SymlinkOrTraversal)
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn rejects_bare_windows_drive_prefixes() -> crate::error::Result<()> {
        // Bare drives (`C:`, `C:\`) carry no real component: traversal hazard.
        for raw in ["C:", r"C:\"] {
            assert_eq!(
                validate_path(Path::new(raw)),
                Err(CliError::SymlinkOrTraversal),
                "path must be rejected: {raw}"
            );
            assert_eq!(
                read_pin_json::<Sample>(Path::new(raw)).err(),
                Some(CliError::SymlinkOrTraversal),
                "read must be rejected: {raw}"
            );
        }
        // A bare drive followed by a relative spelling (`C:rel.json`) is
        // rejected: the prefix must be directly followed by a RootDir.
        assert_eq!(
            validate_path(Path::new(r"C:rel.json")),
            Err(CliError::SymlinkOrTraversal)
        );
        Ok(())
    }

    #[test]
    fn accepts_windows_drive_prefix_paths() -> crate::error::Result<()> {
        // A single leading Disk/VerbatimDisk prefix followed by a RootDir and
        // at least one real component is accepted on Windows. The prefix
        // helpers compile on every host, but on non-Windows hosts
        // `Path::components()` never yields a prefix, so drive-letter paths
        // parse as plain relative paths and must not fail validation.
        for raw in [
            r"C:\Users\name\pin.json",
            r"C:/Users/name/pin.json",
            r"\\?\C:\Users\name\pin.json",
        ] {
            #[cfg(windows)]
            assert_eq!(
                validate_path(Path::new(raw)),
                Ok(()),
                "path must be accepted: {raw}"
            );
            #[cfg(not(windows))]
            assert!(validate_path(Path::new(raw)).is_ok());
        }
        Ok(())
    }

    #[test]
    fn rejects_windows_bare_drive_bare_root_and_unc_device_prefixes() -> crate::error::Result<()> {
        // UNC prefixes and verbatim non-disk prefixes (device paths like
        // \\.\COM1) remain traversal hazards on Windows; on other hosts they
        // never parse as Windows prefixes at all, so only the host-independent
        // prefix rule is asserted here.
        #[cfg(windows)]
        for raw in [
            r"\\server\share\pin.json",       // UNC prefix
            r"\\?\UNC\server\share\pin.json", // verbatim UNC
            r"\\.\COM1",                      // verbatim device (non-disk)
            r"\\?\COM1",                      // verbatim device (non-disk)
        ] {
            assert_eq!(
                validate_path(Path::new(raw)),
                Err(CliError::SymlinkOrTraversal),
                "path must be rejected: {raw}"
            );
        }
        Ok(())
    }

    #[test]
    fn macos_symlink_allowlist_permits_only_exact_var_and_tmp_targets() -> crate::error::Result<()>
    {
        // The pure matcher is host-independent: positive cases are the exact
        // canonical aliases (positive assertions run on macOS, where the
        // wrapper delegates to this matcher)...
        #[cfg(target_os = "macos")]
        {
            assert!(is_macos_canonical_root_symlink(
                Path::new("/var"),
                Path::new("private/var")
            ));
            assert!(is_macos_canonical_root_symlink(
                Path::new("/tmp"),
                Path::new("private/tmp")
            ));
        }
        // ...and every other (link, target) pair is rejected.
        #[cfg(target_os = "macos")]
        {
            assert!(!is_macos_canonical_root_symlink(
                Path::new("/var"),
                Path::new("private/etc")
            ));
            assert!(!is_macos_canonical_root_symlink(
                Path::new("/var"),
                Path::new("/usr/local")
            ));
            assert!(!is_macos_canonical_root_symlink(
                Path::new("/tmp"),
                Path::new("private/var")
            ));
            assert!(!is_macos_canonical_root_symlink(
                Path::new("/etc"),
                Path::new("private/etc")
            ));
            // Symlinked children under /var or /tmp are never allowlisted.
            assert!(!is_macos_canonical_root_symlink(
                Path::new("/var/folders"),
                Path::new("private/var/folders")
            ));
            assert!(!is_macos_canonical_root_symlink(
                Path::new("/tmp/evil"),
                Path::new("private/tmp")
            ));
        }
        // On macOS the gated wrapper delegates to the pure matcher; on other
        // hosts the allowlist is empty: nothing is permitted.
        #[cfg(target_os = "macos")]
        {
            assert!(is_allowed_symlink_target(
                Path::new("/var"),
                Path::new("private/var")
            ));
            assert!(is_allowed_symlink_target(
                Path::new("/tmp"),
                Path::new("private/tmp")
            ));
            assert!(!is_allowed_symlink_target(
                Path::new("/var"),
                Path::new("private/etc")
            ));
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!is_allowed_symlink_target(
                Path::new("/var"),
                Path::new("private/var")
            ));
            assert!(!is_allowed_symlink_target(
                Path::new("/tmp"),
                Path::new("private/tmp")
            ));
        }
        Ok(())
    }

    #[test]
    fn concurrent_writers_never_collide_on_temp_names() -> crate::error::Result<()> {
        // Unique staging temp names mean concurrent writers cannot clobber
        // each other's `<path>.tmp`; every write publishes valid JSON.
        let dir = temp_dir("tmp-unique")?;
        let path = dir.join("pin.json");
        let writers: Vec<std::thread::JoinHandle<crate::error::Result<()>>> = (0..8)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    for j in 0..8 {
                        let value = Sample {
                            value: i * 100 + j,
                            label: format!("w{i}-{j}"),
                        };
                        write_pin_json_atomic(&path, &value)?;
                    }
                    Ok(())
                })
            })
            .collect();
        for handle in writers {
            handle
                .join()
                .map_err(|_| CliError::verification_failed("writer-thread-panic"))??;
        }
        let loaded: Sample = read_pin_json(&path)?;
        assert_eq!(loaded.label, format!("w{}-7", loaded.value / 100));
        // No stale temp residue remains after clean writes.
        assert!(std::fs::read_dir(&dir)?
            .filter_map(|e| e.ok())
            .all(|e| !e.file_name().to_string_lossy().contains(".tmp.")));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
