//! Shared, driver-agnostic [`StorageBackend`] conformance suite.
//!
//! Every backend implementation (Local today; WebDAV/S3/OneDrive/Google Drive
//! later) must pass the identical behavioral assertions below by supplying a
//! backend factory. The suite is hermetic: fresh tempdir roots per test, no
//! global state, no network, and zero `#[ignore]` carve-outs.
//!
//! Tests are split into two tiers:
//! - Driver-agnostic assertions (CRUD round-trip, `IfNotExists` duplicate
//!   rejection, concurrent duplicate race, missing-object behavior, exact
//!   `limit` vs `limit + 1` bounds, opaque-only listing, error-string
//!   hygiene) run against every registered factory.
//! - Local-filesystem assertions (symlink/FIFO rejection, `0o700`/`0o600`
//!   permissions, read-no-mkdir) run against the local driver only.
//!
//! Workspace lint policy denies `expect_used`/`unwrap_used`/`panic`, so every
//! test below propagates failures via `Result` (`?`/`anyhow`-free) and uses
//! the `check!`-style helpers defined here instead of `expect`.

use std::sync::Arc;

use veil_core::WorkspaceId;
use veil_crypto::blob_stream::OpaqueBlobName;
use veil_storage::{
    BlobAddress, LocalStorageBackend, ResponseBounds, StorageBackend, StorageError, WriteCondition,
};

/// Factory producing a fresh backend instance rooted at an isolated location.
type BackendFactory<B> = Arc<dyn Fn() -> veil_storage::Result<B> + Send + Sync>;

const WORKSPACE: &str = "ws-conf";
const BODY_LIMIT: usize = 16;

/// Fail a test with a static contract-violation message. Tests cannot use
/// `panic!` (workspace lint), so this returns an error the `#[test]` entry
/// point propagates via `Result`.
fn contract_fail(msg: &str) -> StorageError {
    StorageError::Io(std::io::Error::other(msg))
}

/// Assert an equality condition, failing the test with `msg` when it does not
/// hold. Returns `Ok(())` when `ok` is true.
fn check(ok: bool, msg: &str) -> veil_storage::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(contract_fail(msg))
    }
}

fn workspace_id() -> veil_storage::Result<WorkspaceId> {
    WorkspaceId::new(WORKSPACE).map_err(StorageError::from)
}

fn random_blob_name() -> veil_storage::Result<String> {
    OpaqueBlobName::random()
        .map(|name| name.as_str().to_owned())
        .map_err(StorageError::from)
}

fn address(blob_name: &str) -> veil_storage::Result<BlobAddress> {
    BlobAddress::parse(WORKSPACE, blob_name)
}

fn rt() -> veil_storage::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(StorageError::from)
}

fn fresh_root(prefix: &str) -> veil_storage::Result<std::path::PathBuf> {
    let root = std::env::temp_dir().join(format!("veil-conf-{prefix}-{}", random_blob_name()?));
    // Remove any stale root from a previous crashed run for hermeticity.
    let _ = std::fs::remove_dir_all(&root);
    Ok(root)
}

/// RAII guard that removes its temp root when dropped, so temp directories
/// never leak even when an assertion fails mid-test.
struct TempRoot(std::path::PathBuf);

impl TempRoot {
    fn new(prefix: &str) -> veil_storage::Result<Self> {
        Ok(Self(fresh_root(prefix)?))
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn opaque_partition(workspace_id: &WorkspaceId) -> String {
    veil_storage::local::opaque_partition_name(workspace_id)
}

fn local_factory() -> BackendFactory<LocalStorageBackend> {
    Arc::new(|| LocalStorageBackend::new(fresh_root("")?))
}

/// Factory whose every instance shares one fixed root, so concurrent writers
/// contend on the same on-disk partition (required for the duplicate race test).
fn shared_root_factory() -> BackendFactory<LocalStorageBackend> {
    // A fixed shared root is required so all concurrent writers contend on the
    // same on-disk partition. `fresh_root` failure is a harness-level problem;
    // fall back to an invalid root so the factory errors deterministically.
    let root = match fresh_root("shared") {
        Ok(path) => path,
        Err(_) => std::path::PathBuf::from("/dev/null/veil-conformance-invalid-root"),
    };
    Arc::new(move || LocalStorageBackend::new(&root))
}

fn bounds_factory() -> BackendFactory<LocalStorageBackend> {
    Arc::new(|| {
        let bounds = ResponseBounds::new(4, 64, BODY_LIMIT)?;
        LocalStorageBackend::with_bounds(fresh_root("b")?, bounds)
    })
}

// ---------------------------------------------------------------------------
// Driver-agnostic conformance assertions
// ---------------------------------------------------------------------------

fn check_round_trip_crud<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;
    let data = b"veil conformance payload";

    runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, data))?;
    check(
        runtime.block_on(backend.get_blob(&addr))? == data,
        "round-trip payload must be intact",
    )?;
    check(
        runtime.block_on(backend.blob_exists(&addr))?,
        "stored blob must exist",
    )?;

    let listed = runtime.block_on(backend.list_blobs(addr.workspace_id()))?;
    check(listed.len() == 1, "exactly one blob listed")?;
    check(
        listed[0].as_str() == addr.blob_id().as_str(),
        "listed name must match the stored blob",
    )?;

    runtime.block_on(backend.delete_blob(&addr))?;
    check(
        !runtime.block_on(backend.blob_exists(&addr))?,
        "deleted blob must not exist",
    )?;
    let listed_after = runtime.block_on(backend.list_blobs(addr.workspace_id()))?;
    check(listed_after.is_empty(), "listing empty after delete")
}

fn check_if_not_exists_duplicate_rejected<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"first"))?;
    let err = runtime
        .block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"second"))
        .err()
        .ok_or_else(|| std::io::Error::other("duplicate IfNotExists must fail"))?;
    check(
        err == StorageError::AlreadyExists,
        "duplicate must be AlreadyExists",
    )?;
    check(
        runtime.block_on(backend.get_blob(&addr))? == b"first",
        "winner payload must remain intact",
    )
}

fn check_write_condition_overwrite<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    // Overwrite replaces the payload atomically, with no duplicate listing.
    runtime.block_on(backend.put_blob(&addr, WriteCondition::Overwrite, b"v1"))?;
    runtime.block_on(backend.put_blob(&addr, WriteCondition::Overwrite, b"v2-longer"))?;
    check(
        runtime.block_on(backend.get_blob(&addr))? == b"v2-longer",
        "overwrite must replace the payload",
    )?;
    let listed = runtime.block_on(backend.list_blobs(addr.workspace_id()))?;
    check(
        listed.len() == 1 && listed[0] == *addr.blob_id(),
        "overwrite must not duplicate the listing",
    )?;
    // Overwrite of an absent blob behaves like a first write.
    let absent = address(&random_blob_name()?)?;
    runtime.block_on(backend.put_blob(&absent, WriteCondition::Overwrite, b"fresh"))?;
    check(
        runtime.block_on(backend.get_blob(&absent))? == b"fresh",
        "overwrite of an absent blob must publish",
    )
}

fn check_concurrent_duplicate_if_not_exists<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    const WRITERS: usize = 8;
    let addr = address(&random_blob_name()?)?;
    let payloads: Vec<Vec<u8>> = (0..WRITERS)
        .map(|i| format!("payload-{i:04}").into_bytes())
        .collect();

    // A single shared backend instance drives all concurrent writers so they
    // contend on the same partition.
    let backend = factory()?;
    let backend = Arc::new(backend);

    let mut handles = Vec::with_capacity(WRITERS);
    for payload in payloads.clone() {
        let backend = Arc::clone(&backend);
        let addr = addr.clone();
        handles.push(std::thread::spawn(move || {
            let runtime = rt()?;
            runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, &payload))
        }));
    }

    let mut ok_count = 0usize;
    let mut exists_count = 0usize;
    for handle in handles {
        match handle.join() {
            Ok(result) => match result {
                Ok(()) => ok_count += 1,
                Err(err) => {
                    // The contract guarantees the typed `AlreadyExists` variant
                    // for every duplicate `IfNotExists` write — strictly, on
                    // every driver and platform. No lenient fallback: an
                    // untyped or raw-collision error is a contract violation.
                    check(
                        err == StorageError::AlreadyExists,
                        "duplicate writer must fail with AlreadyExists",
                    )?;
                    exists_count += 1;
                }
            },
            Err(_) => return Err(contract_fail("writer thread panicked")),
        }
    }
    check(ok_count == 1, "exactly one concurrent writer wins")?;
    check(
        exists_count == WRITERS - 1,
        "all other writers get AlreadyExists",
    )?;

    // The winner payload is intact and non-empty; no partial publication.
    let backend = factory()?;
    let runtime = rt()?;
    let stored = runtime.block_on(backend.get_blob(&addr))?;
    check(
        payloads.iter().any(|p| p.as_slice() == stored.as_slice()),
        "stored payload must be exactly one winner's payload",
    )
}

fn check_missing_object_behavior<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    check(
        runtime.block_on(backend.get_blob(&addr)) == Err(StorageError::NotFound),
        "get of missing blob -> NotFound",
    )?;
    check(
        !runtime.block_on(backend.blob_exists(&addr))?,
        "exists of missing blob -> Ok(false)",
    )?;
    check(
        runtime.block_on(backend.delete_blob(&addr)) == Err(StorageError::NotFound),
        "delete of missing blob -> NotFound",
    )?;
    let listed = runtime.block_on(backend.list_blobs(addr.workspace_id()))?;
    check(listed.is_empty(), "list of missing partition -> empty")
}

fn check_bounds_exact_limit_plus_one<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    // Exactly at the limit is accepted.
    let at_limit = vec![0xABu8; BODY_LIMIT];
    runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, &at_limit))?;
    check(
        runtime.block_on(backend.get_blob(&addr))? == at_limit,
        "exact-limit payload must round-trip",
    )?;
    runtime.block_on(backend.delete_blob(&addr))?;

    // limit + 1 fails closed with BoundsExceeded and never partially publishes.
    let oversized = vec![0xCDu8; BODY_LIMIT + 1];
    let err = runtime
        .block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, &oversized))
        .err()
        .ok_or_else(|| std::io::Error::other("limit + 1 must fail"))?;
    check(
        matches!(err, StorageError::BoundsExceeded { limit, .. } if limit == BODY_LIMIT),
        "oversized put must be BoundsExceeded",
    )?;
    check(
        !runtime.block_on(backend.blob_exists(&addr))?,
        "oversized put must not publish anything",
    )
}

fn check_opaque_only_listing<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let ws = workspace_id()?;

    let mut names = Vec::new();
    for _ in 0..3 {
        let name = random_blob_name()?;
        let addr = address(&name)?;
        runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"x"))?;
        names.push(name);
    }
    names.sort();

    let listed = runtime.block_on(backend.list_blobs(&ws))?;
    check(
        listed.len() == names.len(),
        "listing must match stored blobs",
    )?;
    for (listed_name, expected) in listed.iter().zip(names.iter()) {
        check(
            listed_name.as_str() == expected.as_str(),
            "listed name must match stored blob",
        )?;
        // Every listed name is itself canonical (re-parsing must succeed).
        check(
            OpaqueBlobName::parse(listed_name.as_str()).is_ok(),
            "listed name must be canonical opaque",
        )?;
    }
    Ok(())
}

fn check_error_strings_never_leak<B: StorageBackend + Send + Sync + 'static>(
    factory: &BackendFactory<B>,
) -> veil_storage::Result<()> {
    let backend = factory()?;
    let runtime = rt()?;
    let secret_blob = random_blob_name()?;
    let addr = address(&secret_blob)?;

    let err = runtime
        .block_on(backend.get_blob(&addr))
        .err()
        .ok_or_else(|| std::io::Error::other("missing blob must error"))?;
    let rendered = format!("{err} {err:?}");
    check(
        !rendered.contains(&secret_blob),
        "error output must not leak the blob name",
    )?;
    check(
        !rendered.contains(WORKSPACE),
        "error output must not leak the workspace id",
    )?;

    // Invalid blob names are rejected before any I/O and never echo the input.
    let err = BlobAddress::parse(WORKSPACE, "PLAINTEXT-secret-name")
        .err()
        .ok_or_else(|| std::io::Error::other("invalid name must be rejected"))?;
    let rendered = format!("{err} {err:?}");
    check(
        !rendered.contains("PLAINTEXT"),
        "invalid-name error must not echo the offending value",
    )
}

fn check_address_validation() -> veil_storage::Result<()> {
    let good = random_blob_name()?;
    check(
        BlobAddress::parse(WORKSPACE, &good).is_ok(),
        "canonical name must parse",
    )?;

    let bad_blob_names: &[String] = &[
        String::new(),
        "blob_550E8400-E29B-41D4-A716-446655440000.vblob".to_owned(), // uppercase hex
        "blob_550e8400-e29b-11d4-a716-446655440000.vblob".to_owned(), // non-v4 UUID
        "blob_550e8400-e29b-41d4-0716-446655440000.vblob".to_owned(), // non-RFC4122 variant
        // Well-formed canonical UUID body with an embedded separator: these
        // isolate separator rejection rather than UUID-shape rejection.
        "blob_550e8400-e29b-41d4-a716-44665544000a/nested.vblob".to_owned(), // path separator
        "blob_550e8400-e29b-41d4-a716-44665544000a\\nested.vblob".to_owned(), // backslash
        "blob_550e8400-e29b-41d4-a716-44665544000\u{0}.vblob".to_owned(),    // NUL
        "blob_550e8400-e29b-41d4-a716-44665544000\u{1}.vblob".to_owned(),    // control char
        "..".to_owned(),
    ];
    for raw in bad_blob_names {
        check(
            BlobAddress::parse(WORKSPACE, raw).is_err(),
            "invalid blob name must be rejected before any I/O",
        )?;
    }

    let bad_workspace_ids: &[&str] = &["", "has space", "path/sep", "path\\sep", "..", "."];
    for raw in bad_workspace_ids {
        check(
            BlobAddress::parse(raw, &good).is_err(),
            "invalid workspace id must be rejected before any I/O",
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Local-filesystem tier assertions
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn check_local_symlink_rejected() -> veil_storage::Result<()> {
    let root = TempRoot::new("symlink")?;
    let backend = LocalStorageBackend::new(root.path())?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"real"))?;

    // Replace the blob with a symlink pointing outside the root.
    let blob_path = root
        .path()
        .join(opaque_partition(addr.workspace_id()))
        .join(addr.blob_id().as_str());
    std::fs::remove_file(&blob_path)?;
    std::os::unix::fs::symlink("/etc/hostname", &blob_path)?;

    check(
        runtime.block_on(backend.get_blob(&addr)) == Err(StorageError::PathTraversal),
        "symlinked blob must be rejected on get",
    )?;
    check(
        runtime.block_on(backend.blob_exists(&addr)) == Err(StorageError::PathTraversal),
        "symlinked blob must be rejected on exists",
    )?;
    check(
        runtime.block_on(backend.delete_blob(&addr)) == Err(StorageError::PathTraversal),
        "symlinked blob must be rejected on delete",
    )?;
    // A symlinked blob named like a canonical blob is excluded from listings.
    let listed = runtime.block_on(backend.list_blobs(addr.workspace_id()))?;
    check(
        listed.is_empty(),
        "symlinked blob must be excluded from listing",
    )?;
    Ok(())
}

#[cfg(unix)]
fn check_local_symlinked_partition_rejected() -> veil_storage::Result<()> {
    let root = TempRoot::new("partlink")?;
    let outside = TempRoot::new("outside")?;
    std::fs::create_dir_all(outside.path())?;
    // Pre-populate the outside directory so we can prove it stays intact.
    let sentinel = outside.path().join("sentinel.vblob");
    std::fs::write(&sentinel, b"outside")?;

    let addr = address(&random_blob_name()?)?;

    // Pre-create the partition path as a symlink escaping the root.
    std::fs::create_dir_all(root.path())?;
    std::os::unix::fs::symlink(
        outside.path(),
        root.path().join(opaque_partition(addr.workspace_id())),
    )?;

    let backend = LocalStorageBackend::new(root.path())?;
    let runtime = rt()?;
    check(
        runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"x"))
            == Err(StorageError::PathTraversal),
        "write through a symlinked partition must be rejected",
    )?;
    check(
        runtime.block_on(backend.put_blob(&addr, WriteCondition::Overwrite, b"x"))
            == Err(StorageError::PathTraversal),
        "overwrite through a symlinked partition must be rejected",
    )?;
    check(
        runtime.block_on(backend.get_blob(&addr)) == Err(StorageError::PathTraversal),
        "get through a symlinked partition must be rejected",
    )?;
    check(
        runtime.block_on(backend.blob_exists(&addr)) == Err(StorageError::PathTraversal),
        "exists through a symlinked partition must be rejected",
    )?;
    check(
        runtime.block_on(backend.delete_blob(&addr)) == Err(StorageError::PathTraversal),
        "delete through a symlinked partition must be rejected",
    )?;
    check(
        runtime.block_on(backend.list_blobs(addr.workspace_id()))
            == Err(StorageError::PathTraversal),
        "list through a symlinked partition must be rejected",
    )?;
    check(sentinel.exists(), "outside files must remain intact")
}

#[cfg(unix)]
fn check_local_symlinked_root_rejected() -> veil_storage::Result<()> {
    let real = TempRoot::new("realroot")?;
    let link_parent = TempRoot::new("linkparent")?;
    // Pre-populate the real root so we can prove files outside the escape
    // target remain intact.
    std::fs::create_dir_all(real.path())?;
    let sentinel = real.path().join("sentinel.vblob");
    std::fs::write(&sentinel, b"outside")?;

    // Make the backend root itself a symlink escaping to the real directory.
    let link = link_parent.path().join("rootlink");
    std::fs::create_dir_all(link_parent.path())?;
    std::os::unix::fs::symlink(real.path(), &link)?;

    let backend = LocalStorageBackend::new(&link)?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;
    check(
        runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"x"))
            == Err(StorageError::PathTraversal),
        "write through a symlinked root must be rejected",
    )?;
    check(
        runtime.block_on(backend.get_blob(&addr)) == Err(StorageError::PathTraversal),
        "get through a symlinked root must be rejected",
    )?;
    check(
        runtime.block_on(backend.blob_exists(&addr)) == Err(StorageError::PathTraversal),
        "exists through a symlinked root must be rejected",
    )?;
    check(
        runtime.block_on(backend.delete_blob(&addr)) == Err(StorageError::PathTraversal),
        "delete through a symlinked root must be rejected",
    )?;
    check(
        runtime.block_on(backend.list_blobs(addr.workspace_id()))
            == Err(StorageError::PathTraversal),
        "list through a symlinked root must be rejected",
    )?;
    check(sentinel.exists(), "outside files must remain intact")
}

#[cfg(unix)]
fn check_local_fifo_rejected() -> veil_storage::Result<()> {
    let root = TempRoot::new("fifo")?;
    let backend = LocalStorageBackend::new(root.path())?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"real"))?;
    let blob_path = root
        .path()
        .join(opaque_partition(addr.workspace_id()))
        .join(addr.blob_id().as_str());
    std::fs::remove_file(&blob_path)?;
    let status = std::process::Command::new("mkfifo")
        .arg(&blob_path)
        .status()
        .map_err(StorageError::from)?;
    check(status.success(), "mkfifo must succeed")?;

    check(
        runtime.block_on(backend.get_blob(&addr)) == Err(StorageError::PathTraversal),
        "FIFO must be rejected on get",
    )?;
    check(
        runtime.block_on(backend.blob_exists(&addr)) == Err(StorageError::PathTraversal),
        "FIFO must be rejected on exists",
    )?;
    Ok(())
}

fn check_local_read_paths_never_create_directories() -> veil_storage::Result<()> {
    let root = TempRoot::new("nomkdir")?;
    let backend = LocalStorageBackend::new(root.path())?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    check(!root.path().exists(), "fresh root must not exist")?;
    check(
        runtime.block_on(backend.get_blob(&addr)) == Err(StorageError::NotFound),
        "get on missing root -> NotFound",
    )?;
    check(
        !runtime.block_on(backend.blob_exists(&addr))?,
        "exists on missing root -> false",
    )?;
    check(
        runtime.block_on(backend.delete_blob(&addr)) == Err(StorageError::NotFound),
        "delete on missing root -> NotFound",
    )?;
    check(
        runtime
            .block_on(backend.list_blobs(addr.workspace_id()))?
            .is_empty(),
        "list on missing root -> empty",
    )?;
    check(
        !root.path().exists(),
        "read/exists/delete/list paths must never create the tree",
    )
}

#[cfg(unix)]
fn check_local_permissions_0700_0600() -> veil_storage::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let root = TempRoot::new("perms")?;
    let backend = LocalStorageBackend::new(root.path())?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, b"x"))?;
    let dir_mode = std::fs::metadata(root.path().join(opaque_partition(addr.workspace_id())))
        .map_err(StorageError::from)?
        .permissions()
        .mode()
        & 0o777;
    check(dir_mode == 0o700, "partition dir must be 0o700")?;
    let file_mode = std::fs::metadata(
        root.path()
            .join(opaque_partition(addr.workspace_id()))
            .join(addr.blob_id().as_str()),
    )
    .map_err(StorageError::from)?
    .permissions()
    .mode()
        & 0o777;
    check(file_mode == 0o600, "blob file must be 0o600")?;
    Ok(())
}

fn check_local_get_bounds_on_oversized_file() -> veil_storage::Result<()> {
    // A pre-existing oversized file on disk (written out-of-band) must fail
    // closed on read at the exact limit + 1 boundary.
    let root = TempRoot::new("bounds")?;
    let backend =
        LocalStorageBackend::with_bounds(root.path(), ResponseBounds::new(4, 64, BODY_LIMIT)?)?;
    let runtime = rt()?;
    let addr = address(&random_blob_name()?)?;

    // Write an exactly-at-limit file directly into the partition.
    let dir = root.path().join(opaque_partition(addr.workspace_id()));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join(addr.blob_id().as_str()), vec![1u8; BODY_LIMIT])?;
    check(
        runtime.block_on(backend.get_blob(&addr))? == vec![1u8; BODY_LIMIT],
        "exact-limit read must succeed",
    )?;

    // Grow the file to limit + 1 in place; read must fail closed.
    std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join(addr.blob_id().as_str()))
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(&[2u8])
        })?;
    let err = runtime
        .block_on(backend.get_blob(&addr))
        .err()
        .ok_or_else(|| std::io::Error::other("oversized read must fail"))?;
    check(
        matches!(err, StorageError::BoundsExceeded { limit, .. } if limit == BODY_LIMIT),
        "oversized read must be BoundsExceeded",
    )?;
    Ok(())
}

fn check_local_traversal_workspace_id_rejected() -> veil_storage::Result<()> {
    // `..`-style workspace ids never reach the filesystem: they are rejected
    // at address validation before any I/O.
    check(
        BlobAddress::parse("..", &random_blob_name()?).is_err(),
        ".. must be rejected",
    )?;
    check(
        BlobAddress::parse("../escape", &random_blob_name()?).is_err(),
        "../escape must be rejected",
    )?;
    check(
        BlobAddress::parse("ws/escape", &random_blob_name()?).is_err(),
        "ws/escape must be rejected",
    )?;
    Ok(())
}

fn check_local_partition_name_is_case_and_colon_safe() -> veil_storage::Result<()> {
    // Distinct workspace ids that would collide on a case-insensitive
    // filesystem (APFS/NTFS) or fail on NTFS (`:` = alternate data stream)
    // must map to distinct, opaque `ws_<64 lowercase hex>` partitions.
    let ids: &[&str] = &["ws-Case", "ws-case", "ws:colon"];
    let mut partitions = Vec::with_capacity(ids.len());
    for raw in ids {
        let ws = WorkspaceId::new(raw).map_err(StorageError::from)?;
        let partition = veil_storage::local::opaque_partition_name(&ws);
        check(
            partition.starts_with("ws_") && partition.len() == 3 + 64,
            "partition name must be `ws_` plus 64 hex chars",
        )?;
        check(
            partition
                .chars()
                .skip(3)
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
            "partition suffix must be strictly lowercase hex",
        )?;
        partitions.push(partition);
    }
    partitions.sort();
    let distinct = partitions.windows(2).all(|w| w[0] != w[1]);
    check(
        distinct,
        "case- and colon-varying ids must map to distinct partitions",
    )?;

    // End-to-end isolation: writes under one workspace id are invisible to the
    // others, and every partition directory is a distinct on-disk directory.
    let root = TempRoot::new("casecolon")?;
    let backend = LocalStorageBackend::new(root.path())?;
    let runtime = rt()?;
    let mut dirs = Vec::with_capacity(ids.len());
    for raw in ids {
        let ws = WorkspaceId::new(raw).map_err(StorageError::from)?;
        let addr = BlobAddress::parse(raw, &random_blob_name()?)?;
        runtime.block_on(backend.put_blob(&addr, WriteCondition::IfNotExists, raw.as_bytes()))?;
        check(
            runtime.block_on(backend.get_blob(&addr))? == raw.as_bytes(),
            "each workspace must read back its own payload",
        )?;
        let listed = runtime.block_on(backend.list_blobs(&ws))?;
        check(
            listed.len() == 1,
            "each partition must hold exactly one blob",
        )?;
        dirs.push(
            root.path()
                .join(veil_storage::local::opaque_partition_name(&ws)),
        );
    }
    dirs.sort();
    check(
        dirs.windows(2).all(|w| w[0] != w[1]),
        "each workspace must own a distinct on-disk partition directory",
    )
}

// ---------------------------------------------------------------------------
// Test entrypoints
// ---------------------------------------------------------------------------

#[test]
fn conformance_round_trip_crud() -> veil_storage::Result<()> {
    check_round_trip_crud(&local_factory())
}

#[test]
fn conformance_if_not_exists_duplicate_rejected() -> veil_storage::Result<()> {
    check_if_not_exists_duplicate_rejected(&local_factory())
}

#[test]
fn conformance_write_condition_overwrite() -> veil_storage::Result<()> {
    check_write_condition_overwrite(&local_factory())
}

#[test]
fn conformance_concurrent_duplicate_if_not_exists() -> veil_storage::Result<()> {
    check_concurrent_duplicate_if_not_exists(&shared_root_factory())
}

#[test]
fn conformance_missing_object_behavior() -> veil_storage::Result<()> {
    check_missing_object_behavior(&local_factory())
}

#[test]
fn conformance_bounds_exact_limit_plus_one() -> veil_storage::Result<()> {
    check_bounds_exact_limit_plus_one(&bounds_factory())
}

#[test]
fn conformance_opaque_only_listing() -> veil_storage::Result<()> {
    check_opaque_only_listing(&local_factory())
}

#[test]
fn conformance_error_strings_never_leak() -> veil_storage::Result<()> {
    check_error_strings_never_leak(&local_factory())
}

#[test]
fn conformance_address_validation() -> veil_storage::Result<()> {
    check_address_validation()
}

#[cfg(unix)]
#[test]
fn local_conformance_symlink_rejected() -> veil_storage::Result<()> {
    check_local_symlink_rejected()
}

#[cfg(unix)]
#[test]
fn local_conformance_symlinked_partition_rejected() -> veil_storage::Result<()> {
    check_local_symlinked_partition_rejected()
}

#[cfg(unix)]
#[test]
fn local_conformance_symlinked_root_rejected() -> veil_storage::Result<()> {
    check_local_symlinked_root_rejected()
}

#[cfg(unix)]
#[test]
fn local_conformance_fifo_rejected() -> veil_storage::Result<()> {
    check_local_fifo_rejected()
}

#[test]
fn local_conformance_read_paths_never_create_directories() -> veil_storage::Result<()> {
    check_local_read_paths_never_create_directories()
}

#[cfg(unix)]
#[test]
fn local_conformance_permissions_0700_0600() -> veil_storage::Result<()> {
    check_local_permissions_0700_0600()
}

#[test]
fn local_conformance_get_bounds_on_oversized_file() -> veil_storage::Result<()> {
    check_local_get_bounds_on_oversized_file()
}

#[test]
fn local_conformance_traversal_workspace_id_rejected() -> veil_storage::Result<()> {
    check_local_traversal_workspace_id_rejected()
}

#[test]
fn local_conformance_partition_name_case_and_colon_safe() -> veil_storage::Result<()> {
    check_local_partition_name_is_case_and_colon_safe()
}
