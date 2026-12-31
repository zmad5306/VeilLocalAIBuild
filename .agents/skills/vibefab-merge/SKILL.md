---
name: vibefab-merge
description: 'Final Merge gate for Veil: trust verified CommandEvidence, Mock-Echo protocol audits, Conformance
  Anti-Carve-Out, and consolidated Adversarial Security review.'
vibefab_phase: merge
contract_version: '1.0'
vibefab_role: merge
---

# Veil Merge Gate

Perform the final high-signal audit before merging to main, grounded in `docs/architecture/01..05*.md`.

## Verification Gates

1. **Trust Verified `CommandEvidence` on PR HEAD SHA:**
   - When deterministic `CommandEvidence` already records a passing run on the exact PR HEAD SHA, **trust it and skip redundant full reruns** (do not re-run the entire workspace test suite or UI build unnecessarily).
   - Inspect whether any gate was skipped, downgraded, or silently exited `0` because a required tool/sidecar was missing (e.g., missing `valgrind` in `scripts/verify-memory-scrubbing.sh`, missing LibreOfficeKit when `VEIL_LOK_REQUIRE_REAL=1` is expected, missing `DATABASE_URL` falling back to `InMemory`, missing MinIO/WebDAV). Any silent skip is a **hard fail**.
   - Check all required CI surfaces that exist on the branch (the first Rust workspace PR MUST establish `rust-toolchain.toml`, root `Cargo.toml` `[workspace.lints]`, and `scripts/audit-unsafe.sh`; omit UI, compose, or sidecar gates only while those surfaces are unbootstrapped, and fail closed once they exist): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `bash scripts/audit-unsafe.sh`, `bash scripts/verify-macos-entitlements.sh --manifest-only`, `cargo test --workspace` (with `postgres`, `minio`, `webdav` sidecars), Desktop UI `tsc --noEmit && vite build && npm test`, `cargo deny check`, `cargo audit`, `npm ci --ignore-scripts && npm audit`, and `docker compose config`.
   - Flag any single test exceeding **15s** latency as a performance/deadlock/Argon2id-config smell to resolve or explicitly justify.

2. **Frozen Security Boundaries Check:**
   - Confirm no unauthorized weakening of `crates/veil-desktop/tauri.conf.json` CSP, `crates/veil-desktop/capabilities/desktop-core.json`, `scripts/audit-unsafe.sh`, `deny.toml`, `.cargo/audit.toml`, or `.github/workflows/**` (all GitHub Actions pinned to full 40-char commit SHAs, top-level `permissions: {}`).

## Final Audit Checklist

### A. Conformance Anti-Carve-Out & End-to-End Wiring
- **Server Store Parity:** Every added/modified method on `IdentityStore`, `SessionStore`, `TotpStore`, `PolicyStore`, `KeyVaultStore`, `EditLeaseStore`, or `AuditStore` is implemented in **both** `InMemory*Store` and `Postgres*Store` with contiguous SQLx migrations, and passes the **exact same** shared conformance suite with zero `#[ignore]`, `cfg` gates, or backend-specific carve-outs.
- **End-to-End Wiring:** Zero orphaned traits, unused SQL migrations, dead config fields, `#[allow(dead_code)]`, or unmounted routes. Every new route is wired in `AppState`, `http.rs`, `main.rs`, and matches `docs/openapi/veil-server-v1.json` `(method, path)` 100%.
- **Zero Production Stubs:** Confirm zero `todo!()`, `unimplemented!()`, `unreachable!()`, `NotImplementedError`, `unwrap()`, `expect()`, `panic!()`, or `rand_core::UnwrapErr` in production code.

### B. Mock-Echo Protocol Audits (Storage & External Wire Specs)
For every modified storage driver or external client test, verify mocks match **real vendor/RFC wire specifications** rather than echoing the client's own assumptions:
- **Direct Nextcloud WebDAV (`webdav.rs`):** URL-encoded `/remote.php/dav/files/<nextcloud_user>/<root_path>/<workspace_id>/<blob_id>` (not `/files/<workspace_id>`); recursive `MKCOL` returning `409` on missing parent (`201`/`405` handled); `If-None-Match: *` returning `412` -> `AlreadyExists` strictly on `IfNotExists` `PUT`; `PROPFIND`/nested paths; custom PEM CA support; response header validation on every verb.
- **Amazon S3 / MinIO (`s3.rs`):** AWS SigV4 with RFC 3986 single-encoding, lowercase region, zeroized signing keys, official test vectors; path-style addressing for IP literal endpoints; `If-None-Match: *` on `PutObject`; idempotent `204 No Content` on `DELETE` handled consistently across trait + conformance tests.
- **Microsoft OneDrive / Graph (`onedrive.rs`):** Must **not** use simple `PUT .../content?@microsoft.graph.conflictBehavior=fail` (ignored by Graph, 4 MiB cap). Must use `POST .../createUploadSession` with `{"item":{"@microsoft.graph.conflictBehavior":"fail"}}` + chunked upload (up to 64 MiB); DriveItem path `.../root:/{ws}/{key}` (not `:/content`) for `HEAD`/`GET` metadata/`DELETE`; single-hop `302 Found` download redirect stripping `Authorization` on the redirected host while keeping `.redirects(0)` elsewhere.
- **Google Drive (`google_drive.rs`):** Complete `GoogleDriveStorageBackend` with zeroizing `GoogleDriveTokenProvider`, partitioned `Veil/<workspace_id>` folders, real endpoint/query/header contracts, pagination, duplicate-name conflict handling, `4xx`/`5xx` mapping, and bounded streaming.
- **Local / Nextcloud Sync (`local.rs`):** `0o700` dir creation only on write (never on `get_blob`/`blob_exists`/`delete_blob`), `O_NOFOLLOW | O_NONBLOCK` reads mapping symlinks to `PathTraversal`, `0o600` `create_new` + `O_NOFOLLOW` temp file -> `sync_all()` -> atomic `hard_link` publish + temp unlink.
- **External Audit WORM / Witness:** Phase A persists `SignedAuditCheckpoint` (`anchored_at = NULL`, zero network I/O inside DB locks); Phase B verifies hash+sig pre-upload and handles `If-None-Match: *` `412` recovery vs tamper. Unanchored verifier (`external_anchor == None`) rejects server-supplied anchors and verifies from `seq == 1` (`GENESIS_AUDIT_HASH`).

### C. Consolidated Adversarial Security Audit (High-Risk Paths)
Run focused adversarial scrutiny whenever the diff touches `crates/veil-crypto/**`, `crates/veil-sandbox/**`, `crates/veil-lok-worker/**`, `crates/veil-server/**`, `crates/veil-storage/**`, `crates/veil-cli/**`, `crates/veil-desktop/src/**`, `crates/veil-desktop/capabilities/**`, `crates/veil-desktop/tauri.conf.json`, `**/migrations/**`, `scripts/audit-unsafe.sh`, `deny.toml`, or `.cargo/audit.toml`:
1. **AAD/HKDF Binding & Malleability:** Verify caller-supplied `(workspace_id, resource_id)` in `blob_stream.rs` (returning `(DocumentMetadata, Zeroizing<Vec<u8>>)`), `(workspace_id, wk_version, manifest_revision)` in `workspace_manifest.rs`, v3 AAD in Keystore, distinct `.vdraft` domain tags (`0x01`/`0x02`/`0x03`), `UnwrapPolicy::HybridOnly` + `was_contributory()` + locally derived `recipient_ml_kem_ek` constant-time check in `kem_wrap.rs`, post-decrypt 3-key check in Keystore v3, `VerifyingKey::verify_strict`, and rejecting `pq_signature.is_some()` when `signature_algorithm == Ed25519`.
2. **Pre-Auth DoS Ceilings:** Reject untrusted Argon2id params with `m_cost > 256 MiB`, `t_cost > 16`, or `p > 8` (fast params `#[cfg(test)]` only); `OwnedSemaphorePermit` moved into `spawn_blocking` with queue timeout (`503`); unknown-account timing equalization; duplicate-handle / per-IP check before hashing on `/v1/auth/register`; `ResponseBounds` header + streaming `take(limit + 1)` caps; `Ed25519::verify_strict` strictly **before** `DpopNonceStore` insertion; duplicate `Authorization`/`X-Veil-DPoP` rejection.
3. **Concurrency, Spray-Eviction & TOCTOU Races:** Strict `L1..L5` Postgres lock ordering; `(client_ip, normalized_handle)` + per-IP rate limiting with TTL pruning + LRU eviction (never `HashMap::iter().next()`) and atomic budget reservation; atomic TOTP `compare_and_advance_step` and `consume_step_up_token`; `WKEK_EPOCH_STALE` enforcement and `expected_revision -> rev + 1` CAS; zero unwrapped keys held across `.await`; re-verified session/workspace/display-protection epochs post-`.await`.
4. **Zeroization, Secrets & OS Isolation:** Swap-pinned `SecretBuffer` (`mmap`/`VirtualAlloc`, `mlock` + `MADV_DONTDUMP`/`MADV_ZERO_WIPE`/`VirtualLock`, strict mode fails closed, volatile word-chunked zeroization + `compiler_fence(SeqCst)`, redacted `Debug` with zero pointer leaks); `SharedSecretHandle<T: Zeroize>`; `Zeroizing<T>` for config secrets/token hashes/SigV4 keys; `CAP_SK != AUDIT_SK`; zero secrets/keys/filenames in logs, errors, `localStorage`, or plaintext disk files; `#![forbid(unsafe_code)]` preserved outside exact `scripts/audit-unsafe.sh` allowlist; `SandboxExecutor` + `VMEM` anonymous pipes (zero TCP/UNO); `WDA_MONITOR` / `NSWindowSharingNone` readback; strict Tauri CSP & safe DOM.

## Verdict Rules

- **APPROVE / MERGE:** Verified `CommandEvidence` passes on PR HEAD SHA (no silent skips), zero conformance carve-outs, end-to-end wiring complete, Mock-Echo audits clean against real wire specs, and zero unresolved findings from the Consolidated Adversarial Security Audit.
- **REQUEST CHANGES / BLOCK:** Any of:
  1. Missing or weak AAD/HKDF domain separation, non-canonical/malleable Ed25519 signature, nonce reuse, or missing zeroization-on-drop / `SecretBuffer` scrubbing.
  2. Pre-auth DoS vector (unbounded HTTP/stream read, missing Argon2id ceiling, nonce-before-verify, early semaphore release).
  3. TOCTOU/CAS race, `L1..L5` lock inversion, non-atomic TOTP/step-up consume, or spray-eviction rate-limit bypass.
  4. Secret/key/token/plaintext/filename leak in logs, errors, WebView storage, or temp files.
  5. SSRF, unsafe redirect, path traversal, permissive CORS/Tauri CSP/capabilities, or `unsafe` outside `scripts/audit-unsafe.sh`.
  6. Conformance carve-out (`#[ignore]`, Postgres split, silent `InMemory` fallback), Mock-Echo shortcut, production stub, unwired migration/trait/route, or OpenAPI drift.
  7. Any weakening of frozen security configs or any fail-open verification script exiting `0` when tools are missing.
