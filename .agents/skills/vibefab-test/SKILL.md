---
name: vibefab-test
description: Verify Veil with real PostgreSQL/MinIO/WebDAV sidecars, conformance anti-carve-out, fail-closed
  scripts, and latency checks.
vibefab_phase: test
contract_version: '1.0'
---

# Veil Test Rules

Validate real behavior end-to-end against authoritative invariants in `docs/architecture/01..05*.md`.

## Verification Commands

Run every gate whose repository surface exists on the branch (skip UI, `docker compose`, or `scripts/*.sh` only while unbootstrapped; once a surface/script exists, missing tools or silent exit `0` is a hard failure):
- **Format & Lint:** `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
- **Unsafe & Entitlement Audits:** `bash scripts/audit-unsafe.sh` and `bash scripts/verify-macos-entitlements.sh --manifest-only`
- **Workspace Tests (with sidecars):** `cargo test --workspace` with `sandbox.services` (`postgres`, `minio`, `webdav`) enabled and `DATABASE_URL` exported for PostgreSQL 16.
- **Desktop UI:** `npm --prefix crates/veil-desktop/ui exec tsc -- --noEmit && npm --prefix crates/veil-desktop/ui run build && npm --prefix crates/veil-desktop/ui test`
- **Memory Scrubbing (Linux CI):** `bash scripts/verify-memory-scrubbing.sh` — **fail-closed hygiene:** flag and fail if any verification script exits `0` when a required tool (`valgrind`, LibreOfficeKit, `cargo-deny`, `cargo-audit`, Docker) is missing or skipped silently.
- **Real LOK Integration:** `VEIL_LOK_REQUIRE_REAL=1 cargo test -p veil-lok-worker` when LibreOffice is installed (never treat `--mock` mode as a substitute for real LOK acceptance).
- **Supply Chain & Compose:** `cargo deny check`, `cargo audit`, `npm --prefix crates/veil-desktop/ui ci --ignore-scripts && npm --prefix crates/veil-desktop/ui audit`, `docker compose config`.

## Coverage & Edge-Case Bar

- **Conformance Anti-Carve-Out (Mandatory):**
  - `veil-server` shared store conformance suite MUST execute every test identically against **both** `InMemory*Store` and real PostgreSQL 16 (`DATABASE_URL`) with contiguous SQLx migrations. Reject any `#[ignore]`, `cfg` gate, or backend-specific split that exempts Postgres from atomic concurrency, CAS, lease, TOTP replay, or nonce-replay tests.
  - `veil-storage` shared `StorageBackend` conformance suite MUST run against `LocalFs` plus real wire-protocol sidecars for **S3 (MinIO)** and **WebDAV** (ETag/`If-None-Match: *` CAS, recursive `MKCOL`, `PROPFIND`, nested paths, atomic upload/delete).
  - HTTP-mocked cloud drivers (`onedrive`, `google_drive`) must verify real vendor endpoints, query/header contracts, `302` redirect stripping of `Authorization`, 4 MiB upload-session threshold, pagination, `If-Match`/conflict handling, and `4xx`/`5xx` mapping — never self-matching stub echoes.
- **Negative & Adversarial Tests:** Cover rejected non-canonical/malleable Ed25519 sigs (`pq_signature.is_some()` with `Ed25519`), wrong/swapped AAD & recipient ML-KEM ek mismatch, Argon2id untrusted cost bounds (`m_cost > 256 MiB`, `t_cost > 16`, `p > 8`), duplicate `Authorization`/`X-Veil-DPoP` headers, `WKEK_EPOCH_STALE`, `COMMITMENT_CONFLICT`, `O_NOFOLLOW` symlink traversal, FIFO `O_NONBLOCK` hangs, and `ResponseBounds` overflow.
- **Per-Test Latency (>15s) Awareness:** Flag any single unit or integration test exceeding **15s** (usually accidental production-cost Argon2id in unit tests instead of `#[cfg(test)]` fast params, missing per-test timeouts, deadlock/lock-order contention `40P01`, or hung HTTP/FIFO reads).
- **UI & CSS Regression Checks:** Verify `.hub-file-table` fixed layout, single `.hub-modal-body` scroll container, Split View header compacting, Wiki `min-height: 0` scroll containment, neutral `View only` pill on viewer tabs, and outer Close button placement.
- **Sandbox Sidecars:** Use `sandbox.services` (`postgres`, `minio`, `webdav`) bound to `127.0.0.1` via `DATABASE_URL` and local sidecar URLs; never silently fall back to `InMemory` when `DATABASE_URL` is expected.
