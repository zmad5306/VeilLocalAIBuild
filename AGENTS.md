# AGENTS.md — Veil Engineering Guide

**Veil** is a zero-knowledge, post-quantum, cross-platform document workspace built as a multi-crate Rust workspace (MSRV `1.85+`, `crates/*`) with an Axum + SQLx + PostgreSQL 16 orchestration server (`veil-server`), OS-sandboxed LibreOfficeKit worker (`veil-lok-worker`), and a Tauri v2 desktop app (`crates/veil-desktop`) with a strict TypeScript + Vite UI (`crates/veil-desktop/ui`).

**Read `docs/architecture/01..05*.md` before planning or coding any story.** Those five specs are authoritative:
- [01-system-architecture.md](docs/architecture/01-system-architecture.md) — Crate layers, lints, conformance, and integration rules
- [02-cryptography-and-key-lifecycle.md](docs/architecture/02-cryptography-and-key-lifecycle.md) — `SecretBuffer`, hybrid PQ KEM, AEAD, Keystore v3, Ed25519 transcripts, `.vdraft`
- [03-server-api-and-storage-design.md](docs/architecture/03-server-api-and-storage-design.md) — Axum API, PostgreSQL `L1..L5` locks, Argon2id/TOTP/DPoP, WORM checkpoints, 5 storage drivers
- [04-desktop-ux-editors-and-dlp.md](docs/architecture/04-desktop-ux-editors-and-dlp.md) — Tauri CSP, calm UI copy, layout invariants, LOK tile-canvas, Wiki, DLP watermarks, leases
- [05-os-sandboxing-ci-and-supply-chain.md](docs/architecture/05-os-sandboxing-ci-and-supply-chain.md) — `SandboxExecutor`, Linux/Windows/macOS isolation, CI matrix, Valgrind, SLSA releases

## Repository Map & Layer Boundaries

Strictly respect downward dependencies: `veil-core` -> `veil-crypto` / `veil-storage` / `veil-sandbox` -> `veil-server` / `veil-cli` -> `veil-desktop` / `veil-lok-worker`.

| Path | Unsafe Policy | Role |
| :--- | :--- | :--- |
| `crates/veil-core` | `#![forbid(unsafe_code)]` | Validated domain IDs, shared errors & value primitives |
| `crates/veil-crypto` | Exact allowlist only (`ffi.rs`, `secret_buffer.rs`, `scrub.rs`) | Swap-pinned `SecretBuffer`, `PurgeRegistry`, `SharedSecretHandle<T: Zeroize>`, AEAD, `X25519+ML-KEM-768`, Keystore v3, Ed25519 statements, `.vdraft` |
| `crates/veil-storage` | `#![forbid(unsafe_code)]` | `StorageBackend`, bounded streaming, Local/WebDAV/S3/OneDrive/Google Drive + shared conformance suite |
| `crates/veil-server` | `#![forbid(unsafe_code)]` | Axum API, PostgreSQL 16 + InMemory parity stores, Argon2id/TOTP/DPoP, `CAP_SK`/`AUDIT_SK`, OpenAPI spec |
| `crates/veil-cli` | `#![forbid(unsafe_code)]` | Shared `VeilApiClient` (auto-DPoP), `IdentityPinStore`, `WorkspaceStateStore`, pre-decrypt verifier, CLI |
| `crates/veil-sandbox` | Exact allowlist only (OS FFI modules) | `SandboxExecutor`, authenticated `VMEM` anonymous pipes, Linux/Windows/macOS isolation & capture lock |
| `crates/veil-lok-worker` | Exact allowlist only (LOK C FFI) | Ephemeral LibreOfficeKit worker + `--mock` CI mode |
| `crates/veil-desktop` | `#![forbid(unsafe_code)]` | Tauri v2 backend + `crates/veil-desktop/ui` (strict TS + Vite, zero storage/inline scripts) |

## Universal Engineering Invariants

1. **Zero-Knowledge End-to-End:** Plaintexts, private keys, passphrases, WKEKs, DEKs, filenames, and folder trees exist strictly in client RAM and encrypted local vaults.
2. **Active-Adversary Pre-Decrypt Verification:** Clients verify `IdentityPinStore` -> `DeviceRosterStatement` -> `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` -> `BlobFreshnessCommitment` -> blob SHA-256 -> monotonic pin check **before** decrypting.
3. **Immutable Blind Storage Writes:** Every save writes a new lowercase canonical `blob_<uuid-v4>.vblob` via `WriteCondition::IfNotExists` — zero in-place overwrites.
4. **Memory Safety & Zero Production Stubs:** `#![forbid(unsafe_code)]` in `veil-core`, `veil-storage`, `veil-server`, `veil-cli`, and `veil-desktop`. Deny `unwrap_used`, `expect_used`, `panic`, `dbg_macro`, `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`. Zero `todo!()`, `unimplemented!()`, `unreachable!()`, `NotImplementedError`, or broad `#[allow(...)]` suppressions in production paths.
5. **End-to-End Wiring per Human Story:** Deliver cohesive end-to-end features (~300–1,800 LOC). Never leave orphaned traits, unused SQL migrations, dead config fields, or unmounted routes. Every new `veil-server` store method updates **both** `InMemory*Store` and `Postgres*Store` (with contiguous SQLx migrations) and passes the identical conformance suite with zero `#[ignore]` carve-outs. Update `docs/openapi/veil-server-v1.json` in the same PR.
6. **Calm, Safe Desktop UI:** Use plain business copy (zero crypto jargon). No `localStorage`, `sessionStorage`, `IndexedDB`, `document.cookie`, `blob:` URLs, or `innerHTML` on untrusted data. Never hold unwrapped keys across `.await`.

## Protected & Frozen Security Boundaries

Never weaken or bypass these paths to make a feature or test pass:
- `crates/veil-desktop/tauri.conf.json` (frozen strict CSP)
- `crates/veil-desktop/capabilities/desktop-core.json` (minimal single-window caps)
- `scripts/audit-unsafe.sh` (exact-file unsafe allowlist)
- `deny.toml` and `.cargo/audit.toml` (supply-chain policy)
- `.github/workflows/**`, `**/migrations/**`, `docker-compose*.yml`, `Dockerfile*`
- High-risk adversarial paths: `crates/veil-crypto/**`, `crates/veil-sandbox/**`, `crates/veil-lok-worker/**`, `crates/veil-server/**`, `crates/veil-storage/**`, `crates/veil-cli/**`, `crates/veil-desktop/src/**`

## Fast Targeted & Mandatory Verification Commands

**Greenfield Bootstrap Rule:** The first Rust workspace PR MUST establish `rust-toolchain.toml`, root `Cargo.toml` (`[workspace.lints]` per `01-system-architecture.md`), and `scripts/audit-unsafe.sh`. Run every verification gate below whose repository surface exists on the branch (e.g., UI commands once `crates/veil-desktop/ui/package.json` exists; `scripts/*.sh` once created; PostgreSQL/MinIO/WebDAV sidecars once those backends exist). Once a surface or script exists, its gate is strictly mandatory and fail-closed.

Use targeted commands during iteration, and run full gates before handoff:
- **Targeted Rust tests:** `cargo test -p <crate> --lib <filter>` or `cargo test -p <crate> --test <suite> <filter>`
- **Targeted UI tests:** `npm --prefix crates/veil-desktop/ui test`
- **Format & Lint:** `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings`
- **Workspace Tests (with `DATABASE_URL` + MinIO/WebDAV sidecars):** `cargo test --workspace`
- **Desktop UI Build & Check:** `npm --prefix crates/veil-desktop/ui exec tsc -- --noEmit && npm --prefix crates/veil-desktop/ui run build && npm --prefix crates/veil-desktop/ui test`
- **Unsafe & Entitlement Audits:** `bash scripts/audit-unsafe.sh` and `bash scripts/verify-macos-entitlements.sh --manifest-only`
- **Memory Scrubbing (fail-closed in CI):** `bash scripts/verify-memory-scrubbing.sh` (requires `valgrind`; must exit non-zero when missing)
- **Real LOK Integration (when applicable):** `VEIL_LOK_REQUIRE_REAL=1 cargo test -p veil-lok-worker`
- **Supply Chain & Stack:** `cargo deny check`, `cargo audit`, `npm --prefix crates/veil-desktop/ui ci --ignore-scripts && npm --prefix crates/veil-desktop/ui audit`, `docker compose config`
