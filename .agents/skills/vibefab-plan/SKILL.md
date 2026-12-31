---
name: vibefab-plan
description: Plan Veil changes with crate boundaries, strict write allowlists, risk tagging, tight build
  briefs, and seam-aligned build steps.
vibefab_phase: plan
contract_version: '1.0'
---

# Veil Plan Rules

Consult `docs/architecture/01..05*.md` and inspect existing crates before finalizing the plan.

## Architecture & Boundaries

- **Crate Layering:** Respect strict downward dependencies (`veil-core` -> `veil-crypto` / `veil-storage` / `veil-sandbox` -> `veil-server` / `veil-cli` -> `veil-desktop` / `veil-lok-worker`). Never call `std::process::Command::new` directly in `veil-desktop` (must go through `veil-sandbox::SandboxExecutor`).
- **Exact-File Write Allowlist (`files_to_modify`):** List the exact minimal set of files Build is permitted to create or edit (enforced as Build's hard write allowlist). Include companion files required for end-to-end wiring:
  - Store changes: trait + `InMemory*Store` + `Postgres*Store` + contiguous SQLx migration + shared conformance suite.
  - Route changes: handler + `AppState`/`http.rs`/`main.rs` wiring + `docs/openapi/veil-server-v1.json`.
  - Storage drivers: backend implementation + shared `StorageBackend` conformance suite.
  - Desktop UI: backend IPC + `crates/veil-desktop/ui` TS/CSS + regression tests.
- **Frozen Security Files:** Never include `tauri.conf.json`, `capabilities/desktop-core.json`, `scripts/audit-unsafe.sh`, `deny.toml`, or `.cargo/audit.toml` in `files_to_modify` unless the issue explicitly targets a hardening update (or initially creates them on greenfield bootstrap).
- **Greenfield Bootstrap:** If the workspace is not yet initialized, include `rust-toolchain.toml`, root `Cargo.toml` (`[workspace.lints]`), and `scripts/audit-unsafe.sh` in `files_to_modify` on the first Rust PR; do not add nonexistent future crates or UI paths.
- **No Production Stubs:** Plan complete, error-typed implementations with zero `todo!()`, `unimplemented!()`, `unreachable!()`, or `#[allow(dead_code)]` placeholders.

## Risk Surface Tagging

Tag every plan touching any of these adversarial/protected surfaces so downstream security & merge reviews escalate appropriately:
- `crates/veil-crypto/**` — `SecretBuffer`, `SharedSecretHandle<T: Zeroize>`, AEAD/AAD, `X25519+ML-KEM-768`, Keystore v3, Ed25519 transcripts, `.vdraft`.
- `crates/veil-sandbox/**`, `crates/veil-lok-worker/**` — OS confinement, `VMEM` anonymous pipes, `tmpfs` / `AppContainer` / Seatbelt, display-capture locks.
- `crates/veil-server/**`, `**/migrations/**` — Auth, Argon2id semaphore, TOTP/step-up atomicity, DPoP ratchet, `L1..L5` lock ordering, stale-WKEK, commitment CAS, WORM checkpoints.
- `crates/veil-storage/**` — SigV4, WebDAV/S3/OneDrive/GDrive wire semantics, `IfNotExists`, `O_NOFOLLOW`, `ResponseBounds`, SSRF/redirect guards.
- `crates/veil-cli/**`, `crates/veil-desktop/src/**` — Pre-decrypt pin stores, `rfd` native upload, IPC boundary, key lifetimes across `.await`.
- `crates/veil-desktop/tauri.conf.json`, `capabilities/**`, `scripts/audit-unsafe.sh`, `deny.toml`, `.cargo/audit.toml`, `.github/workflows/**`.

## Compiling the Build Brief

Write a tight, issue-specific `build_brief` of **3–6 concrete directives** covering:
1. Exact architecture doc invariant(s) and crate/module seams to implement (no generic boilerplate).
2. Security invariants that must hold (e.g., exact AAD tuple, `verify_strict` before nonce insert, `L1..L5` lock order, `Zeroizing` types, no keys held across `.await`).
3. Parity & wiring targets (both `InMemory` + `Postgres`, OpenAPI path, shared conformance test file).
4. Exact failure codes/HTTP statuses and negative test cases to add.
5. Explicit non-goals / frozen files not to touch.

## Multi-Step Decomposition & Targeted Tests

- **`targeted_test_command`:** Always specify the fastest high-signal command covering the changed seam (e.g., `cargo test -p veil-crypto --lib kem_wrap`, `cargo test -p veil-server --test store_conformance`, or `npm --prefix crates/veil-desktop/ui test`). Avoid full workspace builds for inner-loop iteration.
- **`build_steps`:**
  - Leave `build_steps` **empty** for small stories (<= ~400 LOC).
  - For stories > ~400 LOC, split into **2–6 seam-aligned steps** (~150–400 LOC each) on the **same branch** — e.g., (1) core types/migrations + crypto/store layer, (2) server handlers/OpenAPI + conformance wiring, (3) client/UI integration + regression tests. Every step must leave the crate compiling and pass its targeted tests. Never split a `Postgres` implementation from its `InMemory` trait contract into separate PRs.
- **Sidecar Awareness:** Note when tests require `DATABASE_URL` (PostgreSQL 16), MinIO (S3), or WebDAV sidecars, or `VEIL_LOK_REQUIRE_REAL=1`.
