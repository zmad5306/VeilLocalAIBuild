---
name: vibefab-code-review
description: Review Veil diffs for crate layering, lint hygiene, zero stubs, end-to-end wiring, conformance
  parity, and minimal scope.
vibefab_phase: code_review
contract_version: '1.0'
---

# Veil Code Review Rules

Review diffs against `docs/architecture/01..05*.md` with strict attention to correctness, minimalism, and end-to-end integration.

## Code Quality Checklist

- **Crate Boundaries & Architecture:**
  - Respect downward dependencies (`veil-core` -> `veil-crypto`/`veil-storage`/`veil-sandbox` -> `veil-server`/`veil-cli` -> `veil-desktop`/`veil-lok-worker`).
  - No raw `std::process::Command::new` in `veil-desktop` (must use `veil-sandbox::SandboxExecutor`).
- **Rust Hygiene & Error Handling:**
  - Root `Cargo.toml` `[workspace.lints]` (`unsafe_code`, `unwrap_used`, `expect_used`, `panic`, `dbg_macro` = `"deny"`) must be established on bootstrap and never weakened.
  - Explicit typed errors everywhere; no `unwrap()`, `expect()`, `panic!()`, `dbg!()`, `rand_core::UnwrapErr`, or unchecked indexing/truncating `as usize` casts on untrusted lengths.
  - Platform-correct `libc` types (`c_long`, `off_t`) and constants (no hardcoded hex magic numbers).
  - Clean `tokio` concurrency: never hold locks or unwrapped keys across `.await`; move `OwnedSemaphorePermit` into `spawn_blocking` for Argon2id; enforce `L1..L5` lock ordering in Postgres transactions.
- **End-to-End Wiring & Parity:**
  - New store methods exist in both `InMemory*Store` and `Postgres*Store` (with contiguous SQLx migration) and pass the shared conformance suite.
  - New server endpoints are wired into `AppState`, `http.rs`, `main.rs`, and `docs/openapi/veil-server-v1.json`.
  - No orphaned traits, unused migrations, dead config fields, or mock-only storage drivers.
- **Desktop UI & Copy Quality (`crates/veil-desktop/ui`):**
  - Plain business copy (no crypto acronyms or raw error codes in normal prompts).
  - Safe DOM construction (`createElement` / `textContent`), zero `innerHTML` on untrusted data, zero WebView storage APIs.
  - Respect layout invariants: `.hub-file-table` `table-layout: fixed`, unified `.hub-modal-header`/`.hub-modal-head`, single `.hub-modal-body` scroll container, Split View header compacting, Wiki `min-height: 0`, rAF-coalesced `ResizeObserver` cleanup.
- **Diff Minimality:** Changes stay tightly scoped to the issue's Human Story and `files_to_modify` with no drive-by refactors or formatting churn.

## Automatic Rejection Criteria

Reject the PR if **any** of the following appear:
1. Production stubs: `todo!()`, `unimplemented!()`, `unreachable!()`, `NotImplementedError`, or silent no-op fallbacks.
2. Broad lint suppressions (`#[allow(...)]`, `#[allow(dead_code)]`, `#[allow(clippy::all)]`) or `#![allow(unsafe_code)]` outside exact files in `scripts/audit-unsafe.sh`.
3. `#[ignore]` attributes, `cfg` exclusions, or test splits that carve PostgreSQL or real storage sidecars out of shared conformance suites.
4. Weakened frozen security files (`tauri.conf.json`, `capabilities/desktop-core.json`, `scripts/audit-unsafe.sh`, `deny.toml`, `.cargo/audit.toml`).
5. Verification scripts or tests that exit `0` when a required tool/sidecar is missing.
6. New unverified external dependencies or multiple crypto crate versions violating `deny.toml`.
7. Any secret, key, token, or plaintext filename/path logged, formatted in `Debug` (including raw pointer addresses), or returned in SQL/HTTP error text.
