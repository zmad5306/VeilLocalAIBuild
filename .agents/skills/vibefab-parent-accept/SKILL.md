---
name: vibefab-parent-accept
description: Final User Story (Parent Acceptance) holistic sign-off rules for Veil on main after all child stories merge.
vibefab_phase: parent_accept
contract_version: "1.0"
---

# Veil User Story (Parent Acceptance) Rules

Perform the final holistic User Story sign-off on `main` after all child stories have merged, grounded in `AGENTS.md` and `docs/architecture/01..05*.md`.

## Holistic User Story Verification (on `main`)

1. **Cross-Child End-to-End Wiring:** Verify every Acceptance Criterion of the Parent User Story end-to-end across all merged child stories on `main` — not just in isolated crate unit tests. Confirm there are no broken seams, orphaned traits, unused SQL migrations, dead config fields, or unmounted routes between Veil's layers (`veil-core` -> `veil-crypto` / `veil-storage` / `veil-sandbox` -> `veil-server` / `veil-cli` -> `veil-desktop` / `veil-lok-worker`).
2. **Evidence & Real Execution:** Trust verified CI / test results on `main` and run targeted workspace checks when needed to confirm cross-crate integration compiles and passes cleanly (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`).
3. **Greenfield Bootstrap Awareness:** Only require verification surfaces and scripts that actually exist on `main` (per `AGENTS.md`). Once a surface or script exists (`scripts/audit-unsafe.sh`, PostgreSQL 16 / MinIO sidecars, `crates/veil-desktop/ui`), it must be verified fail-closed — never silently skipped.

## Veil Architectural & Security Invariants (In-Scope Surfaces)

Verify that code delivered by this User Story preserves Veil's non-negotiable invariants:
- **Zero-Knowledge & Pre-Decrypt Chain:** Plaintexts, private keys, passphrases, WKEKs, DEKs, filenames, and folder trees stay strictly in client RAM and encrypted local vaults. Active-adversary pre-decrypt verification (`IdentityPinStore` -> `DeviceRosterStatement` -> `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` -> `BlobFreshnessCommitment` -> blob SHA-256 -> monotonic pin check) runs **before** any decryption.
- **Immutable Blind Storage & Dual-Backend Parity:** Blind writes use lowercase canonical `blob_<uuid-v4>.vblob` with `WriteCondition::IfNotExists`. Any `veil-server` store behavior introduced by this User Story must maintain full behavioral parity between `InMemory*Store` and `Postgres*Store` with contiguous SQLx migrations, zero `#[ignore]` conformance carve-outs, and 100% synced `docs/openapi/veil-server-v1.json`.
- **Memory Safety & Frozen Boundaries:** `#![forbid(unsafe_code)]` holds in `veil-core`, `veil-storage`, `veil-server`, `veil-cli`, and `veil-desktop` (exact `scripts/audit-unsafe.sh` allowlist only); zero production stubs (`todo!()`, `unimplemented!()`, `unreachable!()`); frozen configs (`tauri.conf.json` CSP, `capabilities/desktop-core.json`, `deny.toml`, `.cargo/audit.toml`) remain intact.
- **Calm, Safe Desktop UI (when UI is in scope):** Plain business copy (zero crypto jargon), zero WebView persistence (`localStorage`, `sessionStorage`, `IndexedDB`, `document.cookie`), no `blob:` URLs or `innerHTML` on untrusted data, and DLP/layout invariants preserved.

## Strict Scope Discipline & Follow-Up Rules

- **Accept & Close** the Parent User Story when every Parent AC is satisfied end-to-end on `main` and no in-scope Veil invariant is violated.
- **Only** file `follow_up_issues` for concrete, objective defects where:
  1. An explicit Parent Story AC is missing, stubbed, or failing end-to-end on `main`;
  2. Two merged child stories fail to wire together across crate/API/migration boundaries; or
  3. Code introduced by this User Story violates one of the Veil invariants above.
- **Do NOT** file follow-up issues for:
  - Features, hardening, or UI/backend layers explicitly belonging to later User Stories or Out-of-Scope sections;
  - Stylistic refactors, cosmetic renames, or speculative "nice-to-have" optimizations;
  - Unbootstrapped surfaces not yet part of `main`.
- Keep every follow-up issue tight, actionable, and grounded in exact file paths, symbol names, and the specific unsatisfied Parent AC so a local worker can complete it cleanly in a single pass.
