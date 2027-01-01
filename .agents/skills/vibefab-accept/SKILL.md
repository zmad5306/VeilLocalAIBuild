---
name: vibefab-accept
description: Local AI pre-PR acceptance, issue-to-User-Story alignment, and Veil architectural fit verification before opening a PR.
vibefab_phase: accept
contract_version: '1.0'
---

# Veil Accept Rules

Verify the complete story against its Acceptance Criteria, full issue-to-User-Story hierarchy, `AGENTS.md`, and `docs/architecture/01..05*.md` before opening a Pull Request.

## Acceptance Checklist

- **Human-Story Completeness:** Every AC is satisfied end-to-end with zero orphaned traits, unused SQL migrations, dead config fields, or stubbed paths (`todo!()`, `unimplemented!()`, `NotImplementedError`).
- **Conformance Parity:**
  - `veil-server` store changes pass identical tests on both `InMemory*Store` and real PostgreSQL 16 (`DATABASE_URL`) with contiguous SQLx migrations and zero `#[ignore]` carve-outs.
  - `veil-storage` changes pass `LocalFs` plus real sidecars (`minio`, `webdav`) or wire-faithful mocks (`onedrive`, `google_drive`).
- **OpenAPI & Contract Sync:** `docs/openapi/veil-server-v1.json` matches the Axum router `(method, path)` 100% when routes change.
- **Security & Frozen Boundaries:**
  - `scripts/audit-unsafe.sh` passes with zero new `unsafe` outside the exact-file allowlist.
  - Frozen security configs (`tauri.conf.json` CSP, `capabilities/desktop-core.json`, `deny.toml`, `.cargo/audit.toml`) remain intact.
  - No secrets, keys, tokens, or plaintext filenames appear in logs, errors, or WebView storage.
- **Desktop UX & DLP (when UI touched):** Plain business copy (no crypto jargon), layout invariants intact (fixed Hub table, single modal scroll container, Split View compact header, Wiki scroll containment), neutral `View only` pill on viewer tabs, close button outside watermark host.
- **Fail-Closed Verification:** Only omit gates whose repo surface is not yet bootstrapped (e.g., UI or scripts before creation); once a surface/script exists, confirm it ran and never silently exited `0` due to a missing tool (`valgrind`, LibreOfficeKit, Docker, `cargo-deny`, `cargo-audit`).

## Repo & Story Fit

- **Full Issue-to-User-Story Alignment:** Verify types, APIs, error variants, schemas, and seams align cleanly up the issue hierarchy to the root User Story (do **not** reject for parent criteria owned by upcoming sibling tasks).
- **Crate Layer Boundaries:** Confirm strict downward dependencies (`veil-core` -> `veil-crypto` / `veil-storage` / `veil-sandbox` -> `veil-server` / `veil-cli` -> `veil-desktop` / `veil-lok-worker`) with zero layer inversions or bolted-on duplicates.
- **Surrounding Repo Wiring:** Use `read_file`/`search_code` when needed to confirm callers, re-exports, migrations, and architecture doc contracts (`docs/architecture/01..05*.md`) integrate cleanly.

## Evidence Standards & Surgical Rejections

- Cite concrete, reproducible evidence tied to the current branch/HEAD SHA: exact commands executed and exit codes (`cargo fmt`, `cargo clippy`, `cargo test`, `scripts/audit-unsafe.sh`, UI checks), active sandbox sidecars (`postgres`, `minio`, `webdav`), and any single test exceeding **15s**.
- **No Vague Rejections:** Only reject for concrete unmet ACs or objective repo/architecture/story misalignments. For **every** failed item (`criteria_results` or `alignment_checks`), state the exact `file_path` (and symbol) and a minimal `required_fix` so Build fixes it directly without wandering.
