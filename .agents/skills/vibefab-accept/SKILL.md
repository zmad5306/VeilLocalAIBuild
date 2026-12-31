---
name: vibefab-accept
description: Final pre-PR acceptance verification and evidence standards for Veil stories.
vibefab_phase: accept
contract_version: '1.0'
---

# Veil Accept Rules

Verify the complete story against its Acceptance Criteria and `docs/architecture/01..05*.md` before opening a Pull Request.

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

## Evidence Standards

Cite concrete, reproducible evidence tied to the current branch/HEAD SHA:
- Exact commands executed and exit codes (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `scripts/audit-unsafe.sh`, UI `tsc --noEmit && vite build && npm test`).
- Explicit note of which sandbox sidecars (`postgres`, `minio`, `webdav`) and environment flags (`DATABASE_URL`, `VEIL_LOK_REQUIRE_REAL=1`) were active.
- Call out any single test exceeding **15s** latency, and note any verification gate that could not run in this environment (do **not** mark it passed).
- Provide concise PR-ready summary mapping each AC to the verifying test name(s) and key files changed.
