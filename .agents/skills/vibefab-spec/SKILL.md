---
name: vibefab-spec
description: Enforce Human-Story granularity, end-to-end wiring, zero-knowledge boundaries, and verifiable
  acceptance criteria for Veil specs.
vibefab_phase: spec
contract_version: '1.0'
---

# Veil Spec Rules

Read the relevant `docs/architecture/01..05*.md` spec before evaluating or refining any issue. GitHub issues are intentionally written as business-level Product Owner user stories (without developer jargon); translate them into concrete technical ACs grounded in `docs/architecture/01..05*.md` rather than flagging missing technical terms as a blocker.

## Scope Boundaries

- **Human-Story Granularity:** Accept cohesive, end-to-end user or platform stories (~300–1,800 LOC). Do **not** split a coherent story into synthetic `Part 1` / `Part 2` micro-PRs (e.g., do not separate a store trait from its PostgreSQL + InMemory implementations, or an endpoint from its OpenAPI entry and integration test).
- **Rescope Triggers:** Only rescope when an issue bundles multiple unrelated epics (e.g., crypto primitive + Tauri UI + CI release pipeline in one ticket) or introduces a parity-breaking / unwired slice (e.g., `InMemory`-only store change, trait without caller, migration without query, driver config without backend implementation).
- **Single-Layer Invariants:** Every story touching `veil-server` stores must include both `InMemory*Store` and `Postgres*Store` plus contiguous SQLx migrations. Every story touching `veil-storage` drivers must include real wire-protocol semantics and conformance coverage. Every story touching `veil-desktop/ui` must enforce zero WebView storage, frozen CSP, and plain business copy.
- **Frozen Files:** Reject scopes that propose weakening `crates/veil-desktop/tauri.conf.json` CSP, `crates/veil-desktop/capabilities/desktop-core.json`, `scripts/audit-unsafe.sh`, `deny.toml`, or `.cargo/audit.toml`.

## Acceptance Criteria Standards

Every AC must be testable, fail-closed, and grounded in `docs/architecture/01..05*.md`:
- **Zero-Knowledge & Pre-Decrypt Proof:** Name exact statements verified before decryption (`IdentityPinStore`, `DeviceRosterStatement`, `WorkspaceAuthorityStatement`, `WkekEpochCommitment`, `BlobFreshnessCommitment`) and state that no plaintext, key, filename, or folder path leaks to server, storage, logs, or WebView storage.
- **Conformance & Wire Fidelity:** State explicitly that `veil-server` tests run identically against both `InMemory` and real PostgreSQL 16 (`DATABASE_URL`), and `veil-storage` tests run against `LocalFs` plus real sidecars (`minio`, `webdav`) or strict vendor-accurate mocks (`onedrive`, `google_drive`).
- **Negative & Edge Cases:** Include concrete failure modes (invalid/malleable Ed25519 sigs, wrong AAD/HKDF binding, stale WKEK `409 WKEK_EPOCH_STALE`, commitment CAS `409 COMMITMENT_CONFLICT`, Argon2id DoS ceilings, symlink/`..` traversal, missing auth/DPoP/step-up, duplicate headers).
- **Desktop UX & DLP:** For UI stories, specify copy tone (zero crypto jargon), layout invariants (`.hub-file-table` fixed layout, single `.hub-modal-body` scroll container, Split View header compacting, Wiki `min-height: 0`), and DLP behavior (watermarks, close button outside watermark host, zero `innerHTML`).
- **Observability & Error Contracts:** Specify typed error codes and HTTP status mappings (including OpenAPI `(method, path)` parity in `docs/openapi/veil-server-v1.json`).

## Blockers

Flag as blocked and halt progression when:
- Required behavior contradicts `docs/architecture/01..05*.md` without an explicit architectural decision.
- A story requires introducing `unsafe` outside the exact-file allowlist in `scripts/audit-unsafe.sh` or relaxing `deny.toml` / `.cargo/audit.toml` / Tauri CSP.
- A story cannot be tested without an unprovisioned secret, hardware enclave, or live external vendor account and lacks a documented sidecar or strict wire-spec mock contract.
