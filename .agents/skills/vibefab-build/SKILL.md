---
name: vibefab-build
description: 'Compact local Build execution micro-skill for Veil: Symbol Compass, build_brief, strict
  allowlist, fast tests, zero stubs.'
vibefab_phase: build
contract_version: '1.0'
---

# Veil Build Rules

## Fast Iteration Loop

1. Read the **Symbol Compass** and Plan's **`build_brief`** first — treat both as your primary execution contract.
2. Under **Multi-Step Build Progress**, work strictly on the **active step** only; do not jump ahead or refactor unrelated files.
3. Stay strictly inside **`files_to_modify`** (hard write allowlist). Never touch frozen security files (`tauri.conf.json`, `capabilities/desktop-core.json`, `scripts/audit-unsafe.sh`, `deny.toml`, `.cargo/audit.toml`) unless explicitly listed.
4. Iterate using Plan's **`targeted_test_command`** (e.g., `cargo test -p <crate> --lib <filter>` or `npm --prefix crates/veil-desktop/ui test`).

## Pre-Handoff Verification

Before handing off the step or story, run in one pass where practical:
- Targeted unit/conformance tests covering the changed seam (with `DATABASE_URL` / sidecars if configured).
- `cargo fmt --all -- --check` and `cargo clippy -p <touched_crate> --all-targets -- -D warnings`.
- If `crates/veil-desktop/ui` was touched: `npm --prefix crates/veil-desktop/ui exec tsc -- --noEmit && npm --prefix crates/veil-desktop/ui test`.
- If `scripts/audit-unsafe.sh` exists and Rust files changed: `bash scripts/audit-unsafe.sh`.

## Implementation Guardrails

- **Zero Production Stubs:** Never leave `todo!()`, `unimplemented!()`, `unreachable!()`, `NotImplementedError`, empty catch/fallback arms, or `#[allow(dead_code)]` in production code.
- **No Hidden Panics:** Return typed errors; do not use `unwrap()`, `expect()`, `panic!()`, `rand_core::UnwrapErr`, or unchecked indexing in production paths.
- **Unsafe Policy:** Keep `#![forbid(unsafe_code)]` in `veil-core`, `veil-storage`, `veil-server`, `veil-cli`, and `veil-desktop`. Never add `unsafe` outside the exact-file allowlist.
- **Security Hygiene:** Use `SecretBuffer` / `Zeroizing<T>` for secrets, `ed25519_dalek::VerifyingKey::verify_strict`, `OpaqueBlobName::random()` with `IfNotExists`, and explicit `L1..L5` lock ordering in Postgres transactions.
- **UI Safety:** Zero `localStorage`/`sessionStorage`/`IndexedDB`/`cookie`/`blob:` URLs, zero `innerHTML` on untrusted data, zero crypto jargon in user copy, and never hold unwrapped keys across `.await`.
