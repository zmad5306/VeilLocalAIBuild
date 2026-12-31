# 01 — System Architecture & Workspace Structure

This document defines Veil's overall architecture, trust boundaries, Rust workspace layout, safety/lint standards, and cross-component integration rules.

---

## 1. High-Level System Architecture

Veil decouples **access control & encrypted key orchestration** (`veil-server` + PostgreSQL) from **opaque encrypted file storage** (`veil-storage` -> Nextcloud, S3, Google Drive, OneDrive) and executes **all cryptography, plaintext editing, and verification strictly on the client** (`veil-desktop` / `veil-cli` + OS-sandboxed `veil-lok-worker`).

```mermaid
flowchart TB
    subgraph Client["Client Endpoint (macOS / Windows / Linux)"]
        UI["Tauri v2 Untrusted WebView (TypeScript)\nStrict CSP · Zero storage · Zero fs/net perms"]
        DT["veil-desktop (Rust · forbid unsafe)\nSession/Vault RAM · Verification · IPC · DLP"]
        CLI["veil-cli (Shared Client Core & Admin CLI)\nKeystore v3 · IdentityPinStore · WorkspaceStateStore"]
        SB["veil-sandbox (OS Isolation & Capture Lock)\nNamespaces / AppContainer / Seatbelt / Display Lock"]
        LOK["veil-lok-worker (Ephemeral Sandboxed Child)\nLibreOfficeKit · Zero Network · Anonymous OS Pipe"]
        CRYPTO["veil-crypto (Swap-Pinned SecretBuffer)\nX25519+ML-KEM-768 · AEAD · Ed25519 · Drafts"]
        STOR["veil-storage (Blind Storage Drivers)\nLocal · Nextcloud WebDAV · S3 · GDrive · OneDrive"]

        UI <-->|"Tauri IPC + Binary Streams"| DT
        DT --> CLI
        DT --> SB
        SB <-->|"Authenticated VMEM OS Pipe"| LOK
        DT --> CRYPTO
        CLI --> CRYPTO
        CLI --> STOR
        DT --> STOR
    end

    subgraph Server["Orchestration Plane (Zero-Knowledge)"]
        SRV["veil-server (Axum REST API)\nArgon2id · TOTP · DPoP · RBAC/ABAC · CAP_SK · AUDIT_SK"]
        PG["PostgreSQL 16\nPublic Keys · Signed Rosters · Wrapped Envelopes · Audit Log"]
        SRV <--> PG
    end

    subgraph External["Untrusted Commodity Storage & WORM"]
        BLIND["Blind Cloud Storage\nOpaque blob_<uuid>.vblob (IfNotExists only)"]
        WORM["External S3 Object Lock WORM / Witness\nSigned Audit Checkpoints"]
    end

    DT <-->|"HTTPS + Bearer + X-Veil-DPoP"| SRV
    CLI <-->|"HTTPS + Bearer + X-Veil-DPoP"| SRV
    STOR <-->|"HTTPS / Local IfNotExists"| BLIND
    SRV -.->|"Async Phase B Outbox"| WORM
```

---

## 2. Technology Stack & Multi-Crate Cargo Workspace

**Recommended Stack:**
- **Core, Crypto, Storage, Server, CLI, Sandbox & Desktop Backend:** Rust (pinned via `rust-toolchain.toml`, MSRV `1.85+`, Edition `2021`/`2024`).
- **Desktop Shell & UI:** Tauri v2 + TypeScript + Vite (native OS WebViews — `WKWebView`, `WebView2`, `WebKitGTK` — zero bundled Node/Chromium runtime).
- **Embedded Office Editing:** Out-of-process `veil-lok-worker` loading LibreOfficeKit (`libsofficeapp`) over authenticated anonymous OS pipes (zero loopback TCP/UNO ports).
- **Database:** PostgreSQL 16 via SQLx with embedded SQL migrations and an InMemory parity implementation for deterministic testing.

### Crate Layout (`crates/*`)

| Crate | Unsafe Policy | Primary Responsibilities |
| :--- | :--- | :--- |
| `crates/veil-core` | `#![forbid(unsafe_code)]` | Validated domain IDs (`UserId`, `WorkspaceId`, `ResourceId`, `DeviceId`), shared error/value primitives. |
| `crates/veil-crypto` | Audited allowlist ONLY (`ffi.rs`, `secret_buffer.rs`, `scrub.rs`) | Swap-pinned `SecretBuffer`, `PurgeRegistry`, `SharedSecretHandle<T: Zeroize>`, chunked AEAD, `X25519 + ML-KEM-768` hybrid KEM, `WorkspaceManifest`, Keystore v3, `Ed25519` transcripts/rosters/authority/commitments, `SealedDraft`. |
| `crates/veil-storage` | `#![forbid(unsafe_code)]` | `StorageBackend` trait, bounded HTTP streaming, Local/Nextcloud Sync, Direct Nextcloud WebDAV, S3, OneDrive, Google Drive drivers + shared conformance suite. |
| `crates/veil-server` | `#![forbid(unsafe_code)]` | Axum REST API, PostgreSQL + InMemory parity stores, Argon2id auth, TOTP MFA + JIT step-up, `X-Veil-DPoP`, RBAC/ABAC + `CAP_SK`, wrapped-key vault + stale-WKEK enforcement, commitment CAS, soft edit leases, `AUDIT_SK` WORM checkpoints, OpenAPI spec. |
| `crates/veil-cli` | `#![forbid(unsafe_code)]` | Shared `VeilApiClient` (auto-DPoP), local `IdentityPinStore` & `WorkspaceStateStore`, commitment/roster verification engine, envelope codec, and full CLI binary. |
| `crates/veil-sandbox` | Audited allowlist ONLY (OS FFI modules) | `SandboxExecutor`, authenticated `VMEM` anonymous OS pipes, `SandboxPostureManager`, Linux namespaces/`seccomp`, Windows `AppContainer`/`WDA_MONITOR`, macOS App Sandbox/Seatbelt/`NSWindowSharingNone`/Secure Enclave. |
| `crates/veil-lok-worker` | Audited allowlist ONLY (LOK C FFI) | Ephemeral out-of-process LibreOfficeKit worker binary + deterministic `--mock` mode for CI. |
| `crates/veil-desktop` | `#![forbid(unsafe_code)]` | Tauri v2 backend (`DesktopAppState`, IPC handlers, LOK bridge, draft manager, edit-lease coordinator, native upload) + `ui/` TypeScript frontend. |

---

## 3. Workspace Safety, Lint & Audit Standards

Configure `[workspace.lints]` in the root `Cargo.toml`:

```toml
[workspace.lints.rust]
unsafe_code = "deny"
unsafe_op_in_unsafe_fn = "deny"

[workspace.lints.clippy]
undocumented_unsafe_blocks = "deny"
multiple_unsafe_ops_per_block = "deny"
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
dbg_macro = "deny"
```

- **Exact-File Unsafe Allowlist (`scripts/audit-unsafe.sh`):** Maintain a strict per-file allowlist (never broad crate `src/` prefixes) listing only the exact audited files permitted to contain `unsafe` (`crates/veil-crypto/src/ffi.rs`, `secret_buffer.rs`, `scrub.rs`; OS-specific `veil-sandbox` FFI files; `veil-lok-worker` FFI module). Fail closed on any `unsafe` block or `allow(unsafe_code)` outside that exact list.
- **No Hidden Panics:** Never bypass `clippy::unwrap_used` via `rand_core::UnwrapErr`, `unreachable!`, or unchecked indexing in production paths; return typed errors everywhere.

---

## 4. Cross-Component Integration & Quality Rules

To avoid siloed code drift across incremental deliveries:

1. **Zero Conformance Carve-Outs:** Whenever a store trait (`IdentityStore`, `PolicyStore`, `KeyVaultStore`, `AuditStore`, `SessionStore`, `TotpStore`, `EditLeaseStore`) adds a method or field, **both** the InMemory and PostgreSQL implementations (plus SQL migration) MUST be updated in the same PR and pass the exact same conformance suite. Never split a failing Postgres contract out of conformance tests.
2. **Wire Everything End-to-End:** Do not leave orphaned traits, unused SQL migrations, or `#[allow(dead_code)]` config fields. Every new store, auth flow, or endpoint must be wired into `AppState`, `http.rs`, `main.rs`, and `docs/openapi/veil-server-v1.json`.
3. **Real Wire Fidelity Over Mock-Echo:** Mock servers in storage tests MUST accurately mirror real third-party protocol behavior (e.g., Nextcloud `/remote.php/dav/files/<user>/` + `MKCOL` `409` on missing parent; S3 idempotent `204` on `DELETE`; Microsoft Graph `302` download redirect + 4 MiB simple-upload limit + upload session conflict semantics).
4. **Frozen Security Boundaries:** Once established, `tauri.conf.json` CSP, `capabilities/desktop-core.json`, `scripts/audit-unsafe.sh`, `deny.toml`, and `.cargo/audit.toml` may not be weakened to make a feature or test pass.
