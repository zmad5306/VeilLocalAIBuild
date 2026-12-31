# Veil — Zero-Knowledge, Post-Quantum Secure Document Workspace

**Veil** is a zero-knowledge, post-quantum, cross-platform document management and collaboration platform built for regulated legal, financial, and executive teams. Organizations bring their own commodity cloud storage (Nextcloud, Amazon S3, Google Drive, or Microsoft OneDrive) while guaranteeing that neither the storage provider nor the central orchestration server can ever decrypt document contents, filenames, folder hierarchies, or private keys.

---

## Architecture & Design Documentation

Start here before implementing any user story in GitHub Issues (`#1`–`#33`):

| Document | Scope | Key Product Epics Covered |
| :--- | :--- | :--- |
| **[01 — System Architecture & Workspace Structure](./docs/architecture/01-system-architecture.md)** | Crate boundaries, zero-knowledge trust zones, safety/lint policy, and cross-PR integration & conformance rules. | All Epics (`#1`–`#7`) |
| **[02 — Cryptography, Memory Hygiene & Key Lifecycle](./docs/architecture/02-cryptography-and-key-lifecycle.md)** | Swap-pinned `SecretBuffer`, Post-Quantum Hybrid KEM (`X25519 + ML-KEM-768`), streaming AEAD, Keystore v3, active-adversary `Ed25519` rosters/authority/commitments, and `.vdraft` encryption. | Epics `#1`, `#2`, `#5`, `#7` |
| **[03 — Server API, PostgreSQL & Blind Storage Design](./docs/architecture/03-server-api-and-storage-design.md)** | Axum REST API, PostgreSQL 16 + InMemory store parity, Argon2id/TOTP/DPoP, stale-WKEK revocation, blob commitment CAS, soft edit leases, external WORM audit checkpoints, and all 5 storage driver wire specs. | Epics `#1`, `#2`, `#5`, `#7` |
| **[04 — Desktop UX, Embedded Editors & DLP Design](./docs/architecture/04-desktop-ux-editors-and-dlp.md)** | Hardened Tauri v2 shell, frozen CSP, calm business UI & branding, Workspace Hub, multi-document tabs/Split View, LibreOfficeKit tile-canvas editor, Markdown Wiki, View-Only DLP, watermarks, drafts & conflict UX. | Epics `#1`, `#3`, `#4`, `#5`, `#6` |
| **[05 — OS Sandboxing, Hardware DLP, CI & Supply Chain](./docs/architecture/05-os-sandboxing-ci-and-supply-chain.md)** | Cross-platform `SandboxExecutor`, Linux namespaces/`seccomp`, Windows `AppContainer`/`WDA_MONITOR`, macOS App Sandbox/Seatbelt/`NSWindowSharingNone`/Secure Enclave, CI matrix, Valgrind, and SLSA releases. | Epics `#6`, `#7` |

---

## Non-Negotiable Engineering Invariants

1. **Zero-Knowledge End-to-End:** Private keys, passphrases, WKEKs, DEKs, filenames, folder trees, and document plaintexts exist **strictly inside client memory and encrypted local vaults**.
2. **Active-Adversary Resilience:** Clients never blindly trust the server or storage operator for device keys, workspace roles, key-epoch completeness, or file freshness — all verification and monotonic pinning happen client-side **before decryption**.
3. **Immutable Blind Storage Writes:** Every document and manifest save stages a brand-new randomly named opaque blob (`blob_<uuid-v4>.vblob`) via `WriteCondition::IfNotExists` — zero in-place overwrites.
4. **Memory Safety & Hygiene:** `#![forbid(unsafe_code)]` across `veil-core`, `veil-storage`, `veil-server`, `veil-cli`, and `veil-desktop`; `unwrap_used`, `expect_used`, and `panic` denied in production code; every secret buffer lives in swap-pinned, dump-excluded, zeroized memory.
5. **Real Integration Over Isolated Mocks:** Every server store capability must maintain full PostgreSQL + InMemory conformance parity (no test carve-outs), and every remote storage driver must match real provider wire semantics (not simplified self-matching mocks).
6. **Calm, Jargon-Free User Experience:** End-user Desktop UI copy uses plain business language with zero intimidating cryptographic jargon, strict frozen CSP, and zero WebView storage (`localStorage`/`IndexedDB`/`cookies`/`blob:` URLs).
