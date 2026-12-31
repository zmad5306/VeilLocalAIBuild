# 05 — OS Sandboxing, Hardware DLP, CI & Supply-Chain Design

This document specifies native OS isolation (`crates/veil-sandbox`), display-capture locking, hardware attestation, CI verification gates, and the verifiable release pipeline.

---

## 1. Cross-Platform Sandbox Abstraction (`crates/veil-sandbox`)

- **`SandboxExecutor` Trait:** Every untrusted child worker (`veil-lok-worker`) MUST launch through `SandboxExecutor::spawn(policy)` — zero raw `std::process::Command::new` in `veil-desktop`.
- **Authenticated Anonymous OS Memory Pipes (`VMEM`):** Bidirectional OS anonymous pipes framed with `VMEM` headers, 256-bit CSPRNG per-channel authentication token verified in constant time, and bounded 64 KiB payload frames. Zero loopback TCP ports.
- **`SandboxPostureManager`:**
  - **`Strict` Mode:** Refuses to open documents if the native OS sandbox fails to initialize.
  - **`PlatformAdaptive` Mode:** Permits fallback to pipe-isolated `OsPipeSandboxExecutor` **strictly on pre-submission startup failure** — NEVER after any document bytes have been sent to a worker.

---

## 2. Per-OS Confinement & Display-Capture DLP

### 2.1 Linux (`crates/veil-sandbox/src/linux`)
- **Kernel Namespaces:** `CLONE_NEWUSER`, `CLONE_NEWNET` (zero network interfaces), `CLONE_NEWPID`, `CLONE_NEWIPC`, `CLONE_NEWUTS`, `CLONE_NEWNS` + `pivot_root`.
- **Zero Host Disk Writes:** Mount LibreOffice/system runtime paths read-only and mount a private size-bounded RAM-backed `tmpfs` `/tmp` verified via `statfs` (`TMPFS_MAGIC` / `RAMFS_MAGIC`), failing closed in strict mode if no RAM-backed scratch exists.
- **Process & Syscall Hardening:** `PR_SET_NO_NEW_PRIVS`, `rlimit`/cgroup memory & process caps, and `seccomp-bpf` syscall filtering blocking dangerous syscalls (`ptrace`, `bpf`, `mount`, `kexec_load`, `io_uring_setup`, outbound `AF_INET`/`AF_INET6` sockets).

### 2.2 Windows (`crates/veil-sandbox/src/windows`)
- **`AppContainerSandboxExecutor`:** Per-session `AppContainer` SID with **zero capabilities** (no internet, no private network, no user profile/Documents access), isolated hidden Win32 desktop (`CreateDesktopW`), Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + memory/process limits), and a bounded per-session owner-only protected-DACL `HostScratchLease` directory (wiped and deleted on close).
- **Display Capture Lock:** `SetWindowDisplayAffinity(hwnd, WDA_MONITOR)` with `GetWindowDisplayAffinity` readback verification across window creation, focus, move, resize, and DPI change events.

### 2.3 macOS (`crates/veil-sandbox/src/macos`)
- **App Sandbox & Seatbelt (`SBPL`):** Signed App Sandbox entitlements (`com.apple.security.app-sandbox`, `com.apple.security.inherit`, zero ambient network/user-file entitlements) verified in CI by `scripts/verify-macos-entitlements.sh`, plus Seatbelt confinement and bounded `HostScratchLease` cleanup.
- **Display Capture Lock:** Tauri `.content_protected(true)` + native `NSWindow::setSharingType(NSWindowSharingNone)` with readback verification (`kCGWindowSharingState == 0`).
- **Apple Secure Enclave:** P-256 hardware-backed key binding/attestation via Security.framework on Apple Silicon / T2 hardware with honest posture reporting on unsupported VMs.

---

## 3. Automated CI, Memory Scrubbing & Local Stack

### 3.1 Isolated Local Dev Stack (`docker-compose.yml`)
- Bind `PostgreSQL 16` and `Nextcloud` strictly to `127.0.0.1` with health checks for reproducible local E2E testing and live cross-platform QA.

### 3.2 Required GitHub Actions CI Matrix (`.github/workflows/ci.yml`)
Pin every GitHub Action to a full 40-character commit SHA and set top-level `permissions: {}`:

1. **`Format, Clippy & Unsafe Audit`:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `bash scripts/audit-unsafe.sh`, `bash scripts/verify-macos-entitlements.sh --manifest-only`.
2. **`Build & Test` (`ubuntu-latest`, `macos-latest`, `windows-latest`):** Full `cargo test --workspace` + Desktop UI `tsc --noEmit && vite build && npm test`.
3. **`Memory Scrubbing & Valgrind Audit (Linux)`:** Run `bash scripts/verify-memory-scrubbing.sh` with a strict fail-closed CI flag (MUST fail non-zero if `valgrind` is missing!), per-test `timeout` guards, `/proc/self/mem` canary scanning, `/proc/self/smaps` `mlock`/`MADV_DONTDUMP` verification, and real crypto scenarios (Argon2id keystore unseal, hybrid KEM unwrap, AEAD open, Ed25519 signing) — asserting `0` residual secret bytes and `0` Valgrind errors/leaks.
4. **`Real LibreOfficeKit Integration (Linux)`:** Install LibreOffice on the runner and execute `VEIL_LOK_REQUIRE_REAL=1` integration tests verifying real `.docx`/`.xlsx`/`.pptx` open, edit, tile render, and save inside the sandboxed worker.
5. **`Supply-Chain Audit`:** `cargo deny check`, `cargo audit`, and `npm ci --ignore-scripts && npm audit`.
6. **`Validate Isolated Docker Dev Stack`:** `docker compose config`.

---

## 4. Supply-Chain & Verifiable Release Pipeline

- **`deny.toml`:**
  - `unknown-registry = "deny"`, `unknown-git = "deny"` (crates.io only).
  - Minimal verified SPDX license allowlist (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, plus tightly scoped `MPL-2.0` exceptions only where required).
  - `deny-multiple-versions` for all critical cryptographic crates (`ml-kem`/`fips203`, `aes-gcm`, `chacha20poly1305`, `x25519-dalek`, `ed25519-dalek`, `argon2`, `hkdf`, `sha2`, `zeroize`, `rustls`, `ring`).
- **Verifiable Release Workflow (`.github/workflows/release.yml`):**
  - Production releases trigger strictly on `v*` tags (`workflow_dispatch` supports `dry_run=true`).
  - Runs all security gates before building `--release --locked` with `CARGO_INCREMENTAL=0`.
  - Produces deterministic platform archives (`.tar.gz` / `.zip`), SHA-256 checksums, CycloneDX 1.5 JSON SBOMs (Rust + Desktop UI), and GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`).
