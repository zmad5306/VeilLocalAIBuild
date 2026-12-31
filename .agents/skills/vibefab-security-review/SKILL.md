---
name: vibefab-security-review
description: Adversarial threat-model and protected-path security review for Veil crypto, sandbox, server,
  storage, CLI, and desktop.
vibefab_phase: security_review
contract_version: '1.0'
---

# Veil Adversarial Security Review

Apply adversarial threat modeling across `crates/veil-{crypto,sandbox,lok-worker,server,storage,cli}/**`, `crates/veil-desktop/{src,capabilities}/**`, `crates/veil-desktop/tauri.conf.json`, `**/migrations/**`, `scripts/audit-unsafe.sh`, `deny.toml`, `.cargo/audit.toml`.

## Security Invariants

1. **Input Binding, Domain Separation & Malleability:**
   - **AEAD/AAD:** `blob_stream.rs` binds `(workspace_id, resource_id)` in header+chunk AAD, returning `(DocumentMetadata, Zeroizing<Vec<u8>>)`. `workspace_manifest.rs` binds `(workspace_id, wk_version, manifest_revision)` (no static AAD). Keystore v3 binds schema, KDF params, salt, and all 3 pubkeys. `.vdraft` uses tags `0x01`/`0x02`/`0x03`.
   - **Hybrid KEM & Keystore:** `kem_wrap.rs` defaults to `UnwrapPolicy::HybridOnly`, checks `was_contributory()`, locally derives `recipient_x25519_pk` + `recipient_ml_kem_ek`, constant-time compares, and feeds local keys into HKDF+AAD. Keystore v3 recomputes all 3 pubkeys post-decrypt.
   - **Ed25519:** Use `VerifyingKey::verify_strict` on canonical BE length-prefixed transcripts (no trailing bytes). Reject `pq_signature.is_some()` when `signature_algorithm == Ed25519`.
   - **Pre-Decrypt Chain:** Verify `IdentityPinStore` -> `DeviceRosterStatement` -> `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` -> `BlobFreshnessCommitment` -> SHA-256(blob) -> monotonic pins before decrypting.
   - **Nonces:** Fresh 96-bit base nonce + 64-bit chunk counter XOR per blob via fallible `getrandom::fill`.
2. **Pre-Auth CPU & Memory DoS Ceilings:**
   - Reject untrusted Argon2id envelopes pre-hash if `m_cost > 256 MiB`, `t_cost > 16`, or `p > 8`; fast params `#[cfg(test)]` only.
   - Bound Argon2id via `OwnedSemaphorePermit` moved into `spawn_blocking` + timeout (`503`); pre-hash duplicate-handle/IP check on `/v1/auth/register`; decoy PHC for unknown-account login timing.
   - Enforce `ResponseBounds` (header count/size, `Content-Length`, `take(limit + 1)`) and bounded deserialization pre-alloc.
   - Reject duplicate `Authorization`/`X-Veil-DPoP` headers and invalid `%XX`/empty query params. Call `verify_strict` **before** `DpopNonceStore` insert.
3. **Concurrency, Spray-Eviction & TOCTOU:**
   - Acquire Postgres locks in `L1..L5` order (`accounts` -> `device_*` -> `sessions` -> `workspace_*` -> `opaque_resources`/`wrapped_key_envelopes`/`document_edit_leases`).
   - Rate limit by `(client_ip, normalized_handle)` + per-IP cap with TTL pruning + LRU eviction (never `HashMap::iter().next()`) and atomic budget reservation.
   - Keep TOTP `compare_and_advance_step` and `consume_step_up_token` atomic; enforce one-way DPoP/commitment ratchets, `WKEK_EPOCH_STALE`, and `expected_revision -> rev + 1` CAS.
   - Never hold unwrapped `WKEK`/`DEK`/`DSK_d` across `.await`; re-verify session, workspace, and display-protection epochs post-`.await`.
4. **Secret Zeroization & Lifetimes:**
   - `SecretBuffer`: page-aligned `mmap`/`VirtualAlloc`, `mlock` + `MADV_DONTDUMP`/`MADV_ZERO_WIPE`/`VirtualLock`, fail-closed strict mode, volatile word-chunked zeroize + `compiler_fence(SeqCst)`, redacted `Debug` (no contents/pointers).
   - `SharedSecretHandle<T: Zeroize>`; `Zeroizing<T>` for config secrets, token hashes, SigV4 keys. Reject all-zero keys and `CAP_SK == AUDIT_SK`. Zero secrets/keys/tokens/filenames in logs, errors, WebView storage, or disk temp files.

## Protected Path Checks

- **Unsafe Allowlist (`scripts/audit-unsafe.sh`):** Reject `unsafe`/`allow(unsafe_code)` outside exact allowlisted files; keep `#![forbid(unsafe_code)]` in `veil-{core,storage,server,cli,desktop}`.
- **Storage & Network (SSRF/Traversal):** HTTPS only (explicit `http://127.0.0.1` opt-in), no userinfo/query/fragment injection, single-hop OneDrive `302` stripping `Authorization`, `O_NOFOLLOW | O_NONBLOCK` (`FILE_FLAG_OPEN_REPARSE_POINT` on Windows), `0o700` write-only dirs, atomic `0o600` temp + `hard_link`.
- **Sandbox, LOK & CSP:** `SandboxExecutor` + authenticated `VMEM` pipes (zero TCP/UNO, no raw `Command::new` in `veil-desktop`), `WDA_MONITOR`/`NSWindowSharingNone` readback, frozen `tauri.conf.json` CSP, minimal `desktop-core.json` caps, safe DOM (no `innerHTML`).
- **Supply Chain & CI:** Reject weakened `deny.toml`/`.cargo/audit.toml`, unpinned Actions (40-char SHAs + `permissions: {}`), or fail-open scripts exiting `0` when tools are missing.
