---
name: vibefab-security-review
description: Adversarial threat-model and protected-path security review for Veil crypto, sandbox, server,
  storage, CLI, and desktop.
vibefab_phase: security_review
contract_version: '1.0'
---

# Veil Adversarial Security Review

Apply adversarial threat modeling across all Veil high-risk paths (`crates/veil-crypto/**`, `crates/veil-sandbox/**`, `crates/veil-lok-worker/**`, `crates/veil-server/**`, `crates/veil-storage/**`, `crates/veil-cli/**`, `crates/veil-desktop/src/**`, `crates/veil-desktop/capabilities/**`, `crates/veil-desktop/tauri.conf.json`, `**/migrations/**`, `scripts/audit-unsafe.sh`, `deny.toml`, `.cargo/audit.toml`).

## Security Invariants

1. **Input Binding, Domain Separation & Malleability:**
   - **AEAD/AAD:** `blob_stream.rs` binds caller-supplied `(workspace_id, resource_id)` in header + chunk AAD and returns `(DocumentMetadata, Zeroizing<Vec<u8>>)`. `workspace_manifest.rs` binds `(workspace_id, wk_version, manifest_revision)` (never static AAD). Keystore v3 binds schema, KDF params, salt, and all 3 public keys. `.vdraft` uses distinct domain tags (`0x01`/`0x02`/`0x03`).
   - **Hybrid KEM & Keystore:** `kem_wrap.rs` defaults to `UnwrapPolicy::HybridOnly`, checks `was_contributory()`, derives **both** `recipient_x25519_pk` and `recipient_ml_kem_ek` locally, compares in constant time, and passes the local key into HKDF + AAD. Keystore v3 recomputes all 3 public keys post-decrypt and fails closed on mismatch.
   - **Ed25519 Strictness:** All verification calls `VerifyingKey::verify_strict`. Canonical big-endian length-prefixed transcripts with zero trailing bytes. Reject `pq_signature.is_some()` whenever `signature_algorithm == Ed25519`.
   - **Pre-Decrypt Trust Chain:** Clients verify `IdentityPinStore` -> `DeviceRosterStatement` -> `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` -> `BlobFreshnessCommitment` -> SHA-256(blob) -> monotonic pins **before** decrypting.
   - **Nonce Safety:** Fresh 96-bit base nonce + 64-bit chunk counter XOR per blob; fallible `getrandom::fill` only.
2. **Pre-Auth CPU & Memory DoS Ceilings:**
   - Reject untrusted Argon2id envelopes before hashing if `m_cost > 256 MiB`, `t_cost > 16`, or `p > 8`; gate fast KDF params strictly behind `#[cfg(test)]`.
   - Bound concurrent Argon2id hashes via `Semaphore` + queue timeout (`503`); check duplicate handles or IP-limit `/v1/auth/register` before hashing; equalize unknown-account login timing with decoy PHC.
   - Enforce `ResponseBounds` (header count/size, `Content-Length`, streaming `take(limit + 1)`) and bounded deserialization before allocating.
   - Reject duplicate `Authorization`/`X-Veil-DPoP` headers and invalid `%XX`/empty query params. Call `Ed25519::verify_strict` strictly **before** inserting nonces into `DpopNonceStore`.
3. **Concurrency, Spray-Eviction & TOCTOU Races:**
   - Postgres transactions acquire row locks strictly in `L1..L5` order (`accounts` -> `device_*` -> `sessions` -> `workspace_*` -> `opaque_resources`/`wrapped_key_envelopes`/`document_edit_leases`).
   - Rate limiters key by `(client_ip, normalized_handle)` + per-IP ceiling with **TTL pruning + LRU eviction** (never `HashMap::iter().next()`) and atomic budget reservation.
   - TOTP `compare_and_advance_step` and `consume_step_up_token` must be atomic (no separate read + revoke).
   - Enforce one-way DPoP and commitment ratchets, `WKEK_EPOCH_STALE` blocking, and `expected_revision -> rev + 1` CAS.
   - Never hold unwrapped `WKEK`, `DEK`, or `DSK_d` across `.await`; re-verify session, workspace epoch, and display-protection epoch after `.await`.
4. **Secret Zeroization & Lifetimes:**
   - `SecretBuffer`: page-aligned `mmap`/`VirtualAlloc`, `mlock` + `MADV_DONTDUMP`/`MADV_ZERO_WIPE`/`VirtualLock`, strict mode fails closed, volatile word-chunked zeroization + `compiler_fence(SeqCst)` on purge/drop, redacted `Debug` (no contents, no raw pointer addresses).
   - `SharedSecretHandle<T: Zeroize>` only; `Zeroizing<String>`/`Zeroizing<Vec<u8>>` for config secrets, token hashes, and SigV4 keys. Reject all-zero keys and `CAP_SK == AUDIT_SK`.
   - Zero secrets/keys/tokens/filenames in logs, errors, `localStorage`, or plaintext temp files on disk.

## Protected Path Checks

- **Unsafe Allowlist (`scripts/audit-unsafe.sh`):** Reject any `unsafe` block or `allow(unsafe_code)` outside the exact-file allowlist; reject `unsafe` in `veil-core`, `veil-storage`, `veil-server`, `veil-cli`, `veil-desktop`.
- **Storage & Network (SSRF/Traversal):** Strict HTTPS (explicit `http://127.0.0.1` opt-in only), no userinfo/query/fragment injection, single-hop OneDrive `302` stripping `Authorization`, `O_NOFOLLOW | O_NONBLO
