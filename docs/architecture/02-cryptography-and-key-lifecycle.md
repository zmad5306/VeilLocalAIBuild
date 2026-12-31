# 02 — Cryptography, Memory Hygiene & Key Lifecycle Design

This document specifies Veil's cryptographic primitives, key hierarchy, memory-pinning invariants, canonical binary signing formats, and active-adversary verification rules (`crates/veil-crypto` & `crates/veil-cli`).

---

## 1. Key Hierarchy & Trust Model

```mermaid
flowchart TB
    RP["Account Root Passphrase\n(Rare governance gate)"] -->|Argon2id| RSK["Account Root Key (RSK_u / RPK_u)\nEd25519 · root_generation"]
    VP["Local Vault Passphrase\n(Unlocked once/session)"] -->|Argon2id| KS["Device Keystore v3 (128B / 1 mlock Page)\n32B X25519 || 64B ML-KEM-768 || 32B Ed25519 DSK_d"]

    RSK -.->|"Signs DeviceRosterStatement"| KS
    RSK -.->|"Signs WorkspaceAuthorityStatement"| WKEK["Workspace Key (WKEK_v)\n256-bit epoch key"]
    KS -->|"Hybrid X25519+ML-KEM-768 unwraps"| WKEK
    KS -.->|"Hybrid PQ wraps local"| DRAFT["Draft DEK (.vdraft)\nMode 0600, never synced"]
    WKEK -->|AEAD| MAN["WorkspaceManifest\nFolders & filenames"]
    WKEK -->|"Wraps O(1)"| DEK["Document DEK (256-bit)\nTeam-Pool or Restricted"]
    DEK -->|Chunked AEAD| BLOB["Immutable Opaque .vblob\nVerified pre-decrypt via BlobFreshnessCommitment"]
```

### Server-Only Keys (Zero Decryption Power)
- **`CAP_SK` (Ed25519):** Signs short-lived `SignedCapabilityClaim` tokens (`Editable` vs `ViewOnly`, watermark metadata, current commitment). Public key pinned on clients.
- **`AUDIT_SK` (Distinct Ed25519):** Signs periodic `SignedAuditCheckpoint` records over the hash-chained `audit_log`. Must fail startup if equal to `CAP_SK` or malformed/all-zero.

---

## 2. Memory Hygiene & Swap-Pinned Secret Containers

### 2.1 `SecretBuffer` (`crates/veil-crypto/src/secret_buffer.rs`)
- **Allocation:** Page-aligned anonymous OS memory (`mmap(MAP_PRIVATE | MAP_ANON)` on Unix; `VirtualAlloc(MEM_RESERVE | MEM_COMMIT)` on Windows), minimum 1 OS page. Check `ptr == MAP_FAILED || ptr.is_null()` before constructing slices.
- **OS Pinning & Dump Exclusion:**
  - Linux: `mlock` + `madvise(MADV_DONTDUMP)`.
  - macOS: `mlock` + `madvise(MADV_ZERO_WIPE)` (best-effort where supported).
  - Windows: `VirtualLock`.
  - Use platform-correct `libc` types (`c_long` for `sysconf`, `off_t` for `mmap`, arch-correct constants via `libc` rather than hardcoded hex magic numbers). Mark all raw-pointer FFI helpers `unsafe fn`.
- **Policy:** `MemoryLockPolicy::Strict` fails closed (releasing any partial lock/mapping) if locking or dump-exclusion fails; `MemoryLockPolicy::BestEffort` records `is_degraded() == true`. Never hardcode `BestEffort` inside crypto constructors — allow callers to pass `MemoryLockPolicy`.
- **Zeroization:** `purge()` and `Drop` unconditionally run word-chunked `ptr::write_volatile(..., 0)` across the full capacity followed by `core::sync::atomic::compiler_fence(Ordering::SeqCst)` before unlocking and unmapping.
- **Redaction:** `Debug` prints only lengths and boolean flags — **never** contents and **never** raw pointer addresses (preventing ASLR leaks).

### 2.2 `SharedSecretHandle<T>` & `PurgeRegistry`
- **`SharedSecretHandle<T: Zeroize>`:** Require `T: Zeroize` (never allow arbitrary unzeroized heap types inside `SharedSecretHandle`). On `purge()` or last `Drop`, explicitly call `val.zeroize()` before dropping `Option<T>`, purge the pinned backing buffer, and set an atomic purge latch rejecting all subsequent access.
- **`PurgeRegistry`:** Poison-tolerant (`unwrap_or_else(PoisonError::into_inner)`), lock-free drain during teardown (`on_file_close()`, `on_session_lock()`, `on_logout()`, `on_exit()`), idempotent across repeated calls.
- **`scrub_stack_frame()`:** Volatile stack scrub + `compiler_fence(Ordering::SeqCst)` invoked after sensitive crypto routines.

---

## 3. Confidentiality Primitives

### 3.1 Streaming AEAD & Encrypted Metadata (`blob_stream.rs`)
- **Ciphers:** `AES-256-GCM` (default) and `ChaCha20-Poly1305` (both using vetted RustCrypto crates with `zeroize` feature enabled).
- **Chunking:** Default `64 KiB` chunks (`usize::try_from` bounds checks — no `as usize` truncation on 32-bit targets).
- **Nonce Safety:** Generate a fresh 96-bit random base nonce per sealed blob and derive per-chunk nonces deterministically via XOR/counter on the 64-bit chunk index (eliminating intra-stream random nonce collisions and extra heap allocations).
- **Whole-Stream & Metadata Binding (Critical Invariant):**
  - `DocumentMetadata` (original filename, MIME hint, timestamps, `workspace_id`, `resource_id`, `chunk_size`) is encrypted in the header.
  - `open_blob_stream` MUST accept `expected_binding` (or verify caller-supplied `(workspace_id, resource_id)` binding directly in header + chunk AAD) and return `(DocumentMetadata, Zeroizing<Vec<u8>>)` — **never** drop `DocumentMetadata` or authenticate chunks solely against a self-declared header binding (which would allow whole-stream substitution under the same DEK).
  - Never clone plaintext into unzeroized intermediate `Vec<Vec<u8>>` buffers.
- **Opaque Blob Naming:** `OpaqueBlobName::random()` produces strictly lowercase canonical `blob_<uuid-v4>.vblob`. Parser must reject uppercase hex, non-v4 UUIDs, path separators, or control characters.

### 3.2 Post-Quantum Hybrid KEM (`kem_wrap.rs`)
- **Algorithm:** Hybrid `X25519` (`x25519-dalek` with `was_contributory()` low-order point rejection) + FIPS 203 `ML-KEM-768` (`ml-kem`), combining both shared secrets via domain-separated `HKDF-SHA256` -> `AES-256-GCM` key wrap.
- **Strict Anti-Downgrade:** Default `UnwrapPolicy::HybridOnly` rejects legacy classical envelopes before key derivation. Separate domain tags and wire lengths isolate hybrid vs. legacy modes.
- **Mandatory Recipient Public-Key Binding (Critical Invariant):**
  - During `unwrap_key`, derive **both** `recipient_x25519_pk` AND `recipient_ml_kem_ek` from the recipient's local secret keypair, verify `envelope.ml_kem_ek == recipient_ml_kem_ek` in constant time, and pass the locally derived `recipient_ml_kem_ek` into `HKDF` info and AEAD AAD — **never** trust an attacker-controlled `envelope.ml_kem_ek` verbatim.
- **Panic-Free RNG:** Use fallible `getrandom::fill` directly (never `rand_core::UnwrapErr(SysRng)` which panics on OS RNG failure).

### 3.3 Encrypted `WorkspaceManifest` (`workspace_manifest.rs`)
- Stores nested folder hierarchy (`FolderEntry`), virtual file paths (`VirtualPath`), opaque `resource_id`, `opaque_blob_id`, and custom attributes (e.g., direct share refs).
- **Path & Graph Validation:** Reject both `/` traversal (`..`, NUL, control chars) AND Windows `\` separators; reject duplicate folder IDs, dangling parent references, cycles, and excessive depth iteratively (stack-overflow-safe).
- **Contextual AAD Binding:** `seal_manifest` / `open_manifest` MUST bind `(workspace_id, wk_version, manifest_revision)` into the AEAD AAD (never a static constant AAD) so a malicious storage host cannot swap manifests across workspaces or epochs.
- **Bounded Deserialization:** Validate all counts and byte lengths against hard caps and remaining slice length before allocating.

---

## 4. Device Keystore v3 & At-Rest Sealing

- **Single-Page Packed Seed Layout (`128` bytes total):**
  - `[0..32]` — X25519 private scalar
  - `[32..96]` — FIPS 203 ML-KEM-768 `(d || z)` seed
  - `[96..128]` — Ed25519 device signing key (`DSK_d`) seed
  - Decrypts directly into a single swap-pinned `SecretBuffer` (`1` OS page in steady state, `<= 2` pages peak during unlock).
- **At-Rest Sealing:** `Argon2id` (OWASP defaults: `m_cost = 64 MiB`, `t_cost = 3`, `p = 1`, random 32-byte salt) -> 256-bit KEK -> `AES-256-GCM` with v3 AAD binding schema version, KDF params, salt, and all 3 public keys (`X25519_pub`, `ML-KEM-768_ek`, `DPK_d`).
- **Mandatory Post-Decrypt Public-Key Consistency Check:** After decrypting the 128-byte seed, recompute all 3 public keys and fail closed if any differs from the stored envelope header.
- **Strict Untrusted KDF DoS Bounds:** Reject untrusted keystore envelopes BEFORE running Argon2id if `m_cost > 256 MiB`, `t_cost > 16`, or `p > 8` (and require OWASP minimums in production). Gate fast test KDF parameters strictly behind `#[cfg(test)]` — never expose `test_fast()` in production builds.

---

## 5. Active-Adversary Signing, Governance & Commitments

### 5.1 Canonical Binary Transcripts & Strict Ed25519 (`signing.rs`)
- All signed statements use bijective, deterministic big-endian length-prefixed binary transcripts with unique domain-separated tags, exact canonical tag ordering, and zero trailing bytes.
- Verification MUST call `ed25519_dalek::VerifyingKey::verify_strict` (rejecting small-order `R` and malleable `S >= L` signatures).
- **No Unauthenticated Wire Malleability:** The wire format reserves an algorithm-agile `signature_algorithm` field (`ed25519`, future `ed25519-mldsa65`) and optional `pq_signature` slot. Whenever `signature_algorithm == Ed25519`, decoders and verifiers MUST **reject** `pq_signature.is_some()` (never accept arbitrary unauthenticated trailing/slot bytes).

### 5.2 Five Signed Statements
1. **`DeviceRosterStatement`** (signed by user's `RSK_u`): Monotonic `roster_seq`, `root_generation`, full list of active/revoked devices (`device_id`, `X25519_pub`, `ML-KEM-768_ek`, `DPK_d`, `status`).
   - **32-Char SAS Pairing Digest:** `SHA-256(DOMAIN_SAS || RPK_u || device_id || X25519_pub || ML-KEM-768_ek || DPK_d)` truncated to 160 bits and encoded as 32 Crockford Base32 characters (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
2. **`WorkspaceAuthorityStatement`** (signed by Owner `RSK_u`): Monotonic `authority_seq`, `workspace_id`, immutable `genesis_wk_version`, authorized members & roles (`Owner`/`Admin`/`Editor`/`Viewer`).
3. **`WkekEpochCommitment`** (signed by rotating Owner/Admin `DSK_d`): `workspace_id`, `wk_version`, `authority_seq`, `wkek_key_commitment = SHA-256(DOMAIN_WKEK || WKEK_v)`, and `recipient_devices_hash = SHA-256(sorted active recipient devices)`.
4. **`BlobFreshnessCommitment`** (signed by writer `DSK_d`): `workspace_id`, `resource_id`, monotonic `revision`, `key_version`, `opaque_blob_id`, `blob_sha256`, `prev_blob_sha256` (`[0; 32]` for `rev == 1`), `authority_seq`, and signer coordinates (`user_id`, `root_generation`, `roster_seq`, `device_id`).
5. **`SignedAuditCheckpoint`** (signed by server `AUDIT_SK`): `checkpoint_id`, `prev_checkpoint_hash`, `head_seq`, `head_entry_hash`, microsecond-truncated UTC timestamp.

### 5.3 Client-Side Local Trust Pin Stores (`crates/veil-cli`)
- **`IdentityPinStore` (`0600`, `O_NOFOLLOW`, OS lockfile):** Pins each user's `(RPK_u, root_generation, highest_roster_seq)` on first verified encounter (TOFU); rejects silent root key swaps or roster rollback.
- **`WorkspaceStateStore` (`0600`, `O_NOFOLLOW`, OS lockfile, bounded max pins & 4 MiB ceiling):** Pins `(authority_seq, wk_version, wkek_key_commitment)` and per-resource `(highest_revision, last_blob_sha256, last_key_version, last_authority_seq)`.
- **Pre-Decryption Verification Gate:** Every manifest and document read verifies the full trust chain (`IdentityPinStore` -> `DeviceRosterStatement` -> `WorkspaceAuthorityStatement` -> `WkekEpochCommitment` -> `BlobFreshnessCommitment` -> `SHA-256(downloaded_blob) == blob_sha256` -> monotonic pin check) **strictly BEFORE decryption**. Historical signers remain verifiable for documents authored before their revocation; signatures dated after revocation fail closed.

---

## 6. Post-Quantum Local Autosaved Drafts (`SealedDraft`, `.vdraft`)

- Every 10s autosave snapshot mints a fresh 256-bit Draft DEK inside a swap-pinned `SecretBuffer` registered with `PurgeRegistry`.
- Wraps Draft DEK strictly to the **local device's** Hybrid `X25519 + ML-KEM-768` public key (never uploaded to server or blind storage).
- Enforces distinct per-stage domain separation (`0x01` DEK wrap, `0x02` draft metadata AEAD, `0x03` draft body AEAD) so `.vdraft` files can never be confused with or transplanted as `.vblob` workspace files.
- Stored locally with atomic temp-write + rename, mode `0o600`, `O_NOFOLLOW`, and per-user/total byte quotas; deleted immediately on Save, Discard, or live server access revocation.
