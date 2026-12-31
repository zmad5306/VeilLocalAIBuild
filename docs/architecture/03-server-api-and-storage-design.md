# 03 — Server API, PostgreSQL & Blind Storage Design

This document specifies the orchestration server (`crates/veil-server`), PostgreSQL 16 schema & lock-ordering invariants, security middleware, OpenAPI parity contract, and wire-accurate protocols for all five `StorageBackend` drivers (`crates/veil-storage`).

---

## 1. Orchestration Server (`veil-server`) & Store Parity

### 1.1 Store Traits & Zero-Gap Conformance
Implement async store traits with **full behavioral parity** between `Postgres*Store` (SQLx + PostgreSQL 16) and `InMemory*Store`:
- `IdentityStore` (accounts, normalized unique `account_handle`, password hash rotation, account root public keys `RPK_u`, enrolled devices, signed device rosters)
- `SessionStore` (bounded active sessions per user, unique SHA-256 `token_hash`, `device_id` binding, `revoked_at`, expiry pruning)
- `TotpStore` (encrypted TOTP seeds ≥ 16 bytes, atomic `compare_and_advance_step` replay protection, bounded step-up tokens with **atomic `consume_step_up_token`** — never separate read + revoke!)
- `PolicyStore` (workspace roles, signed `WorkspaceAuthorityStatement`, resource access policies)
- `KeyVaultStore` (opaque resources, `WKEK` epochs + `wkek_epoch_status`, wrapped envelopes, `WkekEpochCommitment`, `BlobFreshnessCommitment` CAS)
- `EditLeaseStore` (advisory zero-knowledge `document_edit_leases`)
- `AuditStore` (hash-chained `audit_log` + `audit_checkpoints` outbox)

**Mandatory Parity Rule:** Every single store method MUST have both a PostgreSQL implementation (backed by an embedded SQL migration) and an InMemory implementation, verified by the **exact same conformance test suite**. Never carve a failing test out of PostgreSQL conformance.

### 1.2 PostgreSQL Schema & Strict Lock Ordering (`L1..L5`)
All multi-table transactions MUST acquire row locks (`SELECT ... FOR UPDATE` / `FOR SHARE`) strictly in ascending order to prevent `40P01` deadlocks under concurrent enrollment, rotation, and revocation:
- **L1:** `accounts`
- **L2:** `device_public_keys` / `device_rosters`
- **L3:** `sessions`
- **L4:** `workspace_roles` / `workspace_authority_statements` / `workspace_wkek_epochs`
- **L5:** `opaque_resources` / `wrapped_key_envelopes` / `document_edit_leases`

Key schema constraints:
- `accounts(account_handle)` MUST have a `UNIQUE` index on normalized handles.
- `sessions(token_hash)` MUST have a `UNIQUE` index and `revoked_at TIMESTAMPTZ` column; `sessions.device_id` uses `ON DELETE SET NULL`.
- `dpop_seen_nonces` MUST NOT carry a foreign key onto `device_public_keys` (so revoked/deleted device cleanup never blocks).
- All SQLx queries use bound parameters (`$1`, `$2`, …); map SQL errors strictly by SQLSTATE without leaking SQL text or credentials.

### 1.3 Secret Hygiene in `ServerConfig` & Stores
- Read env secrets directly into `Zeroizing<String>` / `Zeroizing<Vec<u8>>` without leaving unzeroized intermediate copies.
- Allow arbitrary raw 32-byte binary signing keys (hex/base64-encoded in env, decoded to exact `[u8; 32]`, rejecting all-zero keys and rejecting `CAP_SK == AUDIT_SK`). Reject whitespace-only string secrets.
- Store token hashes and secret digests in `Zeroizing<String>` even inside `InMemory*` map keys/values, and wire `main.rs` cleanly to PostgreSQL (with explicit dev-only InMemory opt-in).

---

## 2. Authentication, TOTP MFA, Rate Limiting & DPoP

### 2.1 Argon2id Password Auth & Bounded Concurrency
- Bound concurrent Argon2id hashes via `tokio::sync::Semaphore` + queue timeout (`503 Service Unavailable`).
- Move `OwnedSemaphorePermit` into `tokio::task::spawn_blocking` so cancelled HTTP futures cannot release permits early.
- Validate stored PHC algorithm, version, and cost bounds *once* before acquiring a permit; equalize unknown-account login timing with a production-cost decoy PHC whose dummy password never matches the decoy hash.
- Check duplicate handle existence before running Argon2id on `/v1/auth/register` (or rate-limit registration per source IP) to prevent cheap semaphore exhaustion.

### 2.2 Per-Source Rate Limiting (Anti-Spray & Anti-Lockout)
- Key login/auth rate limiting by **both** `(client_ip, normalized_handle)` AND per-IP ceilings (so an unauthenticated attacker cannot lock out a known victim handle from another IP).
- Enforce bounded capacity using **TTL-pruning + LRU eviction** (never evicting arbitrary `HashMap::iter().next()` entries, which enables spray-eviction throttle bypasses).
- Increment/reserve failure budgets atomically so concurrent in-flight requests queued on the Argon2id semaphore cannot all pass `check()` simultaneously.

### 2.3 Mandatory RFC 6238 TOTP MFA & 5-Minute JIT Step-Up
- Implement genuine RFC 6238 / RFC 4226 HMAC-SHA1 6-digit TOTP (30s period, ±1 window drift, constant-time comparison, ≥ 16-byte random secrets).
- Atomically record the last accepted time-step per user so a 6-digit code can never be replayed within the same 30s window.
- Issue short-lived step-up tokens (hard-capped max TTL = 300s, bounded per-user active token count, expired pruning) valid for elevated mutations (`share`, `rotate`, `device approve/revoke`, `admin`). Single-use tokens must use atomic `consume_step_up_token`.

### 2.4 Per-Request `X-Veil-DPoP` Middleware
- Reject duplicate `Authorization` or `X-Veil-DPoP` headers.
- Canonicalize HTTP method + RFC 3986 path & query (reject invalid `%XX` sequences or empty `&` query segments), hash trimmed Bearer token + request body SHA-256, and enforce ±60s clock skew.
- **Critical Order:** Call `Ed25519::verify_strict` strictly **BEFORE** inserting the nonce into `DpopNonceStore` (preventing unauthenticated nonce-table DoS).
- Bind `sessions.device_id` on login/enrollment; reject mismatched `device_id` (`403 DPOP_DEVICE_MISMATCH`); enforce a one-way DPoP ratchet once a user has any v3 device enrolled; pass the verified `Device` record into **every** ABAC policy evaluation site.

---

## 3. Core Zero-Knowledge Vault, Governance & Audit Endpoints

| Domain | Endpoints | Key Invariants |
| :--- | :--- | :--- |
| **Auth & TOTP** | `POST /v1/auth/register`, `POST /v1/auth/login` (returns session token + device-binding state), `POST /v1/auth/refresh`, `POST /v1/auth/logout`, `POST /v1/auth/totp/enroll`, `POST /v1/auth/totp/confirm`, `POST /v1/auth/totp/step-up` | Mandatory TOTP, 8 KiB body cap, `session` issued on login, atomic replay & step-up checks. |
| **Root & Devices** | `POST /v1/identity/root`, `POST /v1/devices/enroll` (self-PoP required), `GET /v1/devices`, `POST /v1/identity/roster` (signed `DeviceRosterStatement`), `DELETE /v1/devices/{id}` | New devices enter `pending_approval` once `RPK_u` exists; revoking a device kills `sessions(device_id)` AND flips affected workspaces to `WKEK_EPOCH_STALE`. |
| **Authority & WKEK** | `POST /v1/workspaces/{id}/authority`, `POST /v1/workspaces/{id}/wkek-commitment`, `POST /v1/workspaces/{id}/rotate-wkek`, `GET /v1/workspaces/{id}/roles` | Signed `WorkspaceAuthorityStatement` locks legacy unsigned role routes (`409 SIGNED_AUTHORITY_REQUIRED`); stale workspaces reject team uploads/rotates/manifest shares with `409 WKEK_EPOCH_STALE` until `rotate-wkek` wraps `WKEK(v+1)` for every verified surviving device. |
| **Resources & Keys** | `POST /v1/workspaces/{id}/resources/{res}/envelopes`, `GET .../access` (returns `SignedCapabilityClaim` from `CAP_SK`), `POST /v1/keys/rotate`, `POST .../commitment` | `POST .../commitment` enforces `expected_revision -> rev + 1` CAS (`409 COMMITMENT_CONFLICT`), `prev_blob_sha256` chaining, and one-way commitment ratchet (`409 BLOB_COMMITMENT_REQUIRED`). |
| **Soft Edit Leases** | `GET`/`POST`/`DELETE /v1/workspaces/{id}/resources/{res}/edit-lease`, `GET /v1/workspaces/{id}/edit-leases` | Keyed strictly by opaque `(workspace_id, resource_id)` — zero filenames; per-(user, device) rate limit; short TTL (~120s) renewed on ~45s heartbeats; Admin force-release supported. |
| **Audit Checkpoints** | `GET /v1/admin/audit-log/checkpoint` (Admin + step-up + DPoP, bounded `1..=5_000` pagination) | Phase A persists `SignedAuditCheckpoint` (`AUDIT_SK`, `anchored_at = NULL`, zero network I/O inside DB locks). Phase B async worker verifies hash+sig pre-upload and replicates to S3 Object Lock WORM (`If-None-Match: *`, handling `412` recovery vs tamper) or Witness Webhook. When `VEIL_AUDIT_CHECKPOINT_FAIL_CLOSED=true` and lag exceeds grace window, gated mutations return `503` while reads stay open. Unanchored (`external_anchor == None`) verifier MUST unconditionally reject server-supplied `anchor_checkpoint`/`anchor_head_entry_hash_hex` and require full verification from `seq == 1` (`GENESIS_AUDIT_HASH`). |

**OpenAPI Parity:** Maintain `docs/openapi/veil-server-v1.json` and enforce 100% `(method, path)` parity with the Axum router via an automated integration test.

---

## 4. Pluggable Blind Storage Drivers (`crates/veil-storage`)

All drivers implement `StorageBackend` partitioned by `BlobAddress { workspace_id, blob_id }`, enforce shared `ResponseBounds` (header count/size caps + `Content-Length` pre-check + streaming `take(limit + 1)` body caps), use zeroizing redacted credentials, enforce strict HTTPS (explicit opt-in for literal `http://127.0.0.1` only), reject userinfo/query/fragment injection, and obey **real provider wire semantics**:

1. **Local / Nextcloud Sync (`local.rs`):**
   - Create dirs with `0o700` atomically (avoiding umask races) and **never** create directories as a side effect of `get_blob`, `blob_exists`, or `delete_blob`.
   - Open reads with `O_NOFOLLOW | O_NONBLOCK` (preventing FIFO hangs and symlink TOCTOU; map symlinks consistently to `PathTraversal`).
   - Stage writes to a `0o600` `create_new` + `O_NOFOLLOW` temp file, `sync_all()`, and publish `IfNotExists` atomically via `hard_link` + temp unlink.
2. **Direct Nextcloud HTTPS WebDAV (`webdav.rs`):**
   - Target `/remote.php/dav/files/<nextcloud_user>/<root_path>/<workspace_id>/<blob_id>` (URL-encoded user + root path — **not** `/files/<workspace_id>`).
   - Ensure parent collections exist via recursive `MKCOL` (handling `201`/`405` cleanly) before `PUT`.
   - Enforce `If-None-Match: *` (`412` -> `AlreadyExists` strictly on `IfNotExists` `PUT`, never on `GET`/`DELETE`); validate response headers on every verb (`PUT`/`GET`/`HEAD`/`DELETE`); support custom PEM CA bundles.
3. **Amazon S3 / S3-Compatible (`s3.rs`):**
   - Full AWS SigV4 with RFC 3986 single-encoding, lowercase region validation, zeroized intermediate signing keys, and official test vectors.
   - Use path-style addressing automatically for IP literal endpoints (never `<bucket>.127.0.0.1`).
   - Send `If-None-Match: *` on `PutObject` for `IfNotExists`.
   - Because real S3/MinIO/R2 `DELETE Object` is idempotent (`204 No Content` even when missing), check existence or define `delete_blob` idempotency consistently across trait + conformance tests.
4. **Microsoft OneDrive / SharePoint (`onedrive.rs`):**
   - **Never** rely on simple `PUT .../content?@microsoft.graph.conflictBehavior=fail` (Graph ignores that query parameter on simple uploads and caps simple uploads at 4 MiB). Instead, use Graph `POST .../createUploadSession` with `{"item": {"@microsoft.graph.conflictBehavior": "fail"}}` (or `If-None-Match: *` on supported endpoints) + chunked upload to support up to 64 MiB atomically.
   - Target the DriveItem resource (`.../root:/{ws}/{key}`) — **not** `:/content` — for `HEAD`/`GET` metadata and `DELETE`.
   - For `GET` downloads, safely handle Graph's standard `302 Found` redirect strictly to the single-hop HTTPS pre-authenticated download URL (stripping the Graph `Authorization` header on the redirected host while keeping `.redirects(0)` on all other requests).
   - Support optional custom PEM CA bundle for enterprise proxies/test fixtures.
5. **Google Drive (`google_drive.rs`):**
   - Implement the complete `GoogleDriveStorageBackend` (not just config/token types) with a zeroizing `GoogleDriveTokenProvider`, partitioned `Veil/<workspace_id>` folders, multipart/resumable uploads with duplicate-name conflict checks for `IfNotExists`, and bounded streaming downloads.
