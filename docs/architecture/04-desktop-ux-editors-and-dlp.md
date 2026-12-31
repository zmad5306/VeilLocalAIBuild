# 04 — Desktop UX, Embedded Editors & DLP Architecture

This document specifies the hardened Tauri v2 Desktop client (`crates/veil-desktop`), UI architecture, embedded editors, view-only DLP rendering, watermarking, drafts, conflict resolution, and edit-lease presence UX.

---

## 1. Hardened Tauri v2 Security Boundary

- **Rust Backend (`crates/veil-desktop`):** Strictly `#![forbid(unsafe_code)]`; calls OS primitives exclusively through `veil-sandbox` and crypto/verification exclusively through `veil-crypto` and `veil-cli`.
- **Untrusted WebView (`crates/veil-desktop/ui`):**
  - Frozen strict CSP in `tauri.conf.json`: `default-src 'self'`, zero inline `<script>`, zero `eval`, zero external network origins (`connect-src 'self' ipc: http://ipc.localhost`).
  - Minimal `capabilities/desktop-core.json`: single `"main"` window; **zero** `fs:*`, `dialog:*`, `shell:*`, `http:*`, or updater permissions granted to the WebView.
  - **Zero WebView Persistence:** Forbid `localStorage`, `sessionStorage`, `IndexedDB`, `document.cookie`, and `blob:` URLs for any secret or document data.
  - **Safe DOM Only:** Build UI strictly via `document.createElement` / `textContent` — zero `innerHTML` on untrusted or document-derived strings.
  - **Zero `.await` With Live Unwrapped Keys:** Never hold unwrapped `WKEK`, `DEK`, or `DSK_d` across async I/O or OS file-picker `.await` points; re-verify session, workspace-switch epoch, and display-protection failure epoch after every `.await`.

---

## 2. Visual Design System & Layout Invariants

- **Brand & Aesthetic:** Calm, light-first professional workspace with an optional persistent Dark mode toggle (`Settings -> Appearance`), featuring Veil's minimalist geometric faceted **V** logo (light & dark SVG variants).
- **Zero Crypto Jargon in User Copy:** Present clear business terms (*Protected*, *Attention*, *Post-Quantum Protected*, *End-to-end encrypted*, *Verify it's you*, *Refresh Workspace Keys*) — never surface raw algorithm acronyms or internal error codes in normal prompts.
- **Proven Layout Invariants (Enforced by Automated CSS Regression Tests):**
  - **Workspace Hub Table:** `.hub-file-table` MUST use `table-layout: fixed` with explicit fixed widths on metadata/action columns and `overflow: hidden; text-overflow: ellipsis;` on the name column, plus `position: relative; z-index: 2` on `.hub-details-host` so wide rows/lease pills never overlap the right-hand Details drawer.
  - **Unified Modal Headers & Single Scroll Container:** Style both `.hub-modal-header` and `.hub-modal-head` identically (`padding: 16px 20px; border-bottom: 1px solid var(--border)`). Never place a fixed `max-height` + `overflow-y: auto` inner list (such as `.devices-list`) inside `.hub-modal-body` — `.hub-modal-body` owns modal scrolling so inline expansions (like SAS pairing) never create nested double scrollbars. Pad modal footers directly under `.hub-modal` with top dividers (`padding: 12px 20px 16px; border-top: 1px solid var(--border)`).
  - **Split View Header Compacting:** Under `.doc-split-container.doc-split-active`, reserve flex-basis for `.doc-tab-header-left` (`overflow: hidden`) and compact `.doc-tab-header-center` search so filenames and status badges (`Saved` / `View only`) never clip behind the search box.

---

## 3. Core Desktop User Flows

### 3.1 Authentication, Vault Unlock & Lock Screen
1. **3-Step Sign-In Wizard:**
   - Step 1: Email + password + expandable *Connection settings* disclosure (server URL + custom CA).
   - Step 2: 6 individual TOTP digit boxes (auto-focus Digit 1, paste support, auto-submit on Digit 6).
   - Step 3: Local Vault Passphrase unlocks Keystore v3 into 1 swap-pinned OS page once per session.
2. **JIT 5-Minute TOTP Step-Up Modal ("Verify it's you"):** Auto-triggers on elevated mutations when step-up window has expired, explains the exact pending action, auto-submits on Digit 6, and seamlessly resumes without re-prompting for the vault passphrase.
3. **Session Expiry Banner & Calm Lock Screen:** Subtle banner with one-click **Extend Session**; one-click **Lock** (plus idle timeout, logout, exit) immediately tears down all tabs/editors/workers and runs `PurgeRegistry::on_file_close()`.

### 3.2 Workspace Hub, Folders, Uploads, Sharing & Security Settings
- **Workspace Switcher:** Automatically lists accessible/mounted workspaces in a dropdown (no manual ID copy-paste or refresh button required).
- **Single-Click Open:** Single-clicking any document filename opens it; row selection updates the collapsible right-hand **Details** drawer.
- **Nested Folders & Move Modal:** Breadcrumb navigation, folder CRUD, and interactive destination picker preventing cycles/invalid moves, backed by atomic manifest CAS retry.
- **Native Rust-Only File Upload (`Upload`):** Drops sensitive handles across `rfd::AsyncFileDialog`, opens each file via `O_NOFOLLOW | O_NONBLOCK` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` (Windows), streams bounded plaintext into `SecretBuffer`, seals with fresh DEK + `IfNotExists` + `BlobFreshnessCommitment`, and updates `WorkspaceManifest`. Host paths never enter the WebView.
- **`+ New` Office/Text Templates:** Creates valid blank `.docx`, `.xlsx`, `.pptx`, `.md`, or `.txt` encrypted documents inside the current folder.
- **Share Modal (`Share…`):** Lists **People with direct access** (with **Remove** triggering atomic DEK rotation) and collapsible **Workspace members (inherited)**; granting access verifies recipient signed rosters and wraps DEK via Hybrid PQ KEM in Rust RAM.
- **Ambient Shield (`Protected` / `Attention`) & 4-Tab Settings Modal:** `Security & Encryption`, `Devices` (signed roster, inline 32-char SAS pairing approval + Root Passphrase signing, **Remove Device**), `Storage`, and `Appearance`.
- **Stale-WKEK Attention Banner & Guided Refresh Workspace Keys Modal:** Triggered automatically on `WKEK_EPOCH_STALE`; guides Owner/Admin through one-click `rotate-wkek` (`wk_version -> wk_version + 1`) with optional strict-PQ enforcement toggle.

---

## 4. Multi-Document Tabs, Embedded Editors & View-Only DLP

### 4.1 Tab Workspace, Split View & Focus Mode (`tabWorkspace.ts`)
- Pinned `Files` tab + color-coded open document tabs inside the single `"main"` window.
- Side-by-Side **Split View (`◫`)** with CSP-safe draggable divider and **Full-Screen Focus Mode (`⤢`)**.
- **Badge Accuracy:** Viewer tabs (`tab.kind === "viewer"`, i.e., PDFs and images) MUST always display the neutral `View only` pill (`doc-badge-view-only`) even when opened by a workspace owner holding `editable` workspace capability.
- **Close Reliability:** Outer document Close button sits strictly outside watermarked/DLP surfaces so users can always close read-only or tamper-locked tabs cleanly.

### 4.2 View-Only DLP Renderer & Dynamic Watermark
- **Binary IPC Pipeline:** Rust validates extension, MIME, and payload magic bytes, verifies `SignedCapabilityClaim` + `BlobFreshnessCommitment`, and returns raw binary bytes over Tauri IPC directly into an in-memory `Uint8Array` that is immediately zeroed (`bytes.fill(0)`) after offline PDF.js or WebGL2/Canvas decode.
- **DLP Lockdown:** Block save, print (`Ctrl+P`/`⌘P` + `@media print`), clipboard copy, context menu, text selection, and drag-and-drop; clear canvas pixels on close/lock.
- **Dynamic Forensic Watermark (`watermarkOverlay.ts`):** Two-layer host (`.veil-watermark-host` -> single content child + `.veil-watermark-layer` as `lastElementChild`) using `overflow: hidden; overflow: clip;` so focusing editable children can **never** programmatically scroll the host (`scrollTop` stays `0`) and trigger false-positive tamper lockouts. Guarded by a fail-closed `MutationObserver` that purges the active session if tampered with.

### 4.3 Sandboxed LibreOfficeKit WYSIWYG Tile-Canvas Editor (`lokCanvas.ts`, `lok_bridge.rs`)
- Spawns one ephemeral `veil-lok-worker` per open Office tab strictly through `veil-sandbox::SandboxExecutor`, communicating over authenticated anonymous OS pipes (`VMEM` + 256-bit CSPRNG token; zero loopback TCP/UNO).
- Streams rasterized document tiles onto `tileCanvasEl` + `overlayCanvasEl` with format-specific ribbons (`.docx` Writer formatting, `.xlsx` multi-sheet Calc + formula bar, `.pptx` Impress slide thumbnails/actions).
- **Responsive Canvas Resync:** Attach a rAF-coalesced `ResizeObserver` on `.lok-canvas-viewport` (idempotently detached + `cancelAnimationFrame` on close/purge; ignoring hidden `0×0` tabs and checking `isWatermarkGatePassing()`) so toggling Split View or resizing panes immediately resyncs canvas backing dimensions without horizontal squishing.
- **Atomic Save & Save + Rotate Key:** Captures updated bytes in Rust RAM, stages new `OpaqueBlobName::random()` via `IfNotExists`, commits via `POST .../commitment` CAS (or `POST /v1/keys/rotate` with fresh DEK), updates `WorkspaceManifest`, and deletes superseded blob only after confirmed commit.

### 4.4 Collectives Markdown Wiki (`markdown_wiki.rs`)
- Hierarchical pages/subpages (with crash-safe leaf-to-folder promotion and retry reconciliation), YAML frontmatter tags, `[[wikilink]]` navigation, callouts, auto-generated **On This Page** TOC, and `Read` / `Split` / `Edit` modes.
- Constrain flex/grid containers (`.wiki-surface-content`, `.wiki-body-grid`, `.wiki-main`, `.wiki-panes`, `.wiki-editor-pane`) with `min-height: 0; overflow: hidden;` and `.wiki-surface-frame { overflow: clip; }` so vertical scrolling stays strictly inside `.wiki-sidebar`, `.wiki-editor-textarea`, `.wiki-preview-pane`, and `.wiki-toc`.

---

## 5. Draft Autosave, Conflict Resolution & Soft Edit Leases

- **Encrypted Draft Autosave (`draft_ipc.rs`):** Quiet 10s debounced local `.vdraft` persistence across Wiki and Office editors. On reopen, re-verify live server `Editable` authorization and signed manifest presence before decrypting `.vdraft` — wiping `.vdraft` if revoked/downgraded/deleted, and failing closed (preserving `.vdraft` intact) on transient blind-storage `NotFound` or manifest rollback detection.
- **HTTP 409 Conflict Resolution Bar:** Presents **Save as Copy** (new DEK + `IfNotExists` + timestamped conflict copy + manifest CAS), **Reload Latest**, and **Force Overwrite** (`latest_rev + 1` after verifying remote head) across all editable editors.
- **Soft Edit Leases (`edit_lease.rs`):** Auto-acquire on editable open, renew via bounded ~45s heartbeat (aborted + RAM purged on degraded display protection or session loss), release on close/lock/logout. Render Hub presence pills, **Check-Out Modal** (`Open Read-Only`, `Edit Anyway`, `Cancel`, Admin `Release Lock`), and in-editor presence banners.
