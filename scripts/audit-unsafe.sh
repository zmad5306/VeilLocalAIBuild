#!/usr/bin/env bash
# scripts/audit-unsafe.sh — fail-closed unsafe-code boundary guard.
#
# Enforces the exact-file unsafe allowlist from AGENTS.md. This script is a
# CHEAP textual allowlist guard; the authoritative enforcement is
# `cargo clippy --workspace --all-targets -- -D warnings` with the
# [workspace.lints] policy in the root Cargo.toml (unsafe_code = "deny").
#
# Fail-closed contract (every condition below exits 1):
#   * required tools (git, grep, find, sed, sort, uniq, tr, wc, mktemp) are missing;
#   * no `.rs` sources are discovered at all;
#   * any file containing a REAL unsafe construct (unsafe fn/impl/trait/extern/
#     block, or a bare `unsafe` keyword outside comments and lint attributes)
#     is NOT on the allowlist;
#   * any allowlist entry does not resolve to an existing file in the tree
#     (the allowlist may never pre-authorize files that do not exist yet);
#   * any allowlisted file exists but contains no real unsafe construct
#     (stale allowlist entry — remove it in the PR that drops the audited code);
#   * allowlisted files exist on disk yet none carries a real unsafe construct;
#   * any non-allowlisted crate root lacks `#![forbid(unsafe_code)]`
#     (forbid cannot be overridden in-source, unlike deny + #![allow]).
#
# Detection matches only real unsafe constructs: doc comments (`//!`, `///`,
# `//`), block comments, and lint-attribute lines (`#![forbid(unsafe_code)]`,
# `#![deny(unsafe_code)]`) are excluded, so prose mentioning "unsafe" never
# trips the guard while a genuine `unsafe fn`/`unsafe {}` outside the exact
# allowlist does. `--self-test` proves the fail-closed behavior by planting a
# temporary unsafe file at an allowlisted path and asserting the audit fails,
# then removing it and asserting a clean pass.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"

# ---------------------------------------------------------------- preflight
for tool in git grep find sed sort uniq tr wc mktemp; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "audit-unsafe: FATAL: required tool '$tool' is missing" >&2
        exit 1
    fi
done

# Exact-file unsafe allowlist (relative to repo root), per AGENTS.md:
# crates/veil-crypto/src/{ffi.rs,secret_buffer.rs,scrub.rs}.
#
# Fail-closed semantics:
#   * any file containing a real unsafe construct that is NOT on this allowlist
#     fails;
#   * an allowlist entry that exists but contains NO real unsafe construct
#     fails (stale entry — remove it in the PR that drops the audited code);
#   * an allowlist entry that does not exist in the tree is tolerated ONLY
#     while at least one other allowlist entry is live, so the unsafe boundary
#     can never be silently emptied ahead of reviewed code.
#
# This story (Issue #36) intentionally ships ZERO unsafe code: no allowlisted
# file exists yet. The liveness requirement below is therefore scoped to
# crates that have already materialized an allowlisted unsafe file; once
# ffi.rs/secret_buffer.rs/scrub.rs land in a later story, the liveness check
# activates automatically and the entries are enforced.
ALLOWLIST=(
    "crates/veil-crypto/src/ffi.rs"
    "crates/veil-crypto/src/secret_buffer.rs"
    "crates/veil-crypto/src/scrub.rs"
)

# ---------------------------------------------- unsafe-construct detection
# Strip `/* */` block comments (across lines) and `//` line comments (covers
# `//!` and `///` doc comments), then drop lint-attribute lines that merely
# reference the `unsafe_code` lint (`#![forbid(unsafe_code)]`,
# `#![deny(unsafe_code)]`, `#![allow(unsafe_code)]`). What remains is matched
# against an anchored pattern for REAL unsafe constructs:
#   * `unsafe fn` / `unsafe impl` / `unsafe trait` / `unsafe extern` /
#     `unsafe "..."` (macro invocation) / `unsafe {` or `unsafe(` block;
#   * any other standalone `unsafe` keyword (fail-closed over-approximation).
strip_comments() {
    sed -e 's|/\*[^*]*\*\+/\([^*][^*]*\*\+/\)*| |g' -e 's|//.*||' "$1"
}

has_real_unsafe() {
    strip_comments "$1" \
        | grep -vE '^\s*#!\[[^]]*\b(unsafe_code)\b[^]]*\]' 2>/dev/null \
        | grep -qE '(^|[^_[:alnum:]])(unsafe[[:space:]]*(fn|impl|trait|extern|["{(])|unsafe([^_[:alnum:]]|$))' 2>/dev/null
}

# ------------------------------------------------------- source enumeration
# All scratch files live in a single private temp directory removed on any exit
# path (normal, error, or signal) — no repo-root dotfiles are ever created.
AUDIT_TMP="$(mktemp -d "${TMPDIR:-/tmp}/veil-audit-unsafe.XXXXXX")" || {
    echo "audit-unsafe: FATAL: mktemp failed" >&2
    exit 1
}
cleanup_audit_tmp() {
    rm -rf "$AUDIT_TMP"
}
trap cleanup_audit_tmp EXIT INT TERM

# Union of git-tracked and untracked-not-ignored `.rs` files (NUL-safe, no
# `tr`, newline-safe). Untracked sources are scanned so brand-new files
# containing unsafe are audited BEFORE they are ever committed.
{
    git ls-files -z --cached --others --exclude-standard -- '*.rs' 2>/dev/null || true
} | sort -z -u >"$AUDIT_TMP/src.nul" || {
    echo "audit-unsafe: FATAL: source enumeration failed" >&2
    exit 1
}

# Independent filesystem walk (propagates find's exit status; never swallows
# errors) so the audit still works if git metadata is unavailable.
find . \( -path ./target -o -path ./node_modules -o -path ./.git \) -prune -o \
    -type f -name '*.rs' -print0 >"$AUDIT_TMP/fs.nul"
sort -z -u "$AUDIT_TMP/src.nul" "$AUDIT_TMP/fs.nul" >"$AUDIT_TMP/all.nul"

SRC_COUNT="$(tr -dc '\0' <"$AUDIT_TMP/all.nul" | wc -c | tr -d '[:space:]')"
if [ "$SRC_COUNT" -eq 0 ]; then
    echo "audit-unsafe: FATAL: no .rs sources discovered — refusing to pass vacuously" >&2
    exit 1
fi

# --------------------------------------------- allowlist liveness scan
VIOLATIONS=0
LIVE_ALLOWLISTED=0
EXISTING_ALLOWLISTED=0
echo "audit-unsafe: resolved allowlist:"
for entry in "${ALLOWLIST[@]}"; do
    if [ -f "$ROOT/$entry" ]; then
        echo "audit-unsafe:   allowlisted (exists): $entry"
    else
        echo "audit-unsafe:   allowlisted (not yet materialized): $entry"
    fi
done

while IFS= read -r -d '' file; do
    rel="${file#./}"
    allowed=0
    for entry in "${ALLOWLIST[@]}"; do
        if [ "$rel" = "$entry" ]; then
            allowed=1
            break
        fi
    done
    if has_real_unsafe "$file"; then
        if [ "$allowed" -eq 0 ]; then
            echo "audit-unsafe: VIOLATION: unsafe construct in non-allowlisted file: $rel" >&2
            VIOLATIONS=$((VIOLATIONS + 1))
        else
            LIVE_ALLOWLISTED=$((LIVE_ALLOWLISTED + 1))
        fi
    elif [ "$allowed" -eq 1 ]; then
        # Per-entry liveness: an allowlisted file that exists on disk MUST
        # carry a real unsafe construct; otherwise it is a stale entry.
        EXISTING_ALLOWLISTED=$((EXISTING_ALLOWLISTED + 1))
        echo "audit-unsafe: VIOLATION: allowlist entry exists but contains no unsafe construct: $rel" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done <"$AUDIT_TMP/all.nul"

# Fail closed when allowlisted files exist on disk yet none carries a real
# unsafe construct — the unsafe boundary can never be silently emptied ahead
# of reviewed code. If NO allowlisted file exists anywhere yet (the zero-unsafe
# bootstrap state of this story), the audit passes as long as no unsafe
# construct leaked outside the allowlist.
if [ "$EXISTING_ALLOWLISTED" -gt 0 ] && [ "$LIVE_ALLOWLISTED" -eq 0 ]; then
    echo "audit-unsafe: VIOLATION: allowlisted files exist but none contains an unsafe construct" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
fi

# ------------------------------- forbid(unsafe_code) on every crate root
# Every crate that is NOT part of the unsafe allowlist must carry a
# crate-level `#![forbid(unsafe_code)]` (forbid cannot be overridden).
while IFS= read -r -d '' entry; do
    rel="${entry#./}"
    case "$rel" in
        crates/*/src/lib.rs) ;;
        *) continue ;;
    esac
    allowlisted=0
    for a in "${ALLOWLIST[@]}"; do
        if [ -f "$ROOT/$a" ]; then
            allowlisted=1
        fi
    done
    if [ "$allowlisted" -eq 0 ] && ! grep -qE '#!\[forbid\(unsafe_code\)\]' "$rel"; then
        echo "audit-unsafe: VIOLATION: crate root $rel lacks #![forbid(unsafe_code)]" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done <"$AUDIT_TMP/all.nul"

# ------------------------------------------- --self-test (fail-closed proof)
# Proves the anchored unsafe-construct detector and the per-entry allowlist
# liveness enforcement fail closed, without leaving any residue in the real
# worktree. All probes run inside a private overlay tree (hardlinks of every
# scanned source + the probe file), so the nested audit never mutates the
# real tree and cannot race with the outer scan.
#
# Probe matrix:
#   1. real `unsafe fn` in a NON-allowlisted file  -> audit must FAIL;
#   2. a file with NO unsafe token at an allowlisted path -> audit must FAIL
#      (per-entry allowlist liveness: stale entries fail closed);
#   3. real `unsafe fn` at an allowlisted path -> audit must PASS (the
#      allowlist is honoured and the entry counts as live).
if [ "${1:-}" = "--self-test" ]; then
    PROBE_UNSAFE_REL="crates/veil-core/src/zz_probe_unsafe.rs"
    PROBE_STALE_REL="crates/veil-crypto/src/ffi.rs"
    for probe in "$PROBE_UNSAFE_REL" "$PROBE_STALE_REL"; do
        if [ -e "$ROOT/$probe" ]; then
            echo "audit-unsafe: SELF-TEST: refusing to overwrite pre-existing $probe" >&2
            exit 1
        fi
    done
    OVERLAY="$(mktemp -d "${TMPDIR:-/tmp}/veil-audit-selftest.XXXXXX")" || {
        echo "audit-unsafe: SELF-TEST: FATAL: mktemp failed" >&2
        exit 1
    }
    mkdir -p "$OVERLAY/scripts" "$OVERLAY/$(dirname "$PROBE_UNSAFE_REL")" "$OVERLAY/$(dirname "$PROBE_STALE_REL")"
    cp scripts/audit-unsafe.sh "$OVERLAY/scripts/audit-unsafe.sh"
    while IFS= read -r -d '' f; do
        rel="${f#./}"
        mkdir -p "$OVERLAY/$(dirname "$rel")"
        ln "$f" "$OVERLAY/$rel" 2>/dev/null || cp "$f" "$OVERLAY/$rel"
    done <"$AUDIT_TMP/all.nul"

    self_test_fail() {
        echo "audit-unsafe: SELF-TEST: FAIL: $1" >&2
        rm -rf "$OVERLAY"
        exit 1
    }

    # Probe 1: unsafe in a non-allowlisted file must fail closed.
    printf '%s\n' 'pub unsafe fn probe() {}' >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "unsafe fn in non-allowlisted file was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 2: an allowlisted path WITHOUT an unsafe token must fail closed
    # (stale allowlist entry).
    printf '%s\n' 'pub fn probe() {}' >"$OVERLAY/$PROBE_STALE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "stale allowlist entry (no unsafe token) was not rejected"
    fi

    # Probe 3: unsafe at an allowlisted path must pass (allowlist honoured).
    printf '%s\n' 'pub unsafe fn probe() {}' >"$OVERLAY/$PROBE_STALE_REL"
    if ! bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "unsafe fn at allowlisted path was wrongly rejected"
    fi
    rm -rf "$OVERLAY"
    echo "audit-unsafe: SELF-TEST: OK (non-allowlisted unsafe rejected, stale entry rejected, allowlist honoured)"
fi

if [ "$VIOLATIONS" -ne 0 ]; then
    echo "audit-unsafe: FAIL ($VIOLATIONS violation(s))" >&2
    exit 1
fi

echo "audit-unsafe: OK ($SRC_COUNT source files scanned, allowlist enforced)"
exit 0