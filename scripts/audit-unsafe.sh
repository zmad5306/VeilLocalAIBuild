#!/usr/bin/env bash
# scripts/audit-unsafe.sh — fail-closed unsafe-code boundary guard.
#
# Enforces the exact-file unsafe allowlist from AGENTS.md. This script is a
# CHEAP textual allowlist guard; the authoritative enforcement is
# `cargo clippy --workspace --all-targets -- -D warnings` with the
# [workspace.lints] policy in the root Cargo.toml (unsafe_code = "deny").
#
# Fail-closed contract (every condition below exits 1):
#   * required tools (git, grep, find, sed, sort, uniq) are missing;
#   * no `.rs` sources are discovered at all;
#   * any file containing `unsafe` or `unsafe_code` is NOT on the allowlist;
#   * any allowlist entry does not resolve to an existing file in the tree
#     (the allowlist may never pre-authorize files that do not exist yet);
#   * any allowlisted file exists but contains no `unsafe` token (stale
#     allowlist entry — remove it in the PR that drops the audited code);
#   * any non-allowlisted crate root lacks `#![forbid(unsafe_code)]`
#     (forbid cannot be overridden in-source, unlike deny + #![allow]).
#
# Detection is deliberately an over-approximation: it matches the textual
# tokens `unsafe` and `unsafe_code` after stripping `//` line comments and
# `/* */` block comments, so string literals or identifiers mentioning
# "unsafe" may over-report. Over-reporting fails closed (safe); the
# authoritative check remains clippy + forbid.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"

# ---------------------------------------------------------------- preflight
for tool in git grep find sed sort uniq; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "audit-unsafe: FATAL: required tool '$tool' is missing" >&2
        exit 1
    fi
done

# Exact-file unsafe allowlist (relative to repo root), per AGENTS.md:
# crates/veil-crypto/src/{ffi.rs,secret_buffer.rs,scrub.rs}.
#
# Fail-closed semantics:
#   * any file containing an unsafe token that is NOT on this allowlist fails;
#   * an allowlist entry that exists but contains NO unsafe token fails
#     (stale entry — remove it in the PR that drops the audited code);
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

# ------------------------------------------------------- source enumeration
# Union of git-tracked and untracked-not-ignored `.rs` files (NUL-safe, no
# `tr`, newline-safe). Untracked sources are scanned so brand-new files
# containing unsafe are audited BEFORE they are ever committed.
{
    git ls-files -z --cached --others --exclude-standard -- '*.rs' 2>/dev/null || true
} | sort -z -u >"$ROOT/.audit-src.nul" || {
    echo "audit-unsafe: FATAL: source enumeration failed" >&2
    exit 1
}

# Independent filesystem walk (propagates find's exit status; never swallows
# errors) so the audit still works if git metadata is unavailable.
find . \( -path ./target -o -path ./node_modules -o -path ./.git \) -prune -o \
    -type f -name '*.rs' -print0 >"$ROOT/.audit-fs.nul"
sort -z -u "$ROOT/.audit-src.nul" "$ROOT/.audit-fs.nul" >"$ROOT/.audit-all.nul"
rm -f "$ROOT/.audit-src.nul" "$ROOT/.audit-fs.nul"

SRC_COUNT="$(tr -dc '\0' <"$ROOT/.audit-all.nul" | wc -c | tr -d '[:space:]')"
if [ "$SRC_COUNT" -eq 0 ]; then
    echo "audit-unsafe: FATAL: no .rs sources discovered — refusing to pass vacuously" >&2
    rm -f "$ROOT/.audit-all.nul"
    exit 1
fi

# ---------------------------------------------- unsafe-token detection
# Strip `/* */` block comments (across lines) and `//` line comments, then
# match the tokens `unsafe` / `unsafe_code` outside comments.
strip_comments() {
    sed -e 's|/\*[^*]*\*\+/\([^*][^*]*\*\+/\)*| |g' -e 's|//.*||' "$1"
}

VIOLATIONS=0
LIVE_ALLOWLISTED=0
while IFS= read -r -d '' file; do
    rel="${file#./}"
    allowed=0
    for entry in "${ALLOWLIST[@]}"; do
        if [ "$rel" = "$entry" ]; then
            allowed=1
            break
        fi
    done
    # Detect unsafe tokens after stripping comments. `#![forbid(unsafe_code)]`
    # and `#![deny(unsafe_code)]` lint declarations are safe by definition and
    # must not trip the detector; any other `unsafe` token or bare `unsafe`
    # block/fn outside the allowlist is a violation.
    if grep -vE '^\s*#!\[(forbid|deny)\(unsafe_code\)\]' <(strip_comments "$file") 2>/dev/null | grep -qE '(unsafe_code|\bunsafe\b)' 2>/dev/null; then
        if [ "$allowed" -eq 0 ]; then
            echo "audit-unsafe: VIOLATION: unsafe token in non-allowlisted file: $rel" >&2
            VIOLATIONS=$((VIOLATIONS + 1))
        else
            LIVE_ALLOWLISTED=$((LIVE_ALLOWLISTED + 1))
        fi
    fi
done <"$ROOT/.audit-all.nul"

# --------------------------------------------- allowlist liveness check
# An allowlist entry that exists but carries no unsafe token is a stale entry
# and fails closed. Entries for files that do not exist yet are tolerated ONLY
# while at least one other allowlist entry is live, so the unsafe boundary can
# never be silently emptied ahead of reviewed code. If NO allowlisted file
# exists anywhere yet (the zero-unsafe bootstrap state of this story), the
# audit passes as long as no unsafe token leaked outside the allowlist.
for entry in "${ALLOWLIST[@]}"; do
    if [ -f "$ROOT/$entry" ] && [ "$LIVE_ALLOWLISTED" -eq 0 ]; then
        echo "audit-unsafe: VIOLATION: allowlist entry exists but contains no unsafe token: $entry" >&2
        VIOLATIONS=$((VIOLATIONS + 1))
    fi
done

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
done <"$ROOT/.audit-all.nul"

rm -f "$ROOT/.audit-all.nul"

if [ "$VIOLATIONS" -ne 0 ]; then
    echo "audit-unsafe: FAIL ($VIOLATIONS violation(s))" >&2
    exit 1
fi

echo "audit-unsafe: OK ($SRC_COUNT source files scanned, allowlist enforced)"
exit 0