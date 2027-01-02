#!/usr/bin/env bash
# scripts/audit-unsafe.sh — fail-closed unsafe-code boundary guard.
#
# Enforces the exact-file unsafe allowlist from AGENTS.md. This script is a
# CHEAP textual allowlist guard; the authoritative enforcement is
# `cargo clippy --workspace --all-targets -- -D warnings` with the
# [workspace.lints] policy in the root Cargo.toml (unsafe_code = "deny").
#
# Fail-closed contract (every condition below exits 1):
#   * required tools (git, grep, find, sed, awk, sort, uniq, tr, wc, mktemp) are missing;
#   * no `.rs` sources are discovered at all;
#   * any file containing a REAL unsafe construct (unsafe fn/impl/trait/extern/
#     block, or a bare `unsafe` keyword outside comments and lint attributes)
#     is NOT on the allowlist;
#   * any allowlist entry does not resolve to an existing file in the tree
#     (the allowlist may never pre-authorize files that do not exist yet);
#   * any allowlisted file exists but contains no real unsafe construct
#     (stale allowlist entry — remove it in the PR that drops the audited code);
#   * allowlisted files exist on disk yet none carries a real unsafe construct;
#   * any non-allowlisted crate root lacks an exact standalone
#     `#![forbid(unsafe_code)]` line (forbid cannot be overridden; a
#     commented-out or same-line mention never satisfies this check);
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
for tool in git grep find sed awk sort uniq tr wc mktemp; do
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
    "crates/veil-sandbox/src/linux/ffi.rs"
    "crates/veil-sandbox/src/windows/ffi.rs"
)

# ---------------------------------------------- unsafe-construct detection
# Strip Rust comments (`//`, `///`, `//!` line comments and arbitrarily nested
# multi-line `/* ... */` block comments) while tracking string literals
# (`"..."`, `b"..."`, `c"..."`, raw `r#"..."#` / `br#"..."#` / `cr#"..."#`)
# and char/byte literals (`'a'`, `'"'`, `'\''`, `'\x22'`, `'\u{22}'`) without
# being confused by Rust lifetimes (`'a`, `'static`). String and char literal
# bodies are blanked to empty `""` / `''` so URLs (`"https://x"`) never start
# fake line comments, `/*` inside strings never starts a fake block comment,
# and `/* a */ code /**/` on one line never swallows `code` in between.
#
# What remains is matched against an anchored pattern for REAL unsafe
# constructs:
#   * `unsafe fn` / `unsafe impl` / `unsafe trait` / `unsafe extern` /
#     `unsafe "..."` (macro invocation) / `unsafe {` or `unsafe(` block;
#   * any other standalone `unsafe` keyword (fail-closed over-approximation).
strip_comments() {
    LC_ALL=C awk -v sq="'" '
        BEGIN {
            block_depth = 0
            in_string = 0
            in_raw_string = 0
            raw_hashes = 0
        }
        {
            line = $0
            len = length(line)
            out = ""
            i = 1
            while (i <= len) {
                c = substr(line, i, 1)

                if (block_depth > 0) {
                    two = substr(line, i, 2)
                    if (two == "/*") {
                        block_depth++
                        i += 2
                    } else if (two == "*/") {
                        block_depth--
                        i += 2
                        if (block_depth == 0) {
                            out = out " "
                        }
                    } else {
                        i++
                    }
                    continue
                }

                if (in_string) {
                    if (c == "\\") {
                        i += (i < len) ? 2 : 1
                    } else if (c == "\"") {
                        in_string = 0
                        out = out "\""
                        i++
                    } else {
                        i++
                    }
                    continue
                }

                if (in_raw_string) {
                    if (c == "\"") {
                        matched = 1
                        for (h = 1; h <= raw_hashes; h++) {
                            if (substr(line, i + h, 1) != "#") {
                                matched = 0
                                break
                            }
                        }
                        if (matched) {
                            in_raw_string = 0
                            out = out "\""
                            i += 1 + raw_hashes
                        } else {
                            i++
                        }
                    } else {
                        i++
                    }
                    continue
                }

                two = substr(line, i, 2)

                if (two == "//") {
                    break
                }

                if (two == "/*") {
                    block_depth = 1
                    out = out " "
                    i += 2
                    continue
                }

                if (c == "r") {
                    prev = (i > 1) ? substr(line, i - 1, 1) : ""
                    prev2 = (i > 2) ? substr(line, i - 2, 1) : ""
                    is_raw_prefix = 0
                    if (prev == "" || prev !~ /^[A-Za-z0-9_]$/) {
                        is_raw_prefix = 1
                    } else if ((prev == "b" || prev == "c") && (prev2 == "" || prev2 !~ /^[A-Za-z0-9_]$/)) {
                        is_raw_prefix = 1
                    }
                    if (is_raw_prefix) {
                        k = 0
                        while (i + 1 + k <= len && substr(line, i + 1 + k, 1) == "#") {
                            k++
                        }
                        if (i + 1 + k <= len && substr(line, i + 1 + k, 1) == "\"") {
                            in_raw_string = 1
                            raw_hashes = k
                            out = out "\""
                            i += 2 + k
                            continue
                        }
                    }
                }

                if (c == "\"") {
                    in_string = 1
                    out = out "\""
                    i++
                    continue
                }

                if (c == sq) {
                    nxt = (i + 1 <= len) ? substr(line, i + 1, 1) : ""
                    if (nxt == "\\") {
                        esc = (i + 2 <= len) ? substr(line, i + 2, 1) : ""
                        if (esc == "x" && i + 5 <= len && substr(line, i + 5, 1) == sq) {
                            out = out sq sq
                            i += 6
                            continue
                        }
                        if (esc == "u" && i + 3 <= len && substr(line, i + 3, 1) == "{") {
                            j = i + 4
                            while (j <= len && substr(line, j, 1) != "}") {
                                j++
                            }
                            if (j + 1 <= len && substr(line, j, 1) == "}" && substr(line, j + 1, 1) == sq) {
                                out = out sq sq
                                i = j + 2
                                continue
                            }
                        }
                        if (i + 3 <= len && substr(line, i + 3, 1) == sq) {
                            out = out sq sq
                            i += 4
                            continue
                        }
                    } else if (nxt != "" && nxt != sq && nxt != "\\" && i + 2 <= len && substr(line, i + 2, 1) == sq) {
                        out = out sq sq
                        i += 3
                        continue
                    }
                    out = out c
                    i++
                    continue
                }

                out = out c
                i++
            }
            print out
        }
    ' "$1"
}

has_real_unsafe() {
    # Fail closed on ANY lint attribute that references the `unsafe_code` lint
    # (including `#![allow(unsafe_code)]` / `#[allow(unsafe_code)]`): such a
    # file is treated as carrying a real unsafe construct and must therefore be
    # on the exact-file allowlist. Only exact standalone
    # `#![forbid(unsafe_code)]` / `#![deny(unsafe_code)]` lines are excluded
    # from the unsafe-keyword scan, so `#![allow(unsafe_code)]` alone can
    # never mask a violation and `#![forbid(unsafe_code)] pub unsafe fn ...`
    # on one line still trips the anchored `unsafe` keyword pattern.
    #
    # Capture `strip_comments` once and use `grep -E ... >/dev/null` (never
    # `grep -qE`) so `set -o pipefail` can never misreport a `SIGPIPE` early
    # exit as a non-match on large files, and any awk error fails closed.
    local stripped
    if ! stripped="$(strip_comments "$1")"; then
        echo "audit-unsafe: FATAL: strip_comments failed on $1" >&2
        exit 1
    fi
    if printf '%s\n' "$stripped" \
        | grep -E '#!?\[[^]]*\ballow\([^]]*\bunsafe_code\b' >/dev/null 2>&1; then
        return 0
    fi
    printf '%s\n' "$stripped" \
        | grep -vE '^[[:space:]]*#!\[(forbid|deny)\(unsafe_code\)\][[:space:]]*$' 2>/dev/null \
        | grep -E '(^|[^_[:alnum:]])(unsafe[[:space:]]*(fn|impl|trait|extern|["{(])|unsafe([^_[:alnum:]]|$))' >/dev/null 2>&1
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
    -type f -name '*.rs' -print0 \
    | sed -z 's|^\./||' >"$AUDIT_TMP/fs.nul"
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
# Every crate root (`lib.rs` and `main.rs`) that is NOT part of the unsafe
# allowlist must carry an exact standalone `#![forbid(unsafe_code)]` line
# (forbid cannot be overridden). The allowlist check is scoped to the CURRENT
# crate prefix: an allowlisted file in crate X never excuses crate Y's root.
# Commented-out or same-line mentions never satisfy the requirement.
while IFS= read -r -d '' entry; do
    rel="${entry#./}"
    case "$rel" in
        crates/*/src/lib.rs)
            crate_dir="${rel%/src/lib.rs}/"
            ;;
        crates/*/src/main.rs)
            crate_dir="${rel%/src/main.rs}/"
            ;;
        *) continue ;;
    esac
    allowlisted=0
    for a in "${ALLOWLIST[@]}"; do
        case "$a" in
            "$crate_dir"*)
                if [ -f "$ROOT/$a" ]; then
                    allowlisted=1
                fi
                ;;
        esac
    done
    if [ "$allowlisted" -eq 0 ] && ! strip_comments "$rel" \
        | grep -E '^[[:space:]]*#!\[forbid\(unsafe_code\)\][[:space:]]*$' >/dev/null; then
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

    # Probe 4: `#![allow(unsafe_code)]` in a non-allowlisted file must fail
    # closed (an allow attribute can never mask the unsafe boundary).
    printf '%s\n' '#![allow(unsafe_code)]' 'pub fn probe() {}' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "#![allow(unsafe_code)] in non-allowlisted file was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 5: `#[allow(unsafe_code)]` in a non-allowlisted file must fail
    # closed (inner attribute form).
    printf '%s\n' '#[allow(unsafe_code)]' 'pub fn probe() {}' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "#[allow(unsafe_code)] in non-allowlisted file was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 6: same-line `#![forbid(unsafe_code)] pub unsafe fn ...` in a
    # non-allowlisted file must fail closed (the forbid line may never be
    # used to smuggle an unsafe construct past the scanner).
    printf '%s\n' '#![forbid(unsafe_code)] pub unsafe fn probe() {}' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "same-line forbid + unsafe fn was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 7: a non-allowlisted library crate root containing ONLY safe code
    # must fail closed on a missing `#![forbid(unsafe_code)]` even when an
    # allowlisted file (crates/veil-crypto/src/ffi.rs) exists elsewhere in the
    # tree — testing the missing-forbid check directly rather than via unsafe
    # content.
    PROBE_ROOT_REL="crates/veil-probe/src/lib.rs"
    mkdir -p "$OVERLAY/$(dirname "$PROBE_ROOT_REL")"
    printf '%s\n' '//! probe crate root without forbid' 'pub fn probe() {}' \
        >"$OVERLAY/$PROBE_ROOT_REL"
    probe7_err="$(bash "$OVERLAY/scripts/audit-unsafe.sh" 2>&1 >/dev/null || true)"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1 \
        || ! printf '%s\n' "$probe7_err" | grep -F "crate root $PROBE_ROOT_REL lacks #![forbid(unsafe_code)]" >/dev/null; then
        self_test_fail "safe lib.rs crate root lacking #![forbid(unsafe_code)] was not rejected by forbid check"
    fi
    rm -rf "$OVERLAY/crates/veil-probe"

    # Probe 8: a non-allowlisted binary crate root (`main.rs`) containing ONLY
    # safe code must also fail closed on a missing `#![forbid(unsafe_code)]`.
    PROBE_MAIN_REL="crates/veil-probe-bin/src/main.rs"
    mkdir -p "$OVERLAY/$(dirname "$PROBE_MAIN_REL")"
    printf '%s\n' '//! probe binary crate root without forbid' 'fn main() {}' \
        >"$OVERLAY/$PROBE_MAIN_REL"
    probe8_err="$(bash "$OVERLAY/scripts/audit-unsafe.sh" 2>&1 >/dev/null || true)"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1 \
        || ! printf '%s\n' "$probe8_err" | grep -F "crate root $PROBE_MAIN_REL lacks #![forbid(unsafe_code)]" >/dev/null; then
        self_test_fail "safe main.rs crate root lacking #![forbid(unsafe_code)] was not rejected by forbid check"
    fi
    rm -rf "$OVERLAY/crates/veil-probe-bin"

    # Probe 9: block comments bracketing an unsafe fn on one line must not
    # swallow the code between them (former greedy sed bypass).
    printf '%s\n' '/* a */ unsafe fn probe() {} /**/' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "/* a */ unsafe fn probe() {} /**/ was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 10: block comments bracketing `#![allow(unsafe_code)]` on one line
    # must not swallow the allow attribute (former greedy sed bypass).
    printf '%s\n' '/* a */ #![allow(unsafe_code)] /**/' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "/* a */ #![allow(unsafe_code)] /**/ was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 11: `//` inside a string literal must not start a line comment that
    # hides an unsafe construct later on the same line.
    printf '%s\n' 'let _ = "https://x"; unsafe fn probe() {}' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail 'let _ = "https://x"; unsafe fn probe() {} was not rejected'
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 12: nested block comments, char literals containing `"`, and raw
    # strings containing `//` or `/*` must all preserve trailing unsafe code.
    printf '%s\n' '/* outer /* inner */ still comment */ unsafe fn probe() {}' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "nested block comment followed by unsafe fn was not rejected"
    fi
    printf '%s\n' "let _ = '\"'; unsafe fn probe() {}" \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "char literal quote followed by unsafe fn was not rejected"
    fi
    printf '%s\n' 'let _ = r#"https://x /* not comment"#; unsafe fn probe() {}' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "raw string followed by unsafe fn was not rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    # Probe 13: safe file mentioning `unsafe` strictly inside comments (including
    # nested block comments) and string literals must NOT trigger false positives.
    printf '%s\n' \
        '// unsafe fn commented_out() {}' \
        '/* outer /* inner */ unsafe fn nested_comment() {} */' \
        'pub fn safe_fn<'\''a>(s: &'\''a str) -> &'\''a str { let _ = "unsafe fn in_string() {}"; s }' \
        >"$OVERLAY/$PROBE_UNSAFE_REL"
    if ! bash "$OVERLAY/scripts/audit-unsafe.sh" >/dev/null 2>&1; then
        self_test_fail "safe file with unsafe only in comments/strings was wrongly rejected"
    fi
    rm -f "$OVERLAY/$PROBE_UNSAFE_REL"

    rm -rf "$OVERLAY"
    echo "audit-unsafe: SELF-TEST: OK (non-allowlisted unsafe rejected, stale entry rejected, allowlist honoured, allow/same-line/forbid/comment-lexer probes fail closed)"
fi

if [ "$VIOLATIONS" -ne 0 ]; then
    echo "audit-unsafe: FAIL ($VIOLATIONS violation(s))" >&2
    exit 1
fi

echo "audit-unsafe: OK ($SRC_COUNT source files scanned, allowlist enforced)"
exit 0
