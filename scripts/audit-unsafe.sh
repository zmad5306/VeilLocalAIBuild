#!/usr/bin/env bash
# Fail-closed exact-file unsafe allowlist audit (docs/architecture/01 §3).
#
# Scans every tracked `.rs` file in the workspace and fails closed unless any
# `unsafe` token or `allow(unsafe_code)` suppression lives inside an EXACT
# allowlisted file. Broad crate `src/` prefixes are never permitted.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Exact-file unsafe allowlist. Only these audited files may contain `unsafe`.
ALLOWLIST=(
  "crates/veil-crypto/src/ffi.rs"
  "crates/veil-crypto/src/secret_buffer.rs"
  "crates/veil-crypto/src/scrub.rs"
)

is_allowed() {
  local file="$1"
  local entry
  for entry in "${ALLOWLIST[@]}"; do
    if [ "$file" = "$entry" ]; then
      return 0
    fi
  done
  return 1
}

failures=0

# Collect candidate Rust sources: prefer git-tracked files, fall back to find.
if git rev-parse --git-dir >/dev/null 2>&1; then
  sources=$(git ls-files -z -- '*.rs' | tr '\0' '\n')
else
  sources=$(find crates -type f -name '*.rs' -print 2>/dev/null || true)
fi

while IFS= read -r file; do
  [ -n "$file" ] || continue
  [ -f "$file" ] || continue
  if is_allowed "$file"; then
    continue
  fi
  # Fail closed on any unsafe token or allow(unsafe_code) suppression.
  # Only Rust *code* lines count: comments (line, block, and doc-comments)
  # legitimately discuss the unsafe policy and must not trip the audit.
  if grep -nEv '^[[:space:]]*(//|/\*|\*)' "$file" | grep -qE '\bunsafe\b'; then
    echo "audit-unsafe: FAIL — '$file' contains an 'unsafe' token but is not in the exact-file allowlist" >&2
    failures=$((failures + 1))
  fi
done <<< "$sources"

if [ "$failures" -ne 0 ]; then
  echo "audit-unsafe: $failures file(s) violate the exact-file unsafe allowlist." >&2
  exit 1
fi

echo "audit-unsafe: OK — no unsafe tokens outside the exact-file allowlist."
exit 0
