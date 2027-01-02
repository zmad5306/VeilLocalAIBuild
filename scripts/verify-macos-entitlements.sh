#!/usr/bin/env bash
# scripts/verify-macos-entitlements.sh — fail-closed macOS entitlement manifest guard.
#
# Verifies crates/veil-sandbox/entitlements/veil-worker.entitlements (Issue #88 /
# parent story #30): the isolated document worker must carry EXACTLY the two
# boolean-true App Sandbox entitlements below and nothing else:
#
#   com.apple.security.app-sandbox = true
#   com.apple.security.inherit     = true
#
# Fail-closed contract (every condition below exits 1):
#   * required tools (python3, find, mktemp, grep, sed) are missing;
#   * no manifest is discovered at all (--manifest-only mode refuses to pass
#     vacuously when zero manifests exist);
#   * any discovered manifest is malformed XML, has a non-<dict> root, carries
#     duplicate keys, is empty, contains unknown/extra keys (e.g. ambient
#     com.apple.security.network.*, files.user-*, temporary-exception.*,
#     device.*, cs.*), wrong-typed values (string/integer/array instead of a
#     boolean), or <false/> booleans.
#
# Parsing uses Python 3 `xml.parsers.expat` (NOT plistlib alone) because
# plistlib silently drops duplicate keys; expat surfaces every StartElement so
# duplicate keys are detected and rejected. Runs on Linux CI without Apple
# credentials or codesigning.
#
# Modes:
#   --manifest <path>   verify exactly one manifest file
#   --manifest-only      verify the checked-in manifest(s) under the repo
#   --self-test          prove fail-closed behavior with planted-bad manifests
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$PWD"

# ---------------------------------------------------------------- preflight
for tool in python3 find mktemp grep sed; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "verify-macos-entitlements: FATAL: required tool '$tool' is missing" >&2
        exit 1
    fi
done

if ! python3 -c 'import xml.parsers.expat' >/dev/null 2>&1; then
    echo "verify-macos-entitlements: FATAL: python3 xml.parsers.expat is unavailable" >&2
    exit 1
fi

# ---------------------------------------------------------------- manifest check
# Verifies one manifest file. Exits non-zero when the manifest violates the
# minimal two-key invariant. The manifest path is passed via MANIFEST_PATH so
# the embedded Python program never has to quote shell arguments.
check_one_manifest() {
    local path="$1"
    local out
    if ! out="$(MANIFEST_PATH="$path" python3 - <<'PYEOF'
import os
import sys
import xml.parsers.expat

path = os.environ["MANIFEST_PATH"]
REQUIRED = {"com.apple.security.app-sandbox", "com.apple.security.inherit"}

try:
    with open(path, "rb") as fh:
        data = fh.read()
except OSError as exc:
    print("cannot read manifest: %s" % exc, file=sys.stderr)
    sys.exit(1)

# Fail closed on a NUL byte or invalid UTF-8 rather than letting expat guess.
if b"\x00" in data:
    print("manifest contains a NUL byte", file=sys.stderr)
    sys.exit(1)
try:
    text = data.decode("utf-8")
except UnicodeDecodeError:
    print("manifest is not valid UTF-8", file=sys.stderr)
    sys.exit(1)

# Single-pass expat state machine. Unlike plistlib, expat surfaces every
# StartElement/EndElement, so duplicate <key> entries are detected instead of
# being silently dropped.
state = {
    "depth": 0,          # current element nesting depth
    "dict_depth": None,  # depth of the top-level <dict> (None until opened)
    "in_dict": False,    # inside the top-level <dict>
    "key": None,         # text of the <key> currently being read
    "kind": None,        # value kind of the current key: true/false/other
}
errors = []
pairs = []  # (key, kind) for direct children of the root <dict>

def start(name, attrs=None):
    state["depth"] += 1
    depth = state["depth"]
    if name == "dict" and state["dict_depth"] is None:
        state["dict_depth"] = depth
        state["in_dict"] = True
    elif name == "key" and state["in_dict"] and depth == state["dict_depth"] + 1:
        if state["key"] is not None:
            # Two consecutive <key> elements with no value element between
            # them: the previous key has no value. Fail closed instead of
            # silently overwriting the pending key.
            errors.append(
                "entitlement key %r has no value element (consecutive <key> elements)"
                % state["key"]
            )
        state["key"] = ""
        state["kind"] = None
    elif state["key"] is not None and depth == state["dict_depth"] + 1:
        if name == "true":
            state["kind"] = "true"
        elif name == "false":
            state["kind"] = "false"
        elif name in ("string", "integer", "real", "array", "data", "date"):
            state["kind"] = "other"
        elif state["kind"] is None:
            state["kind"] = "other"

def chardata(data):
    if state["key"] is not None and state["depth"] == state["dict_depth"] + 1:
        state["key"] += data

# The value of each entitlement is a direct child of the root <dict> that
# immediately follows its <key>; record the pairing when that value element
# closes (or at the dict close for a value-less trailing key).
def end_with_pairing(name):
    depth = state["depth"]
    state["depth"] -= 1
    if name == "key" and state["key"] is not None and depth == state["dict_depth"] + 1:
        # The <key> element closes; the value element follows as its sibling.
        # Do NOT pair here — the value has not been read yet (kind is still
        # None); pairing happens when the value element itself closes below.
        pass
    elif state["key"] is not None and depth == state["dict_depth"] + 1:
        # A value element directly under the root dict closes here; pair it
        # with the key that preceded it.
        pairs.append((state["key"], state["kind"]))
        state["key"] = None
        state["kind"] = None
    elif name == "dict" and state["dict_depth"] is not None and depth == state["dict_depth"]:
        if state["key"] is not None:
            pairs.append((state["key"], None))
            state["key"] = None
            state["kind"] = None
        state["in_dict"] = False
        state["dict_depth"] = None

parser = xml.parsers.expat.ParserCreate()
parser.StartElementHandler = start
parser.EndElementHandler = end_with_pairing
parser.CharacterDataHandler = chardata
try:
    parser.Parse(text, True)
except xml.parsers.expat.ExpatError as exc:
    print("malformed XML: %s" % exc, file=sys.stderr)
    sys.exit(1)

# A manifest with a well-formed <dict> root but zero keys is rejected below by
# the "empty manifest" check; a manifest without any <dict> root is rejected
# here. (state["dict_depth"] is reset to None when the root dict closes, so the
# presence of collected pairs is the authoritative "root dict existed" signal.)
if not pairs:
    print("empty manifest or missing top-level <dict>: zero entitlement keys", file=sys.stderr)
    sys.exit(1)

seen = set()
for key, kind in pairs:
    if key in seen:
        errors.append("duplicate entitlement key: %s" % key)
    seen.add(key)
    if kind != "true":
        errors.append(
            "entitlement %s must be a boolean <true/> (found %s)"
            % (key, kind if kind is not None else "missing value")
        )

extra = sorted(seen - REQUIRED)
missing = sorted(REQUIRED - seen)
if extra:
    errors.append("unknown/extra entitlement key(s): %s" % ", ".join(extra))
if missing:
    errors.append("missing required entitlement key(s): %s" % ", ".join(missing))

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)

print("OK")
PYEOF
)"; then
        echo "verify-macos-entitlements: FAIL: $path" >&2
        printf '%s\n' "$out" >&2
        return 1
    fi
    echo "verify-macos-entitlements: OK: $path"
    return 0
}

# ---------------------------------------------------------------- mode dispatch
MODE="${1:-}"
EXIT_CODE=0

case "$MODE" in
    --manifest)
        if [ "$#" -ne 2 ]; then
            echo "verify-macos-entitlements: usage: $0 --manifest <path>" >&2
            exit 1
        fi
        if [ ! -f "$2" ]; then
            echo "verify-macos-entitlements: FATAL: manifest not found: $2" >&2
            exit 1
        fi
        check_one_manifest "$2" || EXIT_CODE=1
        ;;
    --manifest-only|"")
        # Discover every checked-in entitlement manifest. Refuse to pass
        # vacuously when none is discovered.
        DISCOVERED="$(find crates -type d -name entitlements -print 2>/dev/null \
            | sort | while IFS= read -r dir; do
                find "$dir" -type f -name '*.entitlements' -print
            done | sort -u)"
        COUNT="$(printf '%s\n' "$DISCOVERED" | grep -c . || true)"
        if [ "$COUNT" -eq 0 ]; then
            echo "verify-macos-entitlements: FATAL: no entitlement manifest discovered — refusing to pass vacuously" >&2
            exit 1
        fi
        while IFS= read -r manifest; do
            [ -n "$manifest" ] || continue
            check_one_manifest "$manifest" || EXIT_CODE=1
        done <<EOF
$DISCOVERED
EOF
        ;;
    --self-test)
        # Prove fail-closed behavior with planted-bad manifests. Every probe
        # marked "fail" MUST be rejected; the "pass" probe MUST be accepted.
        SELF_TMP="$(mktemp -d "${TMPDIR:-/tmp}/veil-entitlements-selftest.XXXXXX")" || {
            echo "verify-macos-entitlements: FATAL: mktemp failed" >&2
            exit 1
        }
        trap 'rm -rf "$SELF_TMP"' EXIT INT TERM

        probe() {
            local name="$1"
            local expect="$2"   # "fail" => must be rejected, "pass" => must be accepted
            local file="$SELF_TMP/$name.entitlements"
            printf '%s\n' "$3" >"$file"
            if check_one_manifest "$file" >/dev/null 2>&1; then
                if [ "$expect" = "fail" ]; then
                    echo "verify-macos-entitlements: SELF-TEST: probe '$name' unexpectedly PASSED" >&2
                    EXIT_CODE=1
                else
                    echo "verify-macos-entitlements: SELF-TEST: probe '$name' correctly accepted"
                fi
            else
                if [ "$expect" = "fail" ]; then
                    echo "verify-macos-entitlements: SELF-TEST: probe '$name' correctly rejected"
                else
                    echo "verify-macos-entitlements: SELF-TEST: probe '$name' unexpectedly FAILED" >&2
                    EXIT_CODE=1
                fi
            fi
        }

        GOOD_MANIFEST='<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.inherit</key>
	<true/>
</dict>
</plist>'

        probe "good-manifest" "pass" "$GOOD_MANIFEST"
        probe "empty-dict" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict/>
</plist>'
        probe "empty-file" "fail" ''
        probe "malformed-xml" "fail" '<plist version="1.0"><dict><key>a'
        probe "non-dict-root" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><string>com.apple.security.app-sandbox</string></plist>'
        probe "duplicate-key" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.inherit</key>
	<true/>
</dict>
</plist>'
        probe "false-boolean" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<false/>
	<key>com.apple.security.inherit</key>
	<true/>
</dict>
</plist>'
        probe "wrong-typed-string" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<string>true</string>
	<key>com.apple.security.inherit</key>
	<true/>
</dict>
</plist>'
        probe "ambient-network-key" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.inherit</key>
	<true/>
	<key>com.apple.security.network.client</key>
	<true/>
</dict>
</plist>'
        probe "user-files-key" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.inherit</key>
	<true/>
	<key>com.apple.security.files.user-read-only</key>
	<true/>
</dict>
</plist>'
        probe "temporary-exception-key" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
	<key>com.apple.security.inherit</key>
	<true/>
	<key>com.apple.security.temporary-exception.files.home-relative-path.read-only</key>
	<true/>
</dict>
</plist>'
        probe "missing-required-key" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<true/>
</dict>
</plist>'
        probe "consecutive-keys-no-value" "fail" '<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>com.apple.security.app-sandbox</key>
	<key>com.apple.security.inherit</key>
	<true/>
</dict>
</plist>'

        # A missing manifest must fail closed in --manifest mode too.
        if "$0" --manifest "$SELF_TMP/does-not-exist.entitlements" >/dev/null 2>&1; then
            echo "verify-macos-entitlements: SELF-TEST: missing manifest unexpectedly passed" >&2
            EXIT_CODE=1
        else
            echo "verify-macos-entitlements: SELF-TEST: missing manifest correctly rejected"
        fi

        rm -rf "$SELF_TMP"
        trap - EXIT INT TERM
        ;;
    *)
        echo "verify-macos-entitlements: usage: $0 [--manifest <path> | --manifest-only | --self-test]" >&2
        exit 1
        ;;
esac

if [ "$EXIT_CODE" -eq 0 ]; then
    echo "verify-macos-entitlements: PASS"
else
    echo "verify-macos-entitlements: FAIL" >&2
fi
exit "$EXIT_CODE"
