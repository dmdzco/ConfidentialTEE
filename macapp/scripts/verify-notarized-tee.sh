#!/bin/zsh
set -euo pipefail

# Verification script for a signed Developer ID app bundle (signed and notarized).
# Verifies:
#   1. Strict deep code signature (`codesign --verify --deep --strict`)
#   2. Signing identity (`Identifier=com.backstory.private`, Developer ID Application
#      authority, and optional pinned Apple Developer Team ID via `--team-id` or
#      `THREADLINE_EXPECTED_TEAM_ID`)
#   3. Hardened runtime enabled, NO get-task-allow, NO com.apple.security.cs.* exceptions,
#      NO app-sandbox
#   4. `keychain-access-groups` entitlement present (required for Data Protection Keychain)
#   5. Gatekeeper / notarization acceptance (`spctl -a -vv` and `xcrun stapler validate`)
#   6. Embedded `Contents/Resources/TEE/roots-v1.json` SHA-256 matches the pinned production
#      roots hash in `Sources/ThreadlineTEECore/AppFlavor.swift` (or `--roots-sha256`)
#   7. No hardcoded RFC 6598 CGNAT / private overlay IPs or hostnames in the app binary
#
# Usage:
#   ./scripts/verify-notarized-tee.sh [--team-id TEAMID] [--bundle-id ID] [--roots-sha256 HEX] [path/to/Backstory Private.app]

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MACAPP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
EXPECTED_BUNDLE_ID="com.backstory.private"
EXPECTED_TEAM_ID="${THREADLINE_EXPECTED_TEAM_ID:-}"
EXPECTED_ROOTS_SHA256=""
APP_PATH=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        --team-id)
            [[ $# -ge 2 ]] || { print -u2 -- "error: --team-id requires a value"; exit 2; }
            EXPECTED_TEAM_ID="$2"
            shift 2
            ;;
        --bundle-id)
            [[ $# -ge 2 ]] || { print -u2 -- "error: --bundle-id requires a value"; exit 2; }
            EXPECTED_BUNDLE_ID="$2"
            shift 2
            ;;
        --roots-sha256)
            [[ $# -ge 2 ]] || { print -u2 -- "error: --roots-sha256 requires a value"; exit 2; }
            EXPECTED_ROOTS_SHA256="$2"
            shift 2
            ;;
        -*)
            print -u2 -- "error: unknown flag $1"
            exit 2
            ;;
        *)
            APP_PATH="$1"
            shift
            ;;
    esac
done

APP_PATH=${APP_PATH:-"$MACAPP_DIR/dist/Backstory Private.app"}
if [[ ! -d "$APP_PATH" ]]; then
    print -u2 -- "error: app bundle not found at $APP_PATH"
    exit 2
fi

if [[ -z "$EXPECTED_ROOTS_SHA256" ]]; then
    APP_FLAVOR="$MACAPP_DIR/Sources/ThreadlineTEECore/AppFlavor.swift"
    if [[ -f "$APP_FLAVOR" ]]; then
        EXPECTED_ROOTS_SHA256=$(grep -E 'static let productionRootsSHA256: String\? = "[0-9a-f]{64}"' "$APP_FLAVOR" | sed -E 's/.*"([0-9a-f]{64})".*/\1/' | head -n 1 || true)
    fi
    EXPECTED_ROOTS_SHA256=${EXPECTED_ROOTS_SHA256:-"6ac959979d10b82979eef1da25fee81072001695612e76c4af46dac5966f8691"}
fi

print -- "==> Checking codesign integrity: $APP_PATH"
codesign --verify --deep --strict --verbose=2 "$APP_PATH"

print -- "==> Checking signing identity, bundle ID and hardened runtime flag"
SIG_INFO=$(codesign -d --verbose=2 "$APP_PATH" 2>&1)
ACTUAL_ID=$(print -r -- "$SIG_INFO" | awk -F= '/^Identifier=/{print $2; exit}')
ACTUAL_TEAM=$(print -r -- "$SIG_INFO" | awk -F= '/^TeamIdentifier=/{print $2; exit}')
ACTUAL_AUTH=$(print -r -- "$SIG_INFO" | awk -F= '/^Authority=/{print $2; exit}')
print -- "    Identifier:     ${ACTUAL_ID:-<missing>}"
print -- "    Authority:      ${ACTUAL_AUTH:-<missing>}"
print -- "    TeamIdentifier: ${ACTUAL_TEAM:-<missing>}"

if [[ "$ACTUAL_ID" != "$EXPECTED_BUNDLE_ID" ]]; then
    print -u2 -- "FAIL: unexpected bundle identifier '${ACTUAL_ID:-<missing>}' (expected '$EXPECTED_BUNDLE_ID')"
    exit 1
fi
if [[ "$ACTUAL_AUTH" != "Developer ID Application:"* ]]; then
    print -u2 -- "FAIL: bundle is not signed with a Developer ID Application certificate ('${ACTUAL_AUTH:-<missing>}')"
    exit 1
fi
if [[ -z "$ACTUAL_TEAM" || "$ACTUAL_TEAM" == "not set" ]]; then
    print -u2 -- "FAIL: TeamIdentifier is missing from code signature"
    exit 1
fi
if [[ -n "$EXPECTED_TEAM_ID" && "$ACTUAL_TEAM" != "$EXPECTED_TEAM_ID" ]]; then
    print -u2 -- "FAIL: TeamIdentifier '$ACTUAL_TEAM' does not match expected '$EXPECTED_TEAM_ID'"
    exit 1
fi

CODE_DIR=${(M)${(f)SIG_INFO}:#CodeDirectory *}
if [[ "$CODE_DIR" != *flags=0x*[\(,]runtime[\),]* ]]; then
    print -u2 -- "FAIL: hardened runtime flag missing"
    exit 1
fi

print -- "==> Inspecting embedded entitlements"
ENTITLEMENTS=$(codesign -d --entitlements - --xml "$APP_PATH" 2>/dev/null || true)
if [[ -z "$ENTITLEMENTS" ]]; then
    print -u2 -- "FAIL: no embedded entitlements found"
    exit 1
fi

for forbidden in "com.apple.security.get-task-allow" "com.apple.security.app-sandbox" "com.apple.security.cs."; do
    if [[ "$ENTITLEMENTS" == *"$forbidden"* ]]; then
        print -u2 -- "FAIL: forbidden entitlement present: $forbidden"
        exit 1
    fi
done

if [[ "$ENTITLEMENTS" != *"keychain-access-groups"* ]]; then
    print -u2 -- "FAIL: keychain-access-groups entitlement missing (Data Protection Keychain requires it)"
    exit 1
fi

print -- "==> Checking Gatekeeper & notarization staple"
xcrun stapler validate "$APP_PATH"
spctl -a -vv "$APP_PATH"

print -- "==> Checking embedded roots-v1.json SHA-256 pin"
ROOTS_PATH="$APP_PATH/Contents/Resources/TEE/roots-v1.json"
if [[ ! -f "$ROOTS_PATH" ]]; then
    print -u2 -- "FAIL: embedded roots-v1.json not found at $ROOTS_PATH"
    exit 1
fi
ACTUAL_ROOTS_SHA256=$(shasum -a 256 "$ROOTS_PATH" | awk '{print $1}')
if [[ "$ACTUAL_ROOTS_SHA256" != "$EXPECTED_ROOTS_SHA256" ]]; then
    print -u2 -- "FAIL: embedded roots-v1.json sha256 ($ACTUAL_ROOTS_SHA256) != expected ($EXPECTED_ROOTS_SHA256)"
    exit 1
fi
print -- "    roots-v1.json:  $ACTUAL_ROOTS_SHA256 (matches pin)"

for bin_name in ThreadlinePrivate; do
    BIN_PATH="$APP_PATH/Contents/MacOS/$bin_name"
    if [[ ! -f "$BIN_PATH" ]]; then
        print -u2 -- "FAIL: expected TEE binary not found at $BIN_PATH"
        exit 1
    fi
    print -- "==> Scanning TEE binary ($bin_name) for forbidden dev/private-network leakage"
    # Drain stdin (`grep -E ... >/dev/null`, never `grep -q`) so `set -o pipefail` cannot turn a match into SIGPIPE false-PASS.
    if strings "$BIN_PATH" | grep -E '(^|[^0-9])100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)' >/dev/null; then
        print -u2 -- "FAIL: hardcoded RFC 6598 CGNAT / private overlay IP leaked into TEE binary"
        exit 1
    fi
    if strings "$BIN_PATH" | grep -E '\.ts\.net\b' >/dev/null; then
        print -u2 -- "FAIL: hardcoded private overlay hostname leaked into TEE binary"
        exit 1
    fi
done

print -- "PASS: $APP_PATH verified as a signed Developer ID app bundle (Developer ID, hardened runtime, notarized, roots pinned, Data Protection Keychain entitled, zero dev leakage)."
