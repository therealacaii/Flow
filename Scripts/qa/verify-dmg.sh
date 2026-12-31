#!/bin/bash
# Verify a locally built image without launching or installing Flow.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=${1:?Path to Flow-x.y.z.dmg}
arch=${2:?arm64 or x86_64}
mode=${3:---static}
case "$mode" in --static|--trusted-runtime) ;; *) exit 2 ;; esac
case "$arch" in arm64|x86_64) ;; *) exit 2 ;; esac
version=$(plutil -extract CFBundleShortVersionString raw Packaging/Info.plist)
[[ "$(basename "$image")" == "Flow-$version.dmg" ||
   ( "$arch" == x86_64 && "$(basename "$image")" == "Flow-$version-x86_64.dmg" ) ]]
[[ -f "$image" && ! -L "$image" ]]
hdiutil verify "$image"
volume=$(mktemp -d "${TMPDIR:-/tmp}/flow-image.XXXXXXXX")
hdiutil attach -nobrowse -readonly -mountpoint "$volume" "$image" >/dev/null
trap 'hdiutil detach "$volume" >/dev/null' EXIT
[[ "$(readlink "$volume/Applications")" == /Applications ]]
app="$volume/Flow.app"
[[ -d "$app" && ! -L "$app" ]]
info="$app/Contents/Info.plist"
res="$app/Contents/Resources"
codesign --verify --deep --strict "$app"
python3 -B Scripts/security/inventory.py image "$volume"
for key in CFBundleIdentifier CFBundleShortVersionString CFBundleVersion LSMinimumSystemVersion; do
    expected=$(plutil -extract "$key" raw Packaging/Info.plist)
    test "$(plutil -extract "$key" raw "$info")" = "$expected"
    printf '%s: %s\n' "$key" "$expected"
done
for f in "$app/Contents/MacOS/FlowMeter" "$app/Contents/Helpers/"{FlowVPNHost,FlowVPNService,sing-box,xray}; do
    [[ -x "$f" && ! -L "$f" && "$(lipo -archs "$f")" == "$arch" ]]
    codesign --verify --strict "$f"
done
for pair in PotokVPNCoreSHA256:sing-box PotokVPNHostSHA256:FlowVPNHost; do
    expected=$(plutil -extract "${pair%:*}" raw "$info")
    test "$expected" = "$(shasum -a 256 "$app/Contents/Helpers/${pair#*:}" | cut -d' ' -f1)"
done
for file in relay.py service.py; do cmp "Backend/$file" "$res/Backend/$file"; done
cmp Backend/native/Cargo.lock "$res/Backend/native/Cargo.lock"
test -s "$res/Backend/native/adapter.cdx.json"
test -s "$res/Backend/native/adapter-LICENSES.txt"
test -s "$res/FlowPolicy.cdx.json"
adapter="$res/Backend/runtime/lib/python3.12/site-packages/mitmproxy_rs/mitmproxy_rs.abi3.so"
test "$(lipo -archs "$adapter")" = "$arch"
codesign --verify --strict "$adapter"
pins=linux/engines/pins
cmp "$pins/sources.sh" "$res/VPNEngine/sources.sh"
for engine in sing-box xray; do
    test -s "$res/VPNEngine/$engine-Go-LICENSES.txt"
    test -s "$res/VPNEngine/$engine-Go.cdx.json"
done
for file in go.mod go.sum; do
    cmp "$pins/sing-box/$file" "$res/VPNEngine/$file"
    cmp "$pins/xray/$file" "$res/VPNEngine/Xray/$file"
done
for file in Scripts/sing-*.patch; do cmp "$file" "$res/VPNEngine/${file##*/}"; done
for file in ru.lproj/FlowHelp.md en.lproj/FlowHelp.md en.lproj/Localizable.strings; do
    cmp "Sources/FlowMeter/$file" "$res/FlowMeter_FlowMeter.bundle/Contents/Resources/$file"
done
if [[ "$mode" == --trusted-runtime ]]; then
    "$res/Backend/runtime/bin/python3" -I -B Scripts/qa/verify-mac-runtime.py "$app" "$arch"
fi
for notice in FlowPolicy-LICENSES.txt Flow-LICENSE.txt Backend/{mitmproxy-rs-LICENSE.txt,runtime/lib/python3.12/LICENSE.txt} VPNEngine/{LICENSE.txt,GPL-3.0.txt,Xray/LICENSE.txt,Yams-LICENSE.txt,libyaml-LICENSE.txt}; do
    test -s "$res/$notice"
done
if [[ -n "${FLOW_POLICY_ARCHIVE:-}" ]]; then
    cmp "${FLOW_POLICY_ARCHIVE%.a}.notices.txt" "$res/FlowPolicy-LICENSES.txt"
    cmp "${FLOW_POLICY_ARCHIVE%.a}.cdx.json" "$res/FlowPolicy.cdx.json"
    digest=$(shasum -a 256 "$FLOW_POLICY_ARCHIVE" | cut -d' ' -f1)
    test "$(head -n 1 "$res/FlowPolicy-LICENSES.txt")" = "Flow policy SHA-256: $digest"
fi
for symbol in flow_policy_preview_v1 flow_routes_validate_v1; do
    nm -gU "$app/Contents/MacOS/FlowMeter" | grep " T _$symbol$" >/dev/null
    if nm -gU "$app/Contents/Helpers/FlowVPNService" | grep " T _$symbol$" >/dev/null; then
        echo "Unexpected routing library in the privileged service." >&2
        exit 1
    fi
done
shasum -a 256 "$image"
printf 'PASS: %s image, metadata, signature, helpers, backend and policy (%s)\n' "$arch" "$mode"
