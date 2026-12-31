#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

export FLOW_TARGET_ARCH="${FLOW_TARGET_ARCH:-$(uname -m)}"
case "$FLOW_TARGET_ARCH" in
    arm64|x86_64) ;;
    *) echo "FLOW_TARGET_ARCH must be arm64 or x86_64." >&2; exit 1 ;;
esac
if [[ "$FLOW_TARGET_ARCH" != "$(uname -m)" && -z "${FLOW_APP_OUTPUT:-}" ]]; then
    echo "Use a separate FLOW_APP_OUTPUT for a cross build." >&2
    exit 1
fi
app="${FLOW_APP_OUTPUT:-$PWD/build/Flow.app}"
if [[ "$app" != /*.app || -e "$app" || -L "$app" ]]; then
    echo "Use a fresh absolute FLOW_APP_OUTPUT ending in .app. Existing bundles are never reused." >&2
    exit 1
fi
if [[ -z "${FLOW_POLICY_ARCHIVE:-}" ]]; then
    FLOW_POLICY_ARCHIVE="$(bash Scripts/build-policy.sh "$FLOW_TARGET_ARCH")"
fi
[[ "$FLOW_POLICY_ARCHIVE" == /*.a && -f "$FLOW_POLICY_ARCHIVE" ]]
export FLOW_POLICY_ARCHIVE
lipo "$FLOW_POLICY_ARCHIVE" -verify_arch "$FLOW_TARGET_ARCH"
policy_notices="${FLOW_POLICY_ARCHIVE%.a}.notices.txt"
policy_digest=$(shasum -a 256 "$FLOW_POLICY_ARCHIVE" | cut -d' ' -f1)
[[ "$(head -n 1 "$policy_notices")" == "Flow policy SHA-256: $policy_digest" ]]
# Make SwiftPM invalidate the link step when an archive changes in place.
export FLOW_POLICY_DIGEST="$policy_digest"
xcrun swift build --force-resolved-versions -c release --arch "$FLOW_TARGET_ARCH" \
    -Xswiftc -DFLOW_PACKAGED_APP -Xlinker -dead_strip \
    -Xcc "-ffile-prefix-map=$PWD=/src" \
    -Xswiftc -file-prefix-map -Xswiftc "$PWD=/src"
bin_dir="$(xcrun swift build -c release --arch "$FLOW_TARGET_ARCH" --show-bin-path)"
identity="${FLOW_SIGNING_IDENTITY:--}"
signing=(--force --sign "$identity")
if [ "$identity" = "-" ]; then
    signing+=(--timestamp=none)
else
    signing+=(--options runtime --timestamp)
fi
mkdir -p "$(dirname "$app")"
mkdir -m 755 "$app"
iconset=$(mktemp -d "$PWD/.build/icon.XXXXXXXX")/Flow.iconset
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Library/LaunchDaemons" "$iconset"
xcrun swift Scripts/draw-icon.swift "$iconset"
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Flow.icns"
install -m 755 "$bin_dir/FlowMeter" "$app/Contents/MacOS/FlowMeter"
# SwiftPM's release executables can retain Mach-O debug map entries with the
# developer's absolute checkout and temporary paths. Strip the distribution
# copies before signing; retain the complete link products for debugging.
strip -S "$app/Contents/MacOS/FlowMeter"
nm -gU "$app/Contents/MacOS/FlowMeter" | grep ' T _flow_policy_preview_v1$' >/dev/null
nm -gU "$app/Contents/MacOS/FlowMeter" | grep ' T _flow_routes_validate_v1$' >/dev/null
install -m 644 "$policy_notices" "$app/Contents/Resources/FlowPolicy-LICENSES.txt"
install -m 644 "${FLOW_POLICY_ARCHIVE%.a}.cdx.json" "$app/Contents/Resources/FlowPolicy.cdx.json"
install -m 644 Packaging/Info.plist "$app/Contents/Info.plist"
install -m 644 LICENSE "$app/Contents/Resources/Flow-LICENSE.txt"
for language in ru en; do
    mkdir -p "$app/Contents/Resources/$language.lproj"
    install -m 644 "Packaging/$language.lproj/InfoPlist.strings" "$app/Contents/Resources/$language.lproj/"
done
source_bundle="$bin_dir/FlowMeter_FlowMeter.bundle"
resources="$app/Contents/Resources/FlowMeter_FlowMeter.bundle"
# SwiftPM can emit a flat bundle. Ship the same macOS layout with both builders.
if [[ -d "$source_bundle/Contents" ]]; then
    /usr/bin/ditto "$source_bundle" "$resources"
else
    mkdir -p "$resources/Contents/Resources"
    install -m 644 "$source_bundle/Info.plist" "$resources/Contents/Info.plist"
    for language in ru en; do
        /usr/bin/ditto "$source_bundle/$language.lproj" "$resources/Contents/Resources/$language.lproj"
    done
fi
for file in ru.lproj/FlowHelp.md en.lproj/FlowHelp.md en.lproj/Localizable.strings; do
    cmp "Sources/FlowMeter/$file" "$resources/Contents/Resources/$file"
done
install -m 644 Packaging/offline.sb Packaging/OfflineCompatibility.json "$app/Contents/Resources/"
Backend/prepare-runtime.sh "$app/Contents/Resources/Backend"
if [ "$identity" != "-" ]; then
    runtime="$app/Contents/Resources/Backend/runtime"
    # Sign the embedded interpreter and its loadable libraries inside-out.
    # The separately signed Redirector distribution stays in its original archive.
    while IFS= read -r -d '' library; do
        codesign "${signing[@]}" "$library"
    done < <(find "$runtime/lib" -type f \( -name '*.dylib' -o -name '*.so' \) -print0)
    codesign "${signing[@]}" "$runtime/bin/python3"
    if [[ "$FLOW_TARGET_ARCH" == "$(uname -m)" ]]; then
        "$runtime/bin/python3" -I -B -c 'import asyncio, sqlite3, mitmproxy_rs.local, mitmproxy_macos'
    fi
fi
Scripts/prepare-vpn-engine.sh "$app"
install -m 644 .build/checkouts/Yams/LICENSE "$app/Contents/Resources/VPNEngine/Yams-LICENSE.txt"
install -m 644 Packaging/libyaml-LICENSE.txt "$app/Contents/Resources/VPNEngine/libyaml-LICENSE.txt"
install -m 755 "$bin_dir/FlowVPNService" "$app/Contents/Helpers/FlowVPNService"
strip -S "$app/Contents/Helpers/FlowVPNService"
minimum=$(plutil -extract LSMinimumSystemVersion raw "$app/Contents/Info.plist")
for executable in "$app/Contents/MacOS/FlowMeter" "$app/Contents/Helpers/"{FlowVPNHost,FlowVPNService,sing-box,xray} \
    "$app/Contents/Resources/Backend/runtime/bin/python3"; do
    lipo "$executable" -verify_arch "$FLOW_TARGET_ARCH"
done
for executable in "$app/Contents/MacOS/FlowMeter" "$app/Contents/Helpers/"{FlowVPNHost,FlowVPNService,sing-box}; do
    built_minimum=$(xcrun vtool -show-build "$executable" | awk '/minos/ {print $2}')
    if [[ "$built_minimum" != "$minimum" ]]; then
        echo "$(basename "$executable"): expected macOS $minimum deployment target, got $built_minimum" >&2
        exit 1
    fi
done
install -m 644 Packaging/io.github.therealacaii.Flow.VPNService.plist "$app/Contents/Library/LaunchDaemons/"
for entry in VPNHost:FlowVPNHost VPNCore:sing-box VPNXray:xray VPNService:FlowVPNService; do
    identifier=${entry%%:*}
    binary=${entry#*:}
    codesign "${signing[@]}" --identifier "io.github.therealacaii.Flow.$identifier" "$app/Contents/Helpers/$binary"
done
for entry in PotokVPNHostSHA256:FlowVPNHost PotokVPNCoreSHA256:sing-box; do
    key=${entry%%:*}
    binary=${entry#*:}
    digest="$(shasum -a 256 "$app/Contents/Helpers/$binary" | cut -d ' ' -f 1)"
    /usr/libexec/PlistBuddy -c "Add :$key string $digest" "$app/Contents/Info.plist"
done
codesign "${signing[@]}" "$app"
codesign --verify --deep --strict "$app"
if [ "$identity" != "-" ]; then
    codesign --verify --strict -R='anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists' "$app"
fi
printf 'Готово: %s\n' "$app"
