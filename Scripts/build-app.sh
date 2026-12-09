#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

xcrun swift build -c release
bin_dir="$(xcrun swift build -c release --show-bin-path)"
app="${FLOW_APP_OUTPUT:-$PWD/build/Flow.app}"
if [[ -e "$app/Contents/Library/LaunchDaemons/local.potok.FlowMeter.VPNService.plist" ]]; then
    echo "Old Flow helper in $app. Set FLOW_APP_OUTPUT to a fresh bundle path." >&2
    exit 1
fi
identity="${FLOW_SIGNING_IDENTITY:--}"
signing=(--force --sign "$identity")
if [ "$identity" = "-" ]; then
    signing+=(--timestamp=none)
else
    signing+=(--options runtime --timestamp)
fi
iconset="$PWD/.build/Flow.iconset"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$app/Contents/Library/LaunchDaemons" "$iconset"
xcrun swift Scripts/draw-icon.swift "$iconset"
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Flow.icns"
install -m 755 "$bin_dir/FlowMeter" "$app/Contents/MacOS/FlowMeter"
install -m 644 Packaging/Info.plist "$app/Contents/Info.plist"
install -m 644 LICENSE "$app/Contents/Resources/Flow-LICENSE.txt"
for language in ru en; do
    mkdir -p "$app/Contents/Resources/$language.lproj"
    install -m 644 "Packaging/$language.lproj/InfoPlist.strings" "$app/Contents/Resources/$language.lproj/"
done
/usr/bin/ditto "$bin_dir/FlowMeter_FlowMeter.bundle" "$app/Contents/Resources/FlowMeter_FlowMeter.bundle"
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
    "$runtime/bin/python3" -I -B -c 'import asyncio, sqlite3, mitmproxy_rs.local, mitmproxy_macos'
fi
Scripts/prepare-vpn-engine.sh "$app"
install -m 644 .build/checkouts/Yams/LICENSE "$app/Contents/Resources/VPNEngine/Yams-LICENSE.txt"
install -m 644 Packaging/libyaml-LICENSE.txt "$app/Contents/Resources/VPNEngine/libyaml-LICENSE.txt"
install -m 755 "$bin_dir/FlowVPNService" "$app/Contents/Helpers/FlowVPNService"
minimum=$(plutil -extract LSMinimumSystemVersion raw "$app/Contents/Info.plist")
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
