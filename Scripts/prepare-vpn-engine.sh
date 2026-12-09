#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app_dir="${1:?Pass the destination .app bundle}"
deployment_target=$(plutil -extract LSMinimumSystemVersion raw Packaging/Info.plist)
version=1.14.4
revision=c005f35300ce76427dc285481ec5695f5b179cd2
toolchain=go1.26.10
xray_version=26.11.9
case "$(uname -m)" in
    arm64)
        xray_asset=Xray-macos-arm64-v8a.zip
        xray_digest=233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26
        ;;
    x86_64)
        xray_asset=Xray-macos-64.zip
        xray_digest=488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0
        ;;
    *) echo "Unsupported macOS architecture" >&2; exit 1 ;;
esac
if ! command -v go >/dev/null; then
    echo "Go is required to build the bundled sing-box engine." >&2
    exit 1
fi
cache="$PWD/.build/vpn-engine-check"
archive="$cache/sing-box-v$version-source.tar.gz"
flow_scripts="$PWD/Scripts"
patch_file="$flow_scripts/sing-box-darwin-owner.patch"
uplink_patch="$flow_scripts/sing-tun-darwin-uplink.patch"
guard_patch="$flow_scripts/sing-tun-flow-tun-guard.patch"
helpers="$app_dir/Contents/Helpers"
docs="$app_dir/Contents/Resources/VPNEngine"
xray_cache="$PWD/.build/xray"
xray_archive="$xray_cache/$xray_asset"
mkdir -p "$cache" "$helpers" "$docs" "$xray_cache"
fetch() {
    local url="$1" target="$2" expected="$3" temp
    if ! [ -f "$target" ]; then
        temp="$(mktemp "$cache/download.XXXXXX")"
        curl --fail --location --silent --show-error --retry 2 "$url" -o "$temp"
        if [ "$(shasum -a 256 "$temp" | cut -d' ' -f1)" != "$expected" ]; then
            echo "Downloaded file checksum mismatch" >&2; exit 1
        fi
        mv "$temp" "$target"
    fi
    if [ "$(shasum -a 256 "$target" | cut -d' ' -f1)" != "$expected" ]; then
        echo "Cached file checksum mismatch: $target" >&2; exit 1
    fi
}
fetch "https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v$version" "$archive" 0958ccd23b1ea9a141d715d15478b1e040fd04bcca19d8ff5529636b1b753e18
fetch "https://www.gnu.org/licenses/gpl-3.0.txt" "$cache/GPL-3.0.txt" 3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
fetch "https://github.com/XTLS/Xray-core/releases/download/v$xray_version/$xray_asset" "$xray_archive" "$xray_digest"

source_dir="$(mktemp -d "$cache/source.XXXXXX")"
trap 'rm -rf -- "$source_dir"' EXIT
tar -xf "$archive" --strip-components 1 -C "$source_dir"
(
    cd "$source_dir"
    patch -sp1 < "$patch_file"
    patch -sp1 < "$flow_scripts/sing-box-flow-observation.patch"
    patch -sp1 < "$flow_scripts/sing-box-flow-group.patch"
    patch -sp1 < "$flow_scripts/sing-box-flow-tun-guard.patch"
    patch -sp1 < "$flow_scripts/sing-box-flow-fail-closed.patch"
    patch -sp1 < "$flow_scripts/sing-box-flow-fakeip.patch"
    patch -sp1 < "$flow_scripts/sing-box-flow-onlink.patch"
    cp "$flow_scripts/flowobserver/observation.go" route/flow_observation.go
    cp "$flow_scripts/flowobserver/observation_test.go" route/flow_observation_test.go
    mkdir -p protocol/flowgroup common/flowtun common/flowonlink
    cp "$flow_scripts"/flowgroup/*.go protocol/flowgroup/
    cp "$flow_scripts"/flowtun/*.go common/flowtun/
    cp "$flow_scripts"/flowonlink/*.go common/flowonlink/
    cp "$flow_scripts"/flowonlinkdial/*.go common/dialer/
    export GOTOOLCHAIN="$toolchain" GOWORK=off CGO_ENABLED=1
    export MACOSX_DEPLOYMENT_TARGET="$deployment_target"
    export CGO_CFLAGS="-O2 -g -mmacosx-version-min=$deployment_target"
    export CGO_LDFLAGS="-O2 -g -mmacosx-version-min=$deployment_target"
    # Work on a private copy of the exact sing-tun module in sing-box's go.sum.
    go mod download -json github.com/sagernet/sing-tun > tun-module.json
    tun_version=$(plutil -extract Version raw -o - tun-module.json)
    tun_zip=$(plutil -extract Zip raw -o - tun-module.json)
    unzip -q "$tun_zip" -d modules
    mv "modules/github.com/sagernet/sing-tun@$tun_version" flow-sing-tun
    patch -sd flow-sing-tun -p1 < "$uplink_patch"
    patch -sd flow-sing-tun -p1 < "$guard_patch"
    go mod edit -replace github.com/sagernet/sing-tun=./flow-sing-tun
    go test -mod=readonly -run '^Test(Flow|Potok)' github.com/sagernet/sing-tun ./common/process ./common/flowtun ./common/flowonlink ./common/dialer ./protocol/direct ./route ./route/rule ./protocol/flowgroup
    go build -mod=readonly -trimpath -tags "$(cat release/DEFAULT_BUILD_TAGS_OTHERS)" \
        -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=$version' -s -w" \
        -o "$source_dir/sing-box" ./cmd/sing-box
)
install -m 755 "$source_dir/sing-box" "$helpers/sing-box.new"
mv "$helpers/sing-box.new" "$helpers/sing-box"
install -m 644 "$source_dir/LICENSE" "$docs/LICENSE.txt"
install -m 644 "$cache/GPL-3.0.txt" "$docs/GPL-3.0.txt"
install -m 644 "$patch_file" "$docs/sing-box-darwin-owner.patch"
install -m 644 "$uplink_patch" "$docs/sing-tun-darwin-uplink.patch"
install -m 644 "$guard_patch" "$docs/sing-tun-flow-tun-guard.patch"
install -m 644 "$flow_scripts"/sing-box-flow-{observation,group,tun-guard,fail-closed,fakeip,onlink}.patch "$docs"
mkdir -p "$docs/flowobserver" "$docs/flowgroup" "$docs/flowtun" "$docs/flowonlink" "$docs/flowonlinkdial"
install -m 644 "$flow_scripts"/flowobserver/*.go "$docs/flowobserver"
install -m 644 "$flow_scripts"/flowgroup/*.go "$docs/flowgroup"
install -m 644 "$flow_scripts"/flowtun/*.go "$docs/flowtun"
install -m 644 "$flow_scripts"/flowonlink/*.go "$docs/flowonlink"
install -m 644 "$flow_scripts"/flowonlinkdial/*.go "$docs/flowonlinkdial"
printf '%s\n' "sing-box $version" "Source: https://github.com/SagerNet/sing-box/tree/$revision" \
    "sing-tun: $(plutil -extract Version raw -o - "$source_dir/tun-module.json") (from upstream go.mod)" \
    "Local source changes: sing-box-darwin-owner.patch, sing-tun-darwin-uplink.patch, sing-box-flow-observation.patch with flowobserver sources in route/, sing-box-flow-group.patch with protocol/flowgroup/, sing-box-flow-tun-guard.patch with common/flowtun/, sing-tun-flow-tun-guard.patch, sing-box-flow-fail-closed.patch, sing-box-flow-fakeip.patch, sing-box-flow-onlink.patch with flowonlink/ in common/flowonlink/ and flowonlinkdial/ in common/dialer/" > "$docs/Source.txt"
unzip -p "$xray_archive" xray > "$source_dir/xray"
install -m 755 "$source_dir/xray" "$helpers/xray.new"
mv "$helpers/xray.new" "$helpers/xray"
mkdir -p "$docs/Xray"
unzip -p "$xray_archive" LICENSE > "$docs/Xray/LICENSE.txt"
printf '%s\n' "Xray-core $xray_version" "Source: https://github.com/XTLS/Xray-core/tree/v$xray_version" > "$docs/Xray/Source.txt"
xcrun clang -Os -Wall -Wextra -Werror "-mmacosx-version-min=$deployment_target" Scripts/vpn-engine-host.c -framework SystemConfiguration -framework CoreFoundation -o "$helpers/FlowVPNHost.new"
mv "$helpers/FlowVPNHost.new" "$helpers/FlowVPNHost"
