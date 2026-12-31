#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app_dir="${1:?Pass the destination .app bundle}"
deployment_target=$(plutil -extract LSMinimumSystemVersion raw Packaging/Info.plist)
pins="$PWD/linux/engines/pins"
# shellcheck source=linux/engines/pins/sources.sh
source "$pins/sources.sh"
version=$FLOW_SING_VERSION
revision=$FLOW_SING_COMMIT
xray_version=$FLOW_XRAY_VERSION
target_arch="${FLOW_TARGET_ARCH:-$(uname -m)}"
case "$target_arch" in
    arm64) go_arch=arm64 ;;
    x86_64) go_arch=amd64 ;;
    *) echo "Unsupported macOS architecture" >&2; exit 1 ;;
esac
if ! command -v go >/dev/null; then
    echo "Go is required to build the bundled sing-box engine." >&2
    exit 1
fi
export GOTOOLCHAIN="$FLOW_GO_VERSION" GOWORK=off
[[ "$(go env GOVERSION)" == "$FLOW_GO_VERSION" ]]
cache="${FLOW_ENGINE_CACHE:-"$PWD/.build/vpn-engine-check"}"
[[ "$cache" == /* ]]
archive="$cache/sing-box-v$version-source.tar.gz"
xray_archive="$cache/Xray-v$xray_version-source.tar.gz"
gpl="$PWD/.build/vpn-engine-check/GPL-3.0.txt"
flow_scripts="$PWD/Scripts"
patch_file="$flow_scripts/sing-box-darwin-owner.patch"
uplink_patch="$flow_scripts/sing-tun-darwin-uplink.patch"
guard_patch="$flow_scripts/sing-tun-flow-tun-guard.patch"
helpers="$app_dir/Contents/Helpers"
docs="$app_dir/Contents/Resources/VPNEngine"
mkdir -p "$cache" "$helpers" "$docs" "$(dirname "$gpl")"
fetch() {
    local url="$1" target="$2" expected="$3" temp
    if ! [ -f "$target" ]; then
        temp="$(mktemp "$cache/download.XXXXXX")"
        curl --disable --fail --location --proto '=https' --proto-redir '=https' --silent --show-error --retry 2 "$url" -o "$temp"
        if [ "$(shasum -a 256 "$temp" | cut -d' ' -f1)" != "$expected" ]; then
            echo "Downloaded file checksum mismatch" >&2; exit 1
        fi
        mv "$temp" "$target"
    fi
    if [ "$(shasum -a 256 "$target" | cut -d' ' -f1)" != "$expected" ]; then
        echo "Cached file checksum mismatch: $target" >&2; exit 1
    fi
}
fetch "https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v$version" "$archive" "$FLOW_SING_SHA"
fetch "https://www.gnu.org/licenses/gpl-3.0.txt" "$gpl" 3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986
fetch "https://codeload.github.com/XTLS/Xray-core/tar.gz/refs/tags/v$xray_version" "$xray_archive" "$FLOW_XRAY_SHA"

work="$(mktemp -d "$cache/source.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
source_dir="$work/sing-box"
xray_dir="$work/xray"
mkdir "$source_dir" "$xray_dir"
tar -xf "$archive" --strip-components 1 -C "$source_dir"
tar -xf "$xray_archive" --strip-components 1 -C "$xray_dir"
flow_pin_modules "$pins/sing-box" "$source_dir"
flow_pin_modules "$pins/xray" "$xray_dir"
(
    cd "$source_dir"
    patch -f -F0 -sp1 < "$patch_file"
    for edit in observation group tun-guard fail-closed fakeip onlink; do
        patch -f -F0 -sp1 < "$flow_scripts/sing-box-flow-$edit.patch"
    done
    cp "$flow_scripts/flowobserver/observation.go" route/flow_observation.go
    cp "$flow_scripts/flowobserver/observation_test.go" route/flow_observation_test.go
    mkdir -p protocol/flowgroup common/flowtun common/flowonlink
    cp "$flow_scripts"/flowgroup/*.go protocol/flowgroup/
    cp "$flow_scripts"/flowtun/*.go common/flowtun/
    cp "$flow_scripts"/flowonlink/*.go common/flowonlink/
    cp "$flow_scripts"/flowonlinkdial/*.go common/dialer/
    export CGO_ENABLED=1 GOAMD64=v1
    export MACOSX_DEPLOYMENT_TARGET="$deployment_target"
    export CGO_CFLAGS="-O2 -g -mmacosx-version-min=$deployment_target"
    export CGO_LDFLAGS="-O2 -g -mmacosx-version-min=$deployment_target"
    # Work on a private copy of the exact sing-tun module in sing-box's go.sum.
    go mod download -json github.com/sagernet/sing-tun > tun-module.json
    tun_version=$(plutil -extract Version raw -o - tun-module.json)
    tun_zip=$(plutil -extract Zip raw -o - tun-module.json)
    unzip -q "$tun_zip" -d modules
    mv "modules/github.com/sagernet/sing-tun@$tun_version" flow-sing-tun
    cmp go.sum "$pins/sing-box/go.sum"
    patch -f -F0 -sd flow-sing-tun -p1 < "$uplink_patch"
    patch -f -F0 -sd flow-sing-tun -p1 < "$guard_patch"
    go mod edit -replace github.com/sagernet/sing-tun=./flow-sing-tun
    # Execute unit tests on the build host. A cross-built engine is checked
    # separately on its target; do not invoke a translator during packaging.
    GOARCH="$(go env GOHOSTARCH)" go test -p "${FLOW_JOBS:-4}" -mod=readonly -trimpath -buildvcs=false \
        -tags "$FLOW_DARWIN_TAGS" -run '^Test(Flow|Potok)' github.com/sagernet/sing-tun ./common/process \
        ./common/flowtun ./common/flowonlink ./common/dialer ./protocol/direct ./route ./route/rule ./protocol/flowgroup
    export GOARCH="$go_arch" GOOS=darwin
    export CGO_CFLAGS="$CGO_CFLAGS -arch $target_arch"
    export CGO_LDFLAGS="$CGO_LDFLAGS -arch $target_arch"
    go build -p "${FLOW_JOBS:-4}" -mod=readonly -trimpath -buildvcs=false -tags "$FLOW_DARWIN_TAGS" \
        -ldflags "-X 'github.com/sagernet/sing-box/constant.Version=$version' -s -w" \
        -o "$source_dir/sing-box" ./cmd/sing-box
    go mod verify
    cmp go.sum "$pins/sing-box/go.sum"
)
flow_build_xray "$xray_dir" "$source_dir/xray" "$go_arch" darwin
cmp "$xray_dir/go.sum" "$pins/xray/go.sum"
install -m 755 "$source_dir/sing-box" "$helpers/sing-box.new"
mv "$helpers/sing-box.new" "$helpers/sing-box"
install -m 644 "$source_dir/LICENSE" "$docs/LICENSE.txt"
install -m 644 "$gpl" "$docs/GPL-3.0.txt"
install -m 644 "$pins/sources.sh" "$pins/sing-box/go.mod" "$pins/sing-box/go.sum" "$docs/"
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
    "sing-tun: $(plutil -extract Version raw -o - "$source_dir/tun-module.json")" \
    "Built from source with $FLOW_GO_VERSION; archive SHA-256: $FLOW_SING_SHA. Module versions: go.mod and go.sum." \
    "Local source changes: sing-box-darwin-owner.patch, sing-tun-darwin-uplink.patch, sing-box-flow-observation.patch with flowobserver sources in route/, sing-box-flow-group.patch with protocol/flowgroup/, sing-box-flow-tun-guard.patch with common/flowtun/, sing-tun-flow-tun-guard.patch, sing-box-flow-fail-closed.patch, sing-box-flow-fakeip.patch, sing-box-flow-onlink.patch with flowonlink/ in common/flowonlink/ and flowonlinkdial/ in common/dialer/" > "$docs/Source.txt"
install -m 755 "$source_dir/xray" "$helpers/xray.new"
mv "$helpers/xray.new" "$helpers/xray"
mkdir -p "$docs/Xray"
install -m 644 "$xray_dir/LICENSE" "$docs/Xray/LICENSE.txt"
install -m 644 "$pins/xray/go.mod" "$pins/xray/go.sum" "$docs/Xray/"
printf '%s\n' "Xray-core $xray_version" "Source: https://github.com/XTLS/Xray-core/tree/$FLOW_XRAY_COMMIT" \
    "Built from source with $FLOW_GO_VERSION; archive SHA-256: $FLOW_XRAY_SHA. Module versions: go.mod and go.sum." > "$docs/Xray/Source.txt"
(cd "$helpers" && go version -m sing-box xray) > "$docs/modules.txt"
python3 -B "$pins/notices.py" "$helpers" "$docs" darwin "$go_arch"
xcrun clang -arch "$target_arch" -Os -Wall -Wextra -Werror "-mmacosx-version-min=$deployment_target" Scripts/vpn-engine-host.c -framework SystemConfiguration -framework CoreFoundation -o "$helpers/FlowVPNHost.new"
mv "$helpers/FlowVPNHost.new" "$helpers/FlowVPNHost"
