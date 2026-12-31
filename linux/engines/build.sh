#!/bin/bash
# Build the same pinned upstream source as the macOS wrapper, with Linux patches.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?Destination directory}
arch=${2:?Go architecture (arm64 or amd64)}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cache=${FLOW_ENGINE_CACHE:-"$out/../cache"}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
# shellcheck source=linux/engines/pins/sources.sh
source "$here/pins/sources.sh"
version=$FLOW_SING_VERSION
xray=$FLOW_XRAY_VERSION
export GOWORK=off GOTOOLCHAIN="$FLOW_GO_VERSION"
[[ "$(go env GOVERSION)" == "$FLOW_GO_VERSION" ]]
case "$arch" in
    arm64|amd64) ;;
    *) exit 2 ;;
esac
fetch() {
    local file=$1 url=$2 hash=$3
    if [[ ! -f "$file" ]]; then
        curl --disable --fail --location --proto '=https' --proto-redir '=https' --retry 3 --silent --show-error "$url" -o "$file.part"
        printf '%s  %s\n' "$hash" "$file.part" | sha256sum --check --status
        mv "$file.part" "$file"
    fi
    printf '%s  %s\n' "$hash" "$file" | sha256sum --check --status
}
archive="$cache/sing-box-v$version-source.tar.gz"
fetch "$archive" "https://codeload.github.com/SagerNet/sing-box/tar.gz/refs/tags/v$version" \
    "$FLOW_SING_SHA"
xarchive="$cache/Xray-v$xray-source.tar.gz"
fetch "$xarchive" "https://codeload.github.com/XTLS/Xray-core/tar.gz/refs/tags/v$xray" "$FLOW_XRAY_SHA"
src=$(mktemp -d "$cache/source.XXXXXXXX")
xsrc=$(mktemp -d "$cache/xray.XXXXXXXX")
tar -xzf "$archive" -C "$src" --strip-components=1
tar -xzf "$xarchive" -C "$xsrc" --strip-components=1
flow_pin_modules "$here/pins/sing-box" "$src"
flow_pin_modules "$here/pins/xray" "$xsrc"
cd "$src"
patch -f -F0 -p1 < "$here/sing-box-inherited-tun.patch"
patch -f -F0 -p1 < "$here/sing-box-managed-tun.patch"
install -m 644 "$here/flow_linux.go" protocol/tun/
mkdir -p common/flowgate
install -m 644 "$here/gate_linux.go" common/flowgate/gate_linux.go
install -m 644 "$here/gate_linux_test.go" common/flowgate/
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOAMD64=v1
if [[ "$arch" == "$(go env GOHOSTARCH)" && "$(go env GOHOSTOS)" == linux ]]; then
    go test -p "${FLOW_JOBS:-2}" -mod=readonly -trimpath -buildvcs=false -timeout=40s ./common/flowgate
fi
go build -p "${FLOW_JOBS:-2}" -trimpath -mod=readonly -buildvcs=false \
    -tags "$FLOW_SING_TAGS" \
    -ldflags "-X github.com/sagernet/sing-box/constant.Version=$version -s -w" \
    -o "$out/sing-box" ./cmd/sing-box
if [[ -n "${FLOW_TEST_UPLINK:-}" ]]; then
    go build -mod=readonly -trimpath -buildvcs=false -o "$FLOW_TEST_UPLINK" "$here/../integration/uplink.go"
fi
go mod verify
flow_build_xray "$xsrc" "$out/xray" "$arch" linux
mkdir -p "$out/notices"
install -m 644 "$xsrc/LICENSE" "$out/notices/Xray-LICENSE"
install -m 644 "$here/pins/sources.sh" "$out/notices/"
for engine in xray sing-box; do
    for file in go.mod go.sum; do
        install -m 644 "$here/pins/$engine/$file" "$out/notices/$engine.$file"
    done
done
install -m 644 LICENSE "$out/notices/sing-box-LICENSE"
install -m 644 "$here"/{build.sh,flow_linux.go,gate_linux.go,gate_linux_test.go,sing-box-inherited-tun.patch,sing-box-managed-tun.patch} "$out/notices/"
(cd "$out" && go version -m sing-box xray > notices/modules.txt)
python3 -B "$here/pins/notices.py" "$out" "$out/notices" linux "$arch"
printf 'sing-box %s https://github.com/SagerNet/sing-box/tree/%s\nXray-core %s https://github.com/XTLS/Xray-core/tree/%s\n' \
    "$version" "$FLOW_SING_COMMIT" "$xray" "$FLOW_XRAY_COMMIT" > "$out/notices/Sources"
(cd "$out" && sha256sum sing-box xray > engines.sha256)
