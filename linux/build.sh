#!/bin/bash
# Debian 12 builder. The CLI, UI, daemon, helper and both engines must agree
# on the architecture. A release must subsequently pass native integration.
set -euo pipefail
cd "$(dirname "$0")/.."
source crates/release-env.sh
case "$(uname -m)" in
    x86_64) native=amd64 ;;
    aarch64) native=arm64 ;;
    *) echo "Unsupported build host" >&2; exit 2 ;;
esac
arch=${1:-$native}
case "$arch" in
    amd64) triple=x86_64-unknown-linux-gnu; abi=x86_64-linux-gnu ;;
    arm64) triple=aarch64-unknown-linux-gnu; abi=aarch64-linux-gnu ;;
    *) echo "Expected amd64 or arm64" >&2; exit 2 ;;
esac
out=${2:-"$PWD/build/linux"}
mkdir -p "$out" "$out/staging/$arch"
out=$(cd "$out" && pwd)
stage="$out/staging/$arch"
target=${CARGO_TARGET_DIR:-"$PWD/target"}
flags=()
if [[ "$native" != "$arch" ]]; then
    flags+=(--target "$triple")
    target="$target/$triple"
    export CC="$abi-gcc" STRIP="$abi-strip" PKG_CONFIG_ALLOW_CROSS=1
    export PKG_CONFIG_LIBDIR="${FLOW_CROSS_PC:-/usr/lib/$abi/pkgconfig:/usr/share/pkgconfig}"
    export "CARGO_TARGET_$(tr 'a-z-' 'A-Z_' <<< "$triple")_LINKER=$CC"
fi
export CARGO_BUILD_JOBS=${FLOW_JOBS:-2}
export FLOW_PACKAGE_VERSION
FLOW_PACKAGE_VERSION=$(python3 -B -c 'from Packaging.linux.notices import PACKAGE_VERSION; print(PACKAGE_VERSION)')
cargo build --locked --release --workspace "${flags[@]}"
install -m 755 "$target/release/"{flow,flowctl,flowd} "$stage/"
# Do not share intermediate C objects between the native and cross builds.
mkdir -p "$out/netd/$arch"
cp -a linux/flow-netd/. "$out/netd/$arch/"
make -B -C "$out/netd/$arch" CC="${CC:-cc}" \
    CFLAGS="-O2 -Wall -Wextra -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE" \
    LDFLAGS="-pie -Wl,-z,now,-z,relro" flow-netd tests/netd tests/client
install -m 755 "$out/netd/$arch/flow-netd" "$stage/"
"${STRIP:-strip}" "$stage/flow-netd"
if [[ -n "${FLOW_PREBUILT_ENGINES:-}" ]]; then
    engines="$FLOW_PREBUILT_ENGINES/$arch"
    (cd "$engines" && sha256sum --check engines.sha256)
    cp -a "$engines/"{sing-box,xray,engines.sha256,notices} "$stage/"
else
    FLOW_TEST_UPLINK="$out/netd/$arch/uplink" bash linux/engines/build.sh "$stage" "$arch"
fi
install -m 644 /usr/share/common-licenses/GPL-3 "$stage/notices/GPL-3.0.txt"
python3 -B Packaging/linux/notices.py "$triple" "$stage"
bash Packaging/linux/package.sh "$arch" "$stage" "$out/packages"
