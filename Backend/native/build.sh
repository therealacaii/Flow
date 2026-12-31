#!/bin/bash
# Build the local capture subset. Never launch, install or re-sign the provider.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=${1:?Private build directory}
python_dir=${2:?Destination site-packages}
notices=${3:?Destination for notices}
case "${FLOW_TARGET_ARCH:-$(uname -m)}" in
    arm64) cpu=arm64; target=aarch64-apple-darwin ;;
    x86_64) cpu=x86_64; target=x86_64-apple-darwin ;;
    *) exit 2 ;;
esac
[[ "$work" == /* && "$python_dir" == /* && "$notices" == /* ]]
cache=${FLOW_CAPTURE_CACHE:-"$PWD/.build/flow-control-runtime"}
mkdir -p "$cache"
cache=$(cd "$cache" && pwd)
archive="$cache/mitmproxy_rs-0.12.16.tar.gz"
revision=029c0b30bcd4d27875eeaa6c08f54dc1c919fc01
digest=1e81912de9ca6e9017b5779680b9dbfdd596fc91b691f6bedb0b9e3039f5ee63
if [[ ! -f "$archive" ]]; then
    curl --disable -fsSL --proto '=https' --proto-redir '=https' --max-filesize 10485760 --retry 2 \
        "https://codeload.github.com/mitmproxy/mitmproxy_rs/tar.gz/$revision" -o "$work/source.tar.gz"
    echo "$digest  $work/source.tar.gz" | shasum -a 256 -c -
    mv -n "$work/source.tar.gz" "$archive"
fi
[[ ! -L "$archive" ]]
python3 -B Backend/native/prepare.py "$archive" "$work/source"
tools=$PWD/Scripts
prefixes=$PWD/crates/release-env.sh
dest="$python_dir/mitmproxy_rs"
mkdir -p "$dest" "$notices"
export MACOSX_DEPLOYMENT_TARGET=15.0 PYO3_NO_PYTHON=1 PYO3_CROSS_PYTHON_VERSION=3.12
export CARGO_TARGET_DIR="$cache/target" CARGO_INCREMENTAL=0
SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
export SDKROOT
cd "$work/source"
# shellcheck source=crates/release-env.sh
source "$prefixes"
if [[ "$cpu" == "$(uname -m)" || "${FLOW_CROSS_TESTS:-0}" == 1 ]]; then
    cargo test -j 3 --locked --target "$target" -p mitmproxy --lib
fi
cargo rustc -j 3 --locked --target "$target" --release -p flow-local-redirector --lib -- \
    -C link-arg=-Wl,-undefined,dynamic_lookup,-x,-fixup_chains
module="$dest/mitmproxy_rs.abi3.so"
install -m 755 "$CARGO_TARGET_DIR/$target/release/libmitmproxy_rs.dylib" "$module"
install -m 644 bridge/__init__.py "$dest/"
install_name_tool -id '@rpath/mitmproxy_rs.abi3.so' "$module"
xcrun strip -S -x "$module"
codesign --force --sign - --timestamp=none "$module"
codesign --verify --strict "$module"
test "$(lipo -archs "$module")" = "$cpu"
if LC_ALL=C grep -aEq '/Users/|/private/var/folders/|/var/folders/' "$module"; then
    echo "Unexpected local path in the Python extension." >&2
    exit 1
fi
python3 -B "$tools/policy-notices.py" "$target" "$module" flow-local-redirector
install -m 644 "${module%.so}.cdx.json" "$notices/adapter.cdx.json"
install -m 644 "${module%.so}.notices.txt" "$notices/adapter-LICENSES.txt"
install -m 644 Cargo.lock "$notices/Cargo.lock"
printf '%s\n' "Local subset of mitmproxy-rs 0.12.16" \
    "https://github.com/mitmproxy/mitmproxy_rs/tree/$revision" "Source SHA-256: $digest" \
    "Flow modifications: Backend/native/prepare.py, bridge and peer checks. No system extension changes." \
    > "$notices/Source.txt"
