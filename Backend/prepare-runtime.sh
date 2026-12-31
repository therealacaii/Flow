#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
dest="${1:?Pass the destination Backend resources directory}"
cache="$PWD/.build/flow-control-runtime"
mkdir -p "$cache" "$dest/runtime/bin" "$dest/runtime/lib/python3.12"
# v0.12.16: https://github.com/mitmproxy/mitmproxy-rs/blob/029c0b30bcd4d27875eeaa6c08f54dc1c919fc01/LICENSE
install -m 644 Packaging/mitmproxy-rs-LICENSE.txt "$dest/mitmproxy-rs-LICENSE.txt"
target="${FLOW_TARGET_ARCH:-$(uname -m)}"
case "$target" in
    arm64) arch=aarch64; digest=141b69743c3d14686cce46e5264152f8f906ae31d41b2d8e2987542606ce24c9 ;;
    x86_64) arch=x86_64; digest=238b575ca849fbe0e74be01a52a52ea3585b807712063bea10a3190b77d90bc2 ;;
    *) echo "Unsupported macOS architecture" >&2; exit 1 ;;
esac
release=20261208
asset="cpython-3.12.16+${release}-$arch-apple-darwin-install_only_stripped.tar.gz"
work="$(mktemp -d "$cache/runtime.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
archive="$cache/$asset"
if [[ -n "${FLOW_MAC_ASSETS:-}" && -f "$FLOW_MAC_ASSETS/$asset" ]]; then
    archive="$FLOW_MAC_ASSETS/$asset"
fi
if [ ! -f "$archive" ]; then
    curl --disable -fsSL --proto '=https' --proto-redir '=https' --retry 2 "https://github.com/astral-sh/python-build-standalone/releases/download/$release/$asset" -o "$work/archive"
    echo "$digest  $work/archive" | shasum -a 256 -c -
    mv "$work/archive" "$cache/$asset"
fi
echo "$digest  $archive" | shasum -a 256 -c -
tar -xf "$archive" -C "$work"
prefix="$work/python"
python_bin="$prefix/bin/python3.12"
# The standalone CPython distribution has its native modules statically
# linked on this Mac. Include any dynamic modules supplied on another build.
install -m 755 "$prefix/bin/python3.12" "$dest/runtime/bin/python3"
rsync -a --exclude site-packages --exclude __pycache__ --exclude '*.pyc' \
    --exclude test --exclude tests --exclude 'config-*' "$prefix/lib/python3.12/" "$dest/runtime/lib/python3.12/"
if [ -f "$prefix/lib/libpython3.12.dylib" ]; then
    cp -p "$prefix/lib/libpython3.12.dylib" "$dest/runtime/lib/"
fi
if [ -d "$prefix/licenses" ]; then rsync -a "$prefix/licenses/" "$dest/runtime/licenses/"; fi
wheel_dir="$work/wheels"
if [[ -n "${FLOW_MAC_ASSETS:-}" ]]; then
    # Verify the signed provider distribution before unpacking the wheel.
    mkdir -p "$wheel_dir"
    while read -r spec hash; do
        project="${spec%%==*}"
        version="${spec#*==}"
        candidates=("$FLOW_MAC_ASSETS/${project//-/_}-$version-"*.whl)
        [[ ${#candidates[@]} == 1 && -f "${candidates[0]}" && "$hash" == --hash=sha256:* ]] || exit 1
        echo "${hash#--hash=sha256:}  ${candidates[0]}" | shasum -a 256 -c -
        unzip -qn "${candidates[0]}" -d "$wheel_dir"
    done < Backend/requirements.lock
elif [[ "$target" == "$(uname -m)" ]]; then
    uv pip install --python "$python_bin" --cache-dir "$cache/uv" --target "$wheel_dir" \
        --require-hashes --no-deps --only-binary :all: -r Backend/requirements.lock
else
    uv pip install --python-version 3.12.16 --python-platform "$target-apple-darwin" \
        --cache-dir "$cache/uv" --target "$wheel_dir" --require-hashes --no-deps \
        --only-binary :all: -r Backend/requirements.lock
fi
mkdir -p "$dest/runtime/lib/python3.12/site-packages"
rsync -a --exclude __pycache__ --exclude '*.pyc' "$wheel_dir/" "$dest/runtime/lib/python3.12/site-packages/"
dest=$(cd "$dest" && pwd)
bash Backend/native/build.sh "$work" "$dest/runtime/lib/python3.12/site-packages" "$dest/native"
for file in Backend/service.py Backend/relay.py; do
    if [ -f "$file" ]; then install -m 644 "$file" "$dest/"; fi
done
lipo -verify_arch "$target" "$dest/runtime/bin/python3"
while IFS= read -r -d '' binary; do
    lipo -verify_arch "$target" "$binary"
done < <(find "$dest/runtime/lib" -type f \( -name '*.dylib' -o -name '*.so' \) -print0)
if [[ "$target" == "$(uname -m)" ]]; then
    "$dest/runtime/bin/python3" -I -B -c 'import asyncio, sqlite3, mitmproxy_rs.local, mitmproxy_macos'
else
    echo "Cross build: run backend import checks on a $target Mac before release."
fi
