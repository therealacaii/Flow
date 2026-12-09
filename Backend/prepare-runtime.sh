#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
dest="${1:?Pass the destination Backend resources directory}"
cache="$PWD/.build/flow-control-runtime"
mkdir -p "$cache" "$dest/runtime/bin" "$dest/runtime/lib/python3.12"
case "$(uname -m)" in
    arm64) arch=aarch64; digest=141b69743c3d14686cce46e5264152f8f906ae31d41b2d8e2987542606ce24c9 ;;
    x86_64) arch=x86_64; digest=238b575ca849fbe0e74be01a52a52ea3585b807712063bea10a3190b77d90bc2 ;;
    *) echo "Unsupported macOS architecture" >&2; exit 1 ;;
esac
release=20261208
asset="cpython-3.12.16+${release}-$arch-apple-darwin-install_only_stripped.tar.gz"
work="$(mktemp -d "$cache/runtime.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
if [ ! -f "$cache/$asset" ]; then
    curl -fsSL --retry 2 "https://github.com/astral-sh/python-build-standalone/releases/download/$release/$asset" -o "$work/archive"
    echo "$digest  $work/archive" | shasum -a 256 -c -
    mv "$work/archive" "$cache/$asset"
fi
echo "$digest  $cache/$asset" | shasum -a 256 -c -
tar -xf "$cache/$asset" -C "$work"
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
uv pip install --python "$python_bin" --cache-dir "$cache/uv" --target "$wheel_dir" \
    --require-hashes --no-deps --only-binary :all: -r Backend/requirements.lock
mkdir -p "$dest/runtime/lib/python3.12/site-packages"
rsync -a --exclude __pycache__ --exclude '*.pyc' --delete "$wheel_dir/" "$dest/runtime/lib/python3.12/site-packages/"
for file in Backend/service.py Backend/relay.py; do
    if [ -f "$file" ]; then install -m 644 "$file" "$dest/"; fi
done
"$dest/runtime/bin/python3" -I -B -c 'import asyncio, sqlite3, mitmproxy_rs.local, mitmproxy_macos'
