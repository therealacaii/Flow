#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
dest="${1:?Pass the destination Backend resources directory}"
cache="$PWD/.build/flow-control-runtime"
mkdir -p "$cache" "$dest/runtime/bin" "$dest/runtime/lib/python3.12"
if ! python_bin="$(uv python find --managed-python 3.12 2>/dev/null)"; then
    UV_PYTHON_INSTALL_DIR="$cache/toolchain" uv python install --no-bin 3.12
    python_bin="$(UV_PYTHON_INSTALL_DIR="$cache/toolchain" uv python find --managed-python 3.12)"
fi
prefix="$("$python_bin" -I -c 'import sys; print(sys.base_prefix)')"
# uv's redistributable standalone CPython has its native modules statically
# linked on this Mac. Include any dynamic modules supplied on another build.
install -m 755 "$prefix/bin/python3.12" "$dest/runtime/bin/python3"
rsync -a --exclude site-packages --exclude __pycache__ --exclude '*.pyc' \
    --exclude test --exclude tests --exclude 'config-*' "$prefix/lib/python3.12/" "$dest/runtime/lib/python3.12/"
if [ -f "$prefix/lib/libpython3.12.dylib" ]; then
    cp -p "$prefix/lib/libpython3.12.dylib" "$dest/runtime/lib/"
fi
if [ -d "$prefix/licenses" ]; then rsync -a "$prefix/licenses/" "$dest/runtime/licenses/"; fi
wheel_dir="$cache/wheels-0.12.16"
if [ ! -f "$wheel_dir/.complete" ]; then
    uv pip install --python "$python_bin" --cache-dir "$cache/uv" --target "$wheel_dir" \
        --require-hashes --no-deps --only-binary :all: -r Backend/requirements.lock
    touch "$wheel_dir/.complete"
fi
mkdir -p "$dest/runtime/lib/python3.12/site-packages"
rsync -a --exclude __pycache__ --exclude '*.pyc' --exclude .complete "$wheel_dir/" "$dest/runtime/lib/python3.12/site-packages/"
for file in Backend/service.py Backend/relay.py; do
    if [ -f "$file" ]; then install -m 644 "$file" "$dest/"; fi
done
"$dest/runtime/bin/python3" -I -B -c 'import asyncio, sqlite3, mitmproxy_rs.local, mitmproxy_macos'
