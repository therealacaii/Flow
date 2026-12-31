#!/bin/bash
# Run inside a fresh, offline instance of the Dockerfile's builder stage.
# No host mounts. Only this test copy can pause the writer before COMMIT.
set -euo pipefail
test "$(id -u)" = 0
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
test ! -e /run/dbus/system_bus_socket
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
test ! -e /usr/libexec/flow
test ! -e /usr/bin/flowctl
cd /src
stage="/out/staging/$(dpkg --print-architecture)"
# The unmodified daemon is inspected as data. The staging mount may be noexec.
test -f "$stage/flowd"
test ! -L "$stage/flowd"
test -s "$stage/flowd"
work=$(mktemp -d)
cp -R Cargo.toml Cargo.lock crates contracts linux "$work/"
writer=crates/flow-history/src/budget.rs
python3 -B linux/integration/association_quota.py --emit-fixture < "$writer" > "$work/$writer"
export FLOW_PACKAGE_VERSION
FLOW_PACKAGE_VERSION=$(python3 -B -c 'from Packaging.linux.notices import PACKAGE_VERSION; print(PACKAGE_VERSION)')
cd "$work"
cargo build --locked --offline --release -j2 -p flowd --target-dir "$work/target"
python3 -IB - "$stage/flowd" target/release/flowd <<'PY'
from pathlib import Path
import sys

normal, fixture = (Path(f).read_bytes() for f in sys.argv[1:])
assert b"test-debit-" not in normal and b"test-debit-" in fixture
PY
install -d -m755 /usr/libexec/flow
install -m755 target/release/flowd "$stage/sing-box" "$stage/xray" /usr/libexec/flow/
install -m755 "$stage/flowctl" /usr/bin/
useradd -m -u 10001 flowtest
cd /src
exec setpriv --reuid=10001 --regid=10001 --clear-groups \
    env -i HOME=/home/flowtest PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
    timeout 180 python3 -B linux/integration/association_quota.py --test-build
