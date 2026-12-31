#!/bin/bash
# Select the interpreter for both test processes in a fresh, isolated container.
set -euo pipefail
test "$#" = 2
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
test ! -e /run/dbus/system_bus_socket
test "$(id -u)" = 10001
cd "$(dirname "$0")"
ulimit -c 0

case "$2" in
    installed)
        test -x /usr/libexec/flow/flowd
        args=(ownership.py --monitor-repeats)
        ;;
    standalone)
        test ! -e /usr/libexec/flow
        args=(client_control.py)
        ;;
    *) exit 2 ;;
esac
case "$1" in
    default)
        exec timeout 220 python3 -B "${args[@]}"
        ;;
    temporary)
        test "$2" = standalone
        exec timeout 220 python3 -B -c '
import os, runpy, tempfile
with tempfile.TemporaryDirectory() as home:
    os.environ.update(HOME=home, XDG_RUNTIME_DIR=home, XDG_STATE_HOME=home+"/state")
    runpy.run_path("client_control.py", run_name="__main__")'
        ;;
    explicit)
        # A separate filename keeps the Python interpreter distinct from
        # the same static emulator running the daemon and proxy engines.
        test -f /qa/qemu-x86_64
        test ! -L /qa/qemu-x86_64
        test "$(dpkg --print-architecture)" = amd64
        umask 077
        work=$(mktemp -d)
        install -m 700 /qa/qemu-x86_64 "$work/qemu-python"
        echo "c711b91928267ef1e32e342e57c0a4d46b46f656ecc6ee65019c3e8b107d9226  $work/qemu-python" \
            | sha256sum --strict --quiet -c -
        cat > "$work/qa-python" <<'PYTHON'
#!/bin/sh
exec "${0%/*}/qemu-python" /usr/bin/python3 "$@"
PYTHON
        chmod 700 "$work/qa-python"
        exec timeout 220 "$work/qa-python" -B -c '
from pathlib import Path
import runpy, sys
sys.executable = sys.argv.pop(1)
sys.argv.pop(0)
runpy.run_path(str(Path(sys.argv[0]).resolve()), run_name="__main__")' "$work/qa-python" "${args[@]}"
        ;;
    *) exit 2 ;;
esac
