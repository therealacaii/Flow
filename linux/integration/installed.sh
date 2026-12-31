#!/bin/bash
# No dependency installation, network access or changes to the host.
set -euo pipefail
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
cd "$(dirname "$0")"
for f in /usr/bin/flow /usr/bin/flowctl /usr/libexec/flow/{flowd,flow-netd}; do
    test -x "$f"
    dependencies=$(ldd "$f")
    if grep -Fq 'not found' <<< "$dependencies"; then echo "Missing dependency: $f" >&2; exit 1; fi
    if [[ "$f" == /usr/libexec/flow/flowd ]] && grep -Fq libsqlite3 <<< "$dependencies"; then
        echo "Unexpected system SQLite in flowd" >&2
        exit 1
    fi
done
desktop-file-validate /usr/share/applications/io.flowvpn.Flow.desktop
(cd /usr/libexec/flow && sha256sum --check engines.sha256)
/usr/libexec/flow/sing-box version | sed -n '1,3p'
/usr/libexec/flow/xray version | sed -n '1,2p'
version=$(flowctl --version)
test "$version" = "flowctl 0.1.0-2 (IPC 1.5)"
test "$(/usr/libexec/flow/flowd --version)" = "flowd ${version#flowctl }"
echo "PASS: $version matches the installed daemon"
if /usr/libexec/flow/flowd || flowctl status; then echo "Privileged user client accepted" >&2; exit 1; fi
useradd -m -u 10001 flowtest
install -d -o 10001 -g 10001 -m 0700 /run/user/10001
user=(setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest XDG_RUNTIME_DIR=/run/user/10001)
timeout 50 python3 -B permissions.py
timeout 65 python3 -B deployment.py
"${user[@]}" python3 -B proxy.py
"${user[@]}" python3 -B fd_hygiene.py
"${user[@]}" python3 -B udp.py
"${user[@]}" python3 -B routing.py
"${user[@]}" python3 -B groups.py
"${user[@]}" python3 -B ownership.py
"${user[@]}" timeout 120 python3 -B peer_check.py
"${user[@]}" python3 -B history.py
"${user[@]}" python3 -B catalog.py
"${user[@]}" python3 -B upgrade.py
"${user[@]}" python3 -B xhttp.py
"${user[@]}" bash desktop.sh
