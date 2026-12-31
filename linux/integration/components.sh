#!/bin/bash
# Start with only flow-headless. Add and remove the native client while
# verifying that a live proxy remains owned by the original user service.
set -euo pipefail
test "$(id -u)" = 0
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
test ! -e /usr/libexec/flow/flowd
test ! -e /run/flow-package
cd "$(dirname "$0")"
export LC_ALL=C
core=${1:?Absolute path to flow-headless package}
ui=${2:?Absolute path to flow-ui package}
xray=${3:?Absolute path to flow-xray package}
case "$core" in
    /*.deb)
        add=(dpkg -i)
        remove=(dpkg -r)
        deps=$(dpkg-deb -f "$core" Depends)
        ;;
    /*.rpm)
        add=(rpm --nosignature -U --replacepkgs)
        remove=(rpm -e)
        deps=$(rpm -qpR "$core")
        ;;
    *) exit 2 ;;
esac
if grep -Eiq 'gtk|adwaita|flow-ui|flow-xray' <<< "$deps"; then exit 1; fi
"${add[@]}" "$core"
test ! -e /run/flow-package
test ! -e /usr/bin/flow
test ! -e /usr/libexec/flow/xray
test ! -e /usr/share/applications/io.flowvpn.Flow.desktop
for f in /usr/bin/flowctl /usr/libexec/flow/{flowd,flow-netd}; do
    test -x "$f"
    deps=$(ldd "$f")
    if grep -Eiq 'not found|gtk|adwaita' <<< "$deps"; then exit 1; fi
done
(cd /usr/libexec/flow && sha256sum --check engines.sha256)
systemd-analyze verify /usr/lib/systemd/system/flow-netd.service /usr/lib/systemd/user/flowd.service
useradd -m -u 10001 flowtest
install -d -o 10001 -g 10001 -m 0700 /run/user/10001
user=(setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest XDG_RUNTIME_DIR=/run/user/10001)
"${user[@]}" python3 -B components.py minimal
"${add[@]}" "$xray"
test ! -e /run/flow-package
test -x /usr/libexec/flow/xray
(cd /usr/libexec/flow && sha256sum --check xray.sha256)
"${add[@]}" "$ui"
test -x /usr/bin/flow
desktop-file-validate /usr/share/applications/io.flowvpn.Flow.desktop
"${user[@]}" python3 -B xhttp.py
control=$(mktemp -d /run/flow-check-ui.XXXXXXXX)
mkfifo -m 600 "$control/in" "$control/out"
exec 3<>"$control/in" 4<>"$control/out"
"${user[@]}" python3 -B components.py active <&3 >&4 &
owner_pid=$!
read -r -t 25 ready <&4
test "$ready" = ready
"${remove[@]}" flow-ui
test ! -e /usr/bin/flow
test -x /usr/libexec/flow/flowd
test ! -e /run/flow-package
printf 'resume\n' >&3
read -r -t 20 result <&4
test "$result" = kept
wait "$owner_pid"
exec 3>&- 4>&-
"${remove[@]}" flow-xray
test ! -e /usr/libexec/flow/xray
test -x /usr/libexec/flow/sing-box
test ! -e /run/flow-package
"${user[@]}" python3 -B components.py minimal
"${remove[@]}" flow-headless
test ! -e /run/flow-package
test ! -e /usr/libexec/flow/flowd
echo "PASS: standalone headless, optional Xray, live session survives UI removal"
