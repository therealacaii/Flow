#!/bin/bash
# Installation, in-place reinstall, removal guard, and user-state preservation.
set -euo pipefail
test "$(id -u)" = 0
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
test ! -e /run/flow-netd
test ! -e /usr/libexec/flow/flowd
file=${1:?Path to a local test package}
case "$file" in
    *.deb)
        install_pkg=(dpkg -i "$file")
        remove_pkg=(dpkg -r flow)
        ;;
    *.rpm)
        install_pkg=(rpm --nosignature -U --replacepkgs "$file")
        remove_pkg=(rpm -e flow)
        ;;
    *) exit 2 ;;
esac
export LC_ALL=C
"${install_pkg[@]}"
test ! -e /run/flow-package
systemd-analyze verify /usr/lib/systemd/system/flow-netd.service /usr/lib/systemd/user/flowd.service
if flock -sn /usr/libexec/flow "${remove_pkg[@]}" 2>/dev/null; then
    echo "Missing user service lock check" >&2
    exit 1
fi
test ! -e /run/flow-package
mkdir -m 700 /run/flow-netd
if flock -n /run/flow-netd "${remove_pkg[@]}" 2>/dev/null; then
    echo "Missing helper lock check" >&2
    exit 1
fi
test ! -e /run/flow-package
touch /run/flow-netd/session
if "${remove_pkg[@]}" 2>/dev/null; then
    echo "Missing removal guard" >&2
    exit 1
fi
test -x /usr/libexec/flow/flow-netd
mv /run/flow-netd/session /run/flow-netd/test-marker
"${install_pkg[@]}"
test ! -e /run/flow-package
bash "$(dirname "$0")/installed.sh"
install -d -o 10001 -g 10001 -m 0700 /home/flowtest/.local/state/flow
setpriv --reuid=10001 --regid=10001 --clear-groups touch /home/flowtest/.local/state/flow/test-sentinel
"${remove_pkg[@]}"
test ! -e /run/flow-package
test ! -e /usr/libexec/flow/flowd
test -f /home/flowtest/.local/state/flow/test-sentinel
echo 'PASS: fresh install, busy guard, reinstall, removal, user-state preservation'
