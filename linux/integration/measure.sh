#!/bin/bash
# A single machine-readable result on stdout, only inside an offline test image.
set -euo pipefail
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
test "$(id -u)" = 0
test ! -e /run/dbus/system_bus_socket
grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status
[[ $# == 2 && "$1" =~ ^(profile|idle|stream|udp-perf|rate|upload|database|gtk)$ ]]
[[ "$2" == native || "$2" == qemu ]]
useradd -m -u 10001 flowtest
install -d -o 10001 -g 10001 -m 0700 /run/user/10001
exec setpriv --reuid=10001 --regid=10001 --clear-groups env -i \
    HOME=/home/flowtest XDG_RUNTIME_DIR=/run/user/10001 PATH=/usr/bin:/bin LC_ALL=C.UTF-8 \
    timeout 1700 python3 -IB integration/measure.py "$1" "$2"
