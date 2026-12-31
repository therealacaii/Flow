#!/bin/sh
# Run from linux/flow-netd in a fresh Docker container with --network none.
set -eu
test -f /.dockerenv
test "$(id -u)" = 0
test "$(ls /sys/class/net)" = lo
test ! -e /run/dbus/system_bus_socket
test ! -e /run/flow-netd-test
for id in 10001 10002; do
    getent passwd "$id" >/dev/null || useradd -M -u "$id" "flowtest$id"
done
ulimit -c 0
mkdir -p /run/dbus
dbus-uuidgen --ensure
ip link set lo up
case "${1:-}" in
    --peer)
        # Optional second isolated netns, requires permission to unshare a netns.
        ip link add uplink0 type veth peer name peer0
        unshare --net sh -ec '
            for _ in $(seq 1 100); do
                if ip link show peer0 >/dev/null 2>&1; then break; fi
                sleep .05
            done
            ip addr add 192.0.2.2/24 dev peer0
            ip link set peer0 up
            exec tests/client 10002 server
        ' >/run/flow-peer-ready &
        peer=$!
        for _ in $(seq 1 100); do
            if [ "$(readlink /proc/self/ns/net)" != "$(readlink "/proc/$peer/ns/net")" ]; then break; fi
            sleep .05
        done
        ip link set peer0 netns "$peer"
        for _ in $(seq 1 100); do
            if grep -q ready /run/flow-peer-ready; then break; fi
            kill -0 "$peer"
            sleep .05
        done
        grep -q ready /run/flow-peer-ready
        ;;
    '') ip link add uplink0 type dummy ;;
    *) exit 2 ;;
esac
ip addr add 192.0.2.1/24 dev uplink0
ip link set uplink0 up

bus() {
    buspid=$(dbus-daemon --config-file=tests/system.conf --fork --print-pid=1)
}
client() { tests/client 10001 "$1"; }
start() {
    tests/netd 9</dev/null &
    pid=$!
    # Wait for the service name before running assertions.
    for _ in $(seq 1 50); do
        if dbus-send --system --print-reply --dest=org.freedesktop.DBus \
            /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
            string:org.flowvpn.Net1 | grep -q 'boolean true'; then
            test -L "/proc/$pid/fd/1"
            test ! -L "/proc/$pid/fd/9"
            return
        fi
        kill -0 "$pid"
        sleep .05
    done
    exit 1
}
blocked() {
    nft list table inet flow_net1 | grep -q 'policy drop'
    nft -n list table inet flow_net1 | grep -Eq 'skuid 0 .*mark 0x[0-9a-f]+ ip daddr 192.0.2.2 tcp dport 8443 accept'
    client blocked
}
clean() {
    client idle
    client open
    test ! -e /sys/class/net/flowtun0
    test ! -e /run/flow-netd-test/session
    test ! -e /run/flow-netd-test/next
    if nft list tables | grep -q flow_net1; then exit 1; fi
    for af in -4 -6; do
        if ip "$af" rule | grep -Eq '^(10|11|12):'; then exit 1; fi
    done
}
cancel_auth() {
    touch "/run/flow-netd-test/pause-$1"
    tests/client 10001 "$1" &
    caller=$!
    for _ in $(seq 1 100); do
        if test -f /run/flow-netd-test/waiting; then break; fi
        sleep .02
    done
    test -f /run/flow-netd-test/waiting
    kill -KILL "$caller"
    wait "$caller" || :
    # The 30s child must be cancelled while the pause flag is still set.
    timeout 2 tests/client 10001 "$2"
    rm /run/flow-netd-test/waiting "/run/flow-netd-test/pause-$1"
}
bus
client ownership
start
client policy
clean
client invalid
client zero
client udp
mkdir -m 700 /run/flow-package
client reject
clean
rmdir /run/flow-package
touch /run/flow-netd-test/pause-acquire
timeout 2 tests/client 10001 invalid-v6
test ! -e /run/flow-netd-test/waiting
rm /run/flow-netd-test/pause-acquire
cancel_auth acquire idle
touch /run/flow-netd-test/deny
client reject
rm /run/flow-netd-test/deny
ip rule add pref 11 lookup main
client reject
ip rule del pref 11 lookup main
ip route add 0.0.0.0/1 dev uplink0
client conflict
client reject
ip route add 128.0.0.0/1 dev uplink0
client reject
ip route del 0.0.0.0/1 dev uplink0
client conflict
ip route del 128.0.0.0/1 dev uplink0
ip -6 route add 8000::/1 dev uplink0
client conflict
client reject
ip -6 route del 8000::/1 dev uplink0
ip tuntap add dev adjacent0 mode tun
ip link set adjacent0 up
ip route add default dev adjacent0
client conflict
client reject
ip route del default dev adjacent0
ip route add 192.0.2.2/32 dev adjacent0
client reject
test ! -e /run/flow-netd-test/session
ip route del 192.0.2.2/32 dev adjacent0
ip tuntap del dev adjacent0 mode tun
clean
client acquire
mkdir -m 700 /run/flow-package
client release
rmdir /run/flow-package
clean
client acquire
ip -4 rule add pref 8670 lookup main
ip -6 rule add pref 8671 lookup main
ip -4 rule add pref 8672 lookup 525250
ip -6 rule add pref 8673 lookup 525251
ip -4 rule add pref 8674 lookup 52525
client reject-release
nft list table inet flow_net1 | grep -q 'policy drop'
ip -4 rule del pref 8674 lookup 52525
client release
client conflict
ip -4 rule show pref 8670 | grep -q 'lookup main'
ip -6 rule show pref 8671 | grep -q 'lookup main'
ip -4 -N rule show pref 8672 | grep -wq 'lookup 525250'
ip -6 -N rule show pref 8673 | grep -wq 'lookup 525251'
if nft list tables | grep -q flow_net1; then exit 1; fi
ip -4 rule del pref 8670 lookup main
ip -6 rule del pref 8671 lookup main
ip -4 rule del pref 8672 lookup 525250
ip -6 rule del pref 8673 lookup 525251
clean
echo 'PASS: refuse competing default routes and release without modifying unrelated policy rules'
ip route add blackhole 198.51.100.0/24 table 52525
client reject
ip route del blackhole 198.51.100.0/24 table 52525
ip link add flowtun0 type dummy
client reject
ip link del flowtun0
nft add table inet flow_net1
client reject
nft list table inet flow_net1
nft delete table inet flow_net1
clean

touch /run/flow-netd-test/crash-next
client reject
status=0
wait "$pid" || status=$?
test "$status" = 77
rm /run/flow-netd-test/crash-next
test ! -e /run/flow-netd-test/session
test -s /run/flow-netd-test/next
# A hard link makes even a well-formed draft unsafe to discard.
ln /run/flow-netd-test/next /run/flow-netd-test/other
status=0
timeout 2 tests/netd || status=$?
test "$status" = 1
test -s /run/flow-netd-test/next
rm /run/flow-netd-test/other
nft add table inet flow_net1
status=0
timeout 2 tests/netd || status=$?
test "$status" = 1
test -s /run/flow-netd-test/next
nft delete table inet flow_net1
start
clean

echo 'PASS: interrupted state write, hard links and unknown pre-existing filter'
touch /run/flow-netd-test/alias-failure
client reject
test ! -e /sys/class/net/flowtun0
client held
blocked
rm /run/flow-netd-test/alias-failure
client release
clean

nft -f - <<'EOF'
add table inet observer
add chain inet observer pre { type filter hook output priority 299; policy accept; }
add rule inet observer pre oifname "uplink0" meta skuid 10001 ip daddr 192.0.2.2 tcp dport 8443 counter
add chain inet observer post { type filter hook output priority 301; policy accept; }
add rule inet observer post oifname "uplink0" meta skuid 0 ip daddr 192.0.2.2 tcp dport 8443 counter
add rule inet observer post oifname "uplink0" meta skuid 10001 ip daddr 192.0.2.2 tcp dport 8443 counter
EOF
if [ -n "${peer:-}" ]; then
    client handshake
else
    client acquire
fi
client direct
nft -n list chain inet observer pre | grep -Eq 'skuid 10001 .*counter packets [1-9]'
nft -n list chain inet observer post | grep -Eq 'skuid 0 .*counter packets [1-9]'
nft -n list chain inet observer post | grep -Eq 'skuid 10001 .*counter packets 0 '
nft delete table inet observer
blocked
client held
tests/client 10002 busy
tests/client 10002 reject-release
client reject
client stale
cancel_auth release held
blocked
touch /run/flow-netd-test/deny
client reject-release
rm /run/flow-netd-test/deny
touch /run/flow-netd-test/revert-failure
client reject-release
blocked
rm /run/flow-netd-test/revert-failure
client release
clean
client normal
clean
client retain
clean
echo 'PASS: direct traffic blocked, marked transport admitted; cancelled or denied release retains protection'

client acquire
ip addr del 192.0.2.1/24 dev uplink0
touch /run/flow-netd-test/resolver-down
client reject-release
client held
test -e /run/flow-netd-test/session
nft list table inet flow_net1 | grep -q 'policy drop'
rm /run/flow-netd-test/resolver-down
client release
ip addr add 192.0.2.1/24 dev uplink0
clean

touch /run/flow-netd-test/dns-failure
client reject
client held
blocked
touch /run/flow-netd-test/resolver-down
client reject-release
blocked
rm /run/flow-netd-test/resolver-down
rm /run/flow-netd-test/dns-failure
client release
clean

client acquire
kill -KILL "$pid"
wait "$pid" || :
blocked
start
client held
client release
clean

client acquire
kill "$buspid"
wait "$pid" || :
blocked
bus
start
client held
client stale
touch /run/flow-netd-test/deny
client reject-release
rm /run/flow-netd-test/deny
blocked
client release
clean

for point in crash-create crash-rule0 crash-rule1 crash-rule2 crash-rule3 crash-rule4 crash-extend crash-removing crash-removed; do
    touch "/run/flow-netd-test/$point"
    case "$point" in
        crash-removing|crash-removed) client acquire; client reject-release ;;
        *) client reject ;;
    esac
    status=0
    wait "$pid" || status=$?
    test "$status" = 77
    rm "/run/flow-netd-test/$point"
    start
    if [ "$point" = crash-removed ]; then
        client unknown
    else
        blocked
        client held
    fi
    client stale
    if [ "$point" = crash-rule1 ]; then
        ip -4 rule add pref 11 lookup main
        client reject-release
        ip -4 rule show pref 11 | grep -q 'lookup main'
        ip -4 rule del pref 11 lookup main
        blocked
    fi
    if [ "$point" = crash-extend ]; then
        nft add chain inet flow_net1 unrelated
        client reject-release
        nft delete chain inet flow_net1 unrelated
        blocked
    fi
    client release
    clean
    echo "PASS: recovered from $point"
done

client acquire
nft add chain inet flow_net1 foreign
client unknown
client reject-release
blocked
nft delete chain inet flow_net1 foreign
client release
clean

client acquire
nft delete table inet flow_net1
client unknown
client stale
tests/client 10002 reject-release
touch /run/flow-netd-test/deny
client reject-release
rm /run/flow-netd-test/deny
nft add table inet flow_net1
nft add chain inet flow_net1 replacement
client unknown
client reject-release
nft list chain inet flow_net1 replacement
test -e /sys/class/net/flowtun0
nft delete table inet flow_net1
ip -4 rule add pref 11 lookup main
client reject-release
ip -4 rule show pref 11 | grep -q 'lookup main'
ip -4 rule del pref 11 lookup main
client unknown
client release
clean
kill "$pid" "$buspid"
if [ -n "${peer:-}" ]; then kill "$peer"; fi
echo 'PASS: lost or substituted filter and conflicting policy recovered without removing foreign rules'
