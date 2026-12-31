#!/bin/bash
# Use the trust store of this one offline container only.
set -euo pipefail
test "$(id -u)" = 0
test -f /.dockerenv
test "$(ls /sys/class/net)" = lo
cd "$(dirname "$0")"
if ! id flowtest >/dev/null 2>&1; then useradd -m -u 10001 flowtest; fi
test "$(id -u flowtest)" = 10001
fixture=/run/flow-protocol-qa
mkdir -m 0700 "$fixture"
openssl req -newkey rsa:2048 -nodes -x509 -days 1 -keyout "$fixture/server.key" \
    -out "$fixture/server.crt" -subj '/CN=Flow isolated loopback' \
    -addext 'subjectAltName=DNS:flow.test,IP:127.0.0.1' 2>/dev/null
if command -v update-ca-certificates >/dev/null; then
    install -m 644 "$fixture/server.crt" /usr/local/share/ca-certificates/flow-protocol-test.crt
    update-ca-certificates >/dev/null 2>&1
else
    install -m 644 "$fixture/server.crt" /etc/pki/ca-trust/source/anchors/flow-protocol-test.crt
    update-ca-trust
fi
chown 10001:10001 "$fixture/server.key" "$fixture"
user=(setpriv --reuid=10001 --regid=10001 --clear-groups env HOME=/home/flowtest)
"${user[@]}" python3 -B protocols.py
"${user[@]}" python3 -B subscription.py
