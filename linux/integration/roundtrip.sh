#!/bin/bash
# Only for fresh, disposable dependency images. No repository or dependency resolution.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
die() { echo "roundtrip: $*" >&2; exit 1; }
[[ $# == 2 && $1 == /* && $2 == /* && -f $1 && -f $2 ]] ||
    die "expected two absolute local package paths: release 1, then release 2"
if [[ $EUID != 0 || ! -f /.dockerenv || $(ls /sys/class/net) != lo ]] ||
    ! grep -Eq '^NoNewPrivs:[[:space:]]+1$' /proc/self/status; then
    die "requires disposable Docker as root, --network none --security-opt no-new-privileges"
fi
[[ ! -e /run/flow-package && ! -e /run/flow-netd && ! -e /run/systemd/system ]] ||
    die "expected a clean container without active services"
# Reject host mounts over installation paths or the scratch directory.
if grep -Eq '^[^ ]+ [^ ]+ [^ ]+ [^ ]+ /(usr|opt|var|home|root|run|tmp|lib|lib64|bin|sbin)(/| )' /proc/self/mountinfo ||
    grep -E '^[^ ]+ [^ ]+ [^ ]+ [^ ]+ /etc(/| )' /proc/self/mountinfo |
        grep -Ev ' /etc/(hosts|hostname|resolv.conf) ' ; then
    die "unexpected system bind mount; mount only test inputs under /work or /qa"
fi
old=$1 new=$2
case "$old:$new" in
    *.deb:/*.deb)
        arch=$(dpkg --print-architecture)
        [[ $arch == amd64 || $arch == arm64 ]] || die "unsupported architecture"
        metadata() {
            [[ $(dpkg-deb -f "$1" Package) == flow &&
               $(dpkg-deb -f "$1" Version) == "0.1.0-$2" &&
               $(dpkg-deb -f "$1" Architecture) == "$arch" ]]
        }
        installed() { dpkg-query -W -f='${Status} ${Version} ${Architecture}' flow; }
        expected() { echo "install ok installed 0.1.0-$1 $arch"; }
        install_pkg=(dpkg -i)
        downgrade=(dpkg --force-downgrade -i)
        remove_pkg=(dpkg -r flow)
        ;;
    *.rpm:/*.rpm)
        arch=$(rpm --eval '%{_arch}')
        [[ $arch == x86_64 || $arch == aarch64 ]] || die "unsupported architecture"
        fmt='%{NAME} %{VERSION}-%{RELEASE} %{ARCH}'
        expected() { echo "flow 0.1.0-$1 $arch"; }
        metadata() { [[ $(rpm -qp --nosignature --qf "$fmt" "$1") == "$(expected "$2")" ]]; }
        installed() { rpm -q --qf "$fmt" flow; }
        install_pkg=(rpm --nosignature -U)
        downgrade=(rpm --nosignature -U --oldpackage)
        remove_pkg=(rpm -e flow)
        ;;
    *) die "use two DEBs or two RPMs" ;;
esac
if ! metadata "$old" 1 || ! metadata "$new" 2; then
    die "wrong package name, architecture or release"
fi
files=(/usr/bin/flow /usr/bin/flowctl /usr/libexec/flow/{flowd,flow-netd,sing-box,xray})
absent() {
    local f
    for f in "${files[@]}" /run/flow-package; do
        [[ ! -e $f && ! -L $f ]] || die "unexpected $f"
    done
}
absent
if installed >/dev/null 2>&1; then die "Flow already registered"; fi
script=$(dirname "$(realpath "$0")")/roundtrip.py
home=$(mktemp -d /tmp/flow-roundtrip.XXXXXXXX)
chown 10001:10001 "$home"
check() {
    setpriv --reuid=10001 --regid=10001 --clear-groups env -i \
        PATH=/usr/bin:/bin HOME="$home" LC_ALL=C python3 -IB "$script" "$1"
}
stage() {
    local release=$1 phase=$2 f
    shift 2
    echo "roundtrip: $phase ($arch)"
    "$@"
    [[ $(installed) == "$(expected "$release")" && ! -e /run/flow-package ]] ||
        die "installation failed or package guard retained"
    for f in "${files[@]}"; do [[ -x $f ]] || die "missing full package component $f"; done
    check "$phase"
}
check preflight
stage 1 initial "${install_pkg[@]}" "$old"
stage 2 upgrade "${install_pkg[@]}" "$new"
stage 1 rollback "${downgrade[@]}" "$old"
stage 2 return "${install_pkg[@]}" "$new"
"${remove_pkg[@]}"
absent
if [[ $(installed 2>/dev/null || :) == "$(expected 2)" ]]; then die "still installed"; fi
check removed
echo "PASS: full packages 1 -> 2 -> 1 -> 2 -> removal; synthetic state retained"
