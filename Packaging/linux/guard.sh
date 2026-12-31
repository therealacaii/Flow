#!/bin/sh
set -eu
PATH=/usr/bin:/bin
export PATH
# The package manager serializes writes. Keep the gate until postinst,
# postrm or the end of the RPM transaction, including between scriptlets.
gate=/run/flow-package
created=no
umask 077
if mkdir "$gate" 2>/dev/null; then
    created=yes
elif [ ! -d "$gate" ] || [ -L "$gate" ]; then
    exit 1
fi
# Never activate the D-Bus service to query it, or remove recovery state.
busy() {
    if [ "$created" = yes ]; then rmdir "$gate" || :; fi
    echo "Flow: disconnect and release the VPN, close Flow and stop flowd in every session, then stop the idle flow-netd service before retrying." >&2
    exit 1
}
if [ -L /usr/libexec/flow ]; then busy; fi
if [ -d /usr/libexec/flow ]; then
    # All current flowd instances hold a shared lock from before opening
    # user state through their final commit. A later starter sees $gate.
    flock -n /usr/libexec/flow /usr/bin/true || busy
fi
if [ -d /run/flow-netd ]; then
    if [ -L /run/flow-netd ]; then busy; fi
    # The helper holds the directory lock for its lifetime. A new helper
    # checks the gate after taking the lock, so it cannot race this check.
    flock -n /run/flow-netd /usr/bin/true || busy
fi
for marker in /run/flow-netd/session /run/flow-netd/next /sys/class/net/flowtun0; do
    if [ -e "$marker" ] || [ -L "$marker" ]; then busy; fi
done
for exe in /proc/[0-9]*/exe; do
    case "$(readlink "$exe" 2>/dev/null || :)" in
        /usr/bin/flow|/usr/bin/flowctl|/usr/libexec/flow/*) busy ;;
    esac
done
exit 0
