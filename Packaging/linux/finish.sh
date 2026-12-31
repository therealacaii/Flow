#!/bin/sh
set -eu
PATH=/usr/bin:/bin
export PATH
# Old postrm/postun during an upgrade must leave the gate in place for
# the incoming package. A subsequent install can finish an interrupted one.
case "${1:-}" in
    upgrade|failed-upgrade|disappear) exit 0 ;;
esac
gate=/run/flow-package
if [ -d "$gate" ] && [ ! -L "$gate" ]; then
    rmdir "$gate"
fi
exit 0
