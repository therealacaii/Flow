#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 022
exec python3 -B Packaging/linux/package.py "$@"
