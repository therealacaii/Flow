#!/bin/bash
# Swift Build names the bundle after the test target. Classic SwiftPM
# generates a package-wide test runner. Never guess between stale products.
set -euo pipefail
products=${1:?Swift products directory}
[[ "$products" == /* ]]
matches=()
for name in FlowMeterTests FlowMeterPackageTests; do
    binary="$products/$name.xctest/Contents/MacOS/$name"
    if [[ -f "$binary" && ! -L "$binary" ]]; then matches+=("$binary"); fi
done
if [[ ${#matches[@]} != 1 ]]; then
    echo "Expected exactly one Flow test bundle in the Swift build products." >&2
    exit 1
fi
printf '%s\n' "${matches[0]}"
