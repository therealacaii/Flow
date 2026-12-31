#!/bin/bash
# Avoid running an empty arm64 test host against an Intel bundle.
set -euo pipefail
cd "$(dirname "$0")/../.."
app=${1:?Absolute path to the freshly built Intel Flow.app}
configuration=${2:-debug}
case "$configuration" in debug|release) ;; *) exit 2 ;; esac
[[ "$app" == /*.app && "${FLOW_POLICY_ARCHIVE:?Missing Intel policy archive}" == /*.a ]]
[[ "$(lipo -archs "$app/Contents/MacOS/FlowMeter")" == x86_64 ]]
lipo "$FLOW_POLICY_ARCHIVE" -verify_arch x86_64
FLOW_POLICY_DIGEST="$(shasum -a 256 "$FLOW_POLICY_ARCHIVE" | cut -d' ' -f1)"
export FLOW_POLICY_DIGEST
test "$(head -n 1 "$app/Contents/Resources/FlowPolicy-LICENSES.txt")" = "Flow policy SHA-256: $FLOW_POLICY_DIGEST"
unset POTOK_LIVE_HAPP_CORE
helpers="$app/Contents/Helpers"
export FLOWMETER_TEST_SING_BOX="$helpers/sing-box" FLOWMETER_TEST_XRAY_HELPERS="$helpers"
export POTOK_TUNNEL_QA_CORE="$helpers/sing-box" POTOK_HAPP_SYNTHETIC_CORE="$helpers/sing-box"
if [[ "$(uname -m)" == x86_64 ]]; then
    exec swift test --no-parallel -c "$configuration"
fi
if ! arch -x86_64 /usr/bin/true; then
    echo "This host cannot execute Intel binaries. Use a test Mac with Rosetta or an Intel Mac." >&2
    exit 2
fi
args=(--arch x86_64 -c "$configuration")
if [[ "$configuration" == release ]]; then
    # Swift Build otherwise reuses the non-testable module from packaging.
    args+=(-Xswiftc -enable-testing)
fi
swift build "${args[@]}" --build-tests
products=$(swift build "${args[@]}" --show-bin-path)
export FLOW_QA_BUNDLE="$products/FlowMeterTests.xctest/Contents/MacOS/FlowMeterTests"
[[ "$(lipo -archs "$FLOW_QA_BUNDLE")" == x86_64 ]]
runner="$products/flow-intel-qa"
developer=$(xcrun --sdk macosx --show-sdk-platform-path)/Developer
minimum=$(plutil -extract LSMinimumSystemVersion raw Packaging/Info.plist)
clang -arch x86_64 -mmacosx-version-min="$minimum" -Wall -Wextra -Werror \
    -Wl,-rpath,"$developer/Library/Frameworks" -Wl,-rpath,"$developer/usr/lib" \
    Scripts/qa/swift-testing-main.c -o "$runner"
# Including --testing-library is required, even when no filter is supplied.
# Check for a non-empty run as well as a successful exit status.
LC_ALL=C "$runner" --testing-library swift-testing --no-parallel 2>&1 |
    awk '/Test run with [1-9][0-9]* tests? .*passed/ { passed=1 } { print } END { if (!passed) exit 1 }'
