#!/bin/bash
# Build the portable preview without linking macOS frameworks or running any
# target code. An existing Linux builder can produce both Darwin archives.
set -euo pipefail
cd "$(dirname "$0")/.."
source crates/release-env.sh
case "${1:-$(uname -m)}" in
    arm64|aarch64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *) echo "Use arm64 or x86_64" >&2; exit 2 ;;
esac
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}"
if [[ "$(uname -s)" == Darwin ]]; then
    export CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-"$PWD/target"}"
cargo build --locked --release --target "$target" -p flow-policy >&2
python3 -B Scripts/policy-notices.py "$target" "$CARGO_TARGET_DIR/$target/release/libflow_policy.a"
