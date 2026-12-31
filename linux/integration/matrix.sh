#!/bin/bash
# Run on a native Linux CI worker. BuildKit can reuse the same binaries for
# all four targets. The installation tests themselves have no network.
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$(uname -m)" in
    x86_64|aarch64) ;;
    *) exit 2 ;;
esac
images=(
    ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
    ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
    debian:trixie@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c
)
isolated=(--rm --network none --security-opt no-new-privileges)
check_inputs() {
    if [[ -n "${FLOW_PACKAGE_DIGESTS:-}" ]]; then
        docker run "${isolated[@]}" -i -w /packages "$1" sha256sum --strict -c - < "$FLOW_PACKAGE_DIGESTS"
    fi
}
for base in "${images[@]}"; do
    docker build --target test --build-arg "DEB_SYSTEM=$base" -f linux/Dockerfile -t flow-test-deb .
    check_inputs flow-test-deb
    docker run "${isolated[@]}" flow-test-deb bash -eu -c '
        dpkg -r flow
        bash integration/package.sh /packages/flow_*.deb
    '
    docker run "${isolated[@]}" flow-test-deb bash -eu -c '
        dpkg -r flow
        bash integration/components.sh /packages/flow-headless_*.deb /packages/flow-ui_*.deb /packages/flow-xray_*.deb
    '
done
docker build --target test-rpm -f linux/Dockerfile -t flow-test-rpm .
check_inputs flow-test-rpm
docker run "${isolated[@]}" flow-test-rpm bash -eu -c '
    bash integration/package.sh /packages/flow-[0-9]*.rpm
'
docker run "${isolated[@]}" flow-test-rpm bash -eu -c '
    bash integration/components.sh /packages/flow-headless-*.rpm /packages/flow-ui-*.rpm /packages/flow-xray-*.rpm
'
