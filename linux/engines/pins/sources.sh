#!/bin/bash
# Shared inputs for macOS and Linux. The tarballs supply the source and
# upstream licenses; the reviewed Go module selections live alongside this file.
# These constants are read by both callers of this sourced file.
# shellcheck disable=SC2034
{
FLOW_GO_VERSION=go1.27.5
FLOW_SING_VERSION=1.14.12
FLOW_SING_COMMIT=68c269c0f816ab3740a29f8531ba544e56694506
FLOW_SING_SHA=ea288734cd179247ddf340053c51f67b3cab3fec9ef0cd5cc7a4ab16d81f2c12
FLOW_XRAY_VERSION=26.12.22
FLOW_XRAY_COMMIT=cb0b20ee851d7fd68a903756b0c6ae3cd6486349
FLOW_XRAY_SHA=afc60fed6a42fe60e9206ebf29a3137a84367ab7df68c9e99dee5acbd8e9152f
# Flow uses the standard TLS path. Keep Go's linkname checks enabled and
# omit the optional kTLS / internal runtime and JSON cache hooks.
FLOW_SING_TAGS=with_gvisor,with_quic,with_utls,http2legacy
FLOW_DARWIN_TAGS="$FLOW_SING_TAGS,with_wireguard,with_openvpn,with_openconnect"
}

flow_pin_modules() {
    local pins=$1 source=$2
    test "$(head -n 1 "$pins/go.mod")" = "$(head -n 1 "$source/go.mod")"
    if grep -Eq '^[[:space:]]*replace[[:space:]]' "$pins/go.mod"; then
        echo 'Unreviewed module replacement' >&2
        return 1
    fi
    install -m 644 "$pins/go.mod" "$pins/go.sum" "$source/"
}

flow_build_xray() {
    local source=$1 out=$2 arch=$3 target=$4
    (
        cd "$source"
        export CGO_ENABLED=0 GOOS="$target" GOARCH="$arch" GOAMD64=v1
        go build -p "${FLOW_JOBS:-2}" -trimpath -buildvcs=false -mod=readonly \
            -ldflags "-s -w -X github.com/xtls/xray-core/core.build=Flow-${FLOW_XRAY_COMMIT:0:7}" \
            -o "$out" ./main
        go mod verify
    )
}
