#!/bin/bash
# Use the same non-personal source prefixes as the isolated builder. Cargo's
# encoded form keeps a checkout path containing spaces in one argument.
flow_release_paths() {
    local registry="${CARGO_HOME:-$HOME/.cargo}" flags="${CARGO_ENCODED_RUSTFLAGS:-}"
    if [[ -z "$flags" && -n "${RUSTFLAGS:-}" ]]; then
        flags="${RUSTFLAGS// /$'\x1f'}"
    fi
    if [[ "$registry" != /usr/local/cargo ]]; then
        flags="${flags:+$flags$'\x1f'}--remap-path-prefix=$registry=/usr/local/cargo"
    fi
    if [[ "$PWD" != /src && "$PWD" != /flow ]]; then
        flags="${flags:+$flags$'\x1f'}--remap-path-prefix=$PWD=/src"
    fi
    if [[ -n "$flags" ]]; then
        export CARGO_ENCODED_RUSTFLAGS="$flags"
    fi
}
flow_release_paths
