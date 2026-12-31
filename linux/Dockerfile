ARG DEB_SYSTEM=ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
FROM golang:1.27.5-bookworm@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e AS go
FROM rust:1.100-slim-bookworm@sha256:47145dcd375f5f2a29b245a79009b5a341c6001cf42e9bff5f5e5ab9f4abf16a AS toolchain
ENV DEBIAN_FRONTEND=noninteractive PATH=/usr/local/go/bin:$PATH
ENV CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
COPY --from=go /usr/local/go/ /usr/local/go/
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    build-essential pkg-config libsystemd-dev libadwaita-1-dev \
    libgtk-4-dev python3 dpkg-dev rpm curl ca-certificates unzip patch \
    desktop-file-utils dbus-daemon && rustup component add clippy rustfmt

FROM toolchain AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock LICENSE ./
COPY crates/ crates/
COPY contracts/ contracts/
COPY Packaging/linux/ Packaging/linux/
COPY linux/ linux/
RUN cargo fmt --all -- --check && cargo clippy --locked -j2 --workspace --all-targets -- -D warnings \
    && cargo test --locked -j2 --workspace \
    && cargo test --locked -j2 -p flow-history --example bench_history \
    && dbus-run-session -- env FLOW_TRAY_PRIVATE_TEST=1 timeout 50 \
       cargo test --locked -p flowctl tray::tests::private_session -- --ignored --exact
RUN bash linux/build.sh "$(dpkg --print-architecture)" /out
RUN cp -a "/out/netd/$(dpkg --print-architecture)" /qa
RUN find target/debug/deps -maxdepth 1 -name 'flow-*' -type f -executable -exec cp '{}' /qa/gtk-tests ';' \
    && test -x /qa/gtk-tests

FROM scratch AS packages
COPY --from=builder /out/packages/ /

FROM scratch AS evidence
COPY --from=builder /out/packages/ /packages/
COPY --from=builder /out/staging/ /staging/

FROM fedora:45@sha256:a7d72ba2745b100a3351087472e5ee7b2450af7cf331e7673007e3817612839c AS test-rpm
RUN dnf install -y --setopt=install_weak_deps=False \
    systemd systemd-pam systemd-resolved dbus-daemon dbus-tools polkit \
    python3 openssl iproute nftables libsecret util-linux shadow-utils procps-ng \
    libadwaita gtk4 desktop-file-utils xorg-x11-server-Xvfb xorg-x11-xauth \
    dejavu-sans-fonts sqlite-libs ca-certificates /usr/bin/curl
WORKDIR /qa
COPY --from=builder /out/packages/ /packages/
COPY --from=builder /qa/ ./
COPY linux/integration/ integration/

FROM ${DEB_SYSTEM} AS test
ENV DEBIAN_FRONTEND=noninteractive
COPY --from=builder /out/packages/ /packages/
RUN apt-get update -qq && apt-get install -y --no-install-recommends \
    dbus-x11 dbus-user-session xvfb xauth fonts-dejavu-core python3 openssl \
    procps systemd-resolved gnome-keyring desktop-file-utils weston at-spi2-core \
    python3-gi gir1.2-atspi-2.0 libxtst6 /packages/flow_*.deb
WORKDIR /qa
COPY --from=builder /qa/ ./
COPY linux/integration/ integration/
CMD ["bash","integration/installed.sh"]

FROM builder AS benchmark-tools
RUN cargo test --locked --release -j2 -p flow-ui --no-run --message-format json > /tmp/flow-gtk.json \
    && python3 -B -c 'import json,shutil; exe, = [v["executable"] for v in map(json.loads,open("/tmp/flow-gtk.json")) if v.get("executable") and v["target"]["name"] == "flow"]; shutil.copy(exe,"/qa/gtk-perf")' \
    && cargo build --locked --release -j2 -p flow-history --example bench_history

FROM test AS measurement
COPY --from=benchmark-tools /qa/gtk-perf /qa/gtk-perf
COPY --from=benchmark-tools /src/target/release/examples/bench_history /qa/bench_history
CMD ["bash","integration/measure.sh","profile","native"]
