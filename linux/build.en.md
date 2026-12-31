# Build and test Flow for Linux

[Русский](build.md)

Build from the project root on Linux or in containers. You need Docker with BuildKit, Debian Bookworm and Ubuntu 24.04 images, and access to dependency repositories during the build. Run the installation commands and network checks below in disposable containers on a test machine.

## Native build

Run the same commands on ARM64 and x86_64 with a fresh output directory. `linux/Dockerfile.dockerignore` limits the build context. The Dockerfile uses Rust 1.95 and Go 1.27.5, checks formatting, runs Clippy and Rust tests, and builds the services, client and two engines.

```bash
docker build --target packages --output type=local,dest=build/linux/packages -f linux/Dockerfile .
docker build --target test -t flow-test -f linux/Dockerfile .
```

Expect four DEBs and four RPMs per architecture: `flow`, `flow-headless`, `flow-ui`, `flow-xray`. The script checks the ELF architecture, dynamic loader, glibc symbol versions up to 2.36, package files and permissions. The CycloneDX inventory includes executable hashes.

In a prepared Linux environment, the equivalent packaging command is:

```bash
bash linux/build.sh "$(dpkg --print-architecture)" "$PWD/build/linux"
```

`linux/build.sh` accepts `arm64` or `amd64` as the target. Cross-compilation requires the corresponding Rust target, GCC, binutils, target system headers and libraries for GTK, libadwaita and systemd. `flowd` bundles SQLite through `libsqlite3-sys`. `FLOW_CROSS_PC` sets the `pkg-config` paths for the target ABI. To repackage with `FLOW_PREBUILT_ENGINES`, place `sing-box`, `xray`, `engines.sha256` and `notices/` from a verified `linux/engines/build.sh` build in the architecture subdirectory. Verify the origin of the input files separately.

## Installation and local transfers

Run each check in a fresh container with external networking disabled. The first command checks the installed DEB, user IPC, quotas, GTK and a temporary keyring. The second uses local protocol servers and its own test certificate.

```bash
docker run --rm --network none --security-opt no-new-privileges -e FLOW_CANCEL_RUNS=100 flow-test
docker run --rm --network none --security-opt no-new-privileges flow-test bash integration/protocols.sh
```

`linux/integration/package.sh` checks installation, refusal to uninstall while the service is busy, reinstallation and preservation of test data. `linux/integration/components.sh` accepts paths to `flow-headless`, `flow-ui` and `flow-xray` in that order. The check opens a TCP connection and removes the UI before the connection ends. Both scenarios require a container with dependencies installed and no existing Flow installation.

## System tunnel

Use only an isolated Linux test environment with `/dev/net/tun` available. Traffic may go directly to the network before the filter is in place. The container has no external network, mounted user directories or access to the host system bus. A local test server receives all traffic. Keep the container separate from the host network namespace.

```bash
isolated=(--rm --network none --dns 127.0.0.53 --cap-add NET_ADMIN --device /dev/net/tun --security-opt no-new-privileges)
docker run "${isolated[@]}" flow-test timeout 180 sh tests/failures.sh
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --check-policy --race --link --pause
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --ipv6 --gateway --check-policy
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --helper-restart
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --firewall-event
docker run "${isolated[@]}" flow-test timeout 150 python3 -B integration/tunnel.py --system --vless-udp --check-policy --strict-request
```

Check the exit code, `PASS` and `Timing:` messages, outbound traffic at an independent receiver and restoration of the initial network state. The `--strict-request` flag checks the interval from the connect request to `offline`, including the authorization prompt. Without it, the test separately reports direct LLMNR packets if the fixture confirmed the filter was still absent after receiving them. In that case the strict criterion fails even if the check passed while the filter was installed. [CI](../.github/workflows/linux.yml) also checks authorization denial, cancellation, restart, filter loss and HTTPS verification expiry.

The container shares the host kernel. Stable support requires separate runs on native machines of both architectures with normal user login, OS startup, interactive polkit and default security policies.
