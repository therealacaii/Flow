# Build Flow from source

[Русский](build.md)

To package Flow for macOS, install Xcode with Swift 6.2 or later, Go 1.27.5, Python 3.11 or later, uv and Rust 1.95.0 with Cargo and the Darwin target for your architecture. The rules library and the local traffic capture adapter use Rust. See also [Build Flow for Linux](../linux/build.en.md) and [Verify the origin of build files](quality/REPRODUCIBLE-BUILDS.en.md).

[Info.plist](../Packaging/Info.plist) sets the minimum macOS version to 15.0. The scripts verify SHA-256 digests for the CPython 3.12.16, mitmproxy_rs 0.12.16, sing-box 1.14.12 and Xray 26.12.22 archives. The `mitmproxy-macos` package in [requirements.lock](../Backend/requirements.lock) includes the vendor-signed Redirector. The app bundle includes licenses, source information and component inventories. See [Dependencies and verification limits](security/DEPENDENCIES.en.md).

Run these checks for the current architecture from the root of a clean checkout. Use a fresh absolute path for `Flow.app`. The script refuses to replace an existing app. The tests use the engines and Python interpreter in the new bundle. You can leave the app uninstalled and unopened.

```sh
(
set -e
export RUSTUP_TOOLCHAIN=1.95.0
export FLOW_TARGET_ARCH="$(uname -m)"
export FLOW_APP_OUTPUT="$PWD/build/qa-$FLOW_TARGET_ARCH/Flow.app"
export CARGO_PROFILE_DEV_BUILD_OVERRIDE_STRIP=none CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
FLOW_POLICY_ARCHIVE="$(bash Scripts/build-policy.sh "$FLOW_TARGET_ARCH")"
export FLOW_POLICY_ARCHIVE
./Scripts/build-app.sh
helpers="$FLOW_APP_OUTPUT/Contents/Helpers"
FLOWMETER_TEST_SING_BOX="$helpers/sing-box" FLOWMETER_TEST_XRAY_HELPERS="$helpers" \
  POTOK_TUNNEL_QA_CORE="$helpers/sing-box" POTOK_HAPP_SYNTHETIC_CORE="$helpers/sing-box" swift test --no-parallel
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -B -m unittest discover -s Backend
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -I -B Scripts/qa/upgrade-mac.py "$FLOW_TARGET_ARCH"
out="$(dirname "$FLOW_APP_OUTPUT")"
version="$(plutil -extract CFBundleShortVersionString raw Packaging/Info.plist)"
Scripts/package-release.sh "$FLOW_APP_OUTPUT" "$out"
bash Scripts/qa/verify-dmg.sh "$out/Flow-$version.dmg" "$FLOW_TARGET_ARCH" --static
if [ "$FLOW_TARGET_ARCH" = x86_64 ]; then
  test ! -d "$out/Flow-$version-x86_64.dmg"
  mv -n "$out/Flow-$version.dmg" "$out/Flow-$version-x86_64.dmg"
  test ! -e "$out/Flow-$version.dmg"
fi
)
```

`upgrade-mac.py` requires Git history that includes the 2.7.1 release commit (`c5b567f`). It opens temporary history and quota databases with the old and new code in turn. It leaves your data and Keychain untouched.

Without `FLOW_POLICY_ARCHIVE`, `swift test` checks the native Swift route preview. Linking the library enables the shared format and rule transfer menu tests. To use a prebuilt archive, set `FLOW_POLICY_ARCHIVE` to the absolute path of `libflow_policy.a` in place of the `build-policy.sh` assignment. Keep `libflow_policy.notices.txt` with the archive’s SHA-256 digest and `libflow_policy.cdx.json` beside it. You can build the shared rules code on Linux with the `aarch64-apple-darwin` and `x86_64-apple-darwin` targets installed.

### Check an Intel build on Apple silicon

Build one architecture at a time because SwiftPM shares a build products directory. Intel tests on Apple silicon require Rosetta. Install the Rust `x86_64-apple-darwin` target on the build machine unless you already have the library. Use a fresh output path for each build.

```sh
(
set -e
export RUSTUP_TOOLCHAIN=1.95.0
export FLOW_TARGET_ARCH=x86_64 FLOW_CROSS_TESTS=1
export CARGO_PROFILE_DEV_BUILD_OVERRIDE_STRIP=none CARGO_PROFILE_RELEASE_BUILD_OVERRIDE_STRIP=none
export FLOW_APP_OUTPUT="$PWD/build/Intel/Flow.app"
FLOW_POLICY_ARCHIVE="$(bash Scripts/build-policy.sh "$FLOW_TARGET_ARCH")"
export FLOW_POLICY_ARCHIVE
Scripts/build-app.sh
bash Scripts/qa/test-intel-mac.sh "$FLOW_APP_OUTPUT"
bash Scripts/qa/test-intel-mac.sh "$FLOW_APP_OUTPUT" release
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -B -m unittest discover -s Backend
"$FLOW_APP_OUTPUT/Contents/Resources/Backend/runtime/bin/python3" -I -B Scripts/qa/upgrade-mac.py x86_64
out="$(dirname "$FLOW_APP_OUTPUT")"
version="$(plutil -extract CFBundleShortVersionString raw Packaging/Info.plist)"
Scripts/package-release.sh "$FLOW_APP_OUTPUT" "$out"
bash Scripts/qa/verify-dmg.sh "$out/Flow-$version.dmg" "$FLOW_TARGET_ARCH" --static
test ! -d "$out/Flow-$version-x86_64.dmg"
mv -n "$out/Flow-$version.dmg" "$out/Flow-$version-x86_64.dmg"
test ! -e "$out/Flow-$version.dmg"
)
```

For an offline build, point `FLOW_MAC_ASSETS` to a directory containing the CPython archive for the target architecture and one `mitmproxy-macos` wheel. Set `FLOW_ENGINE_CACHE` to the absolute path of the directory containing both engine source archives. Even with a custom cache, the script looks for the license at `.build/vpn-engine-check/GPL-3.0.txt` relative to the project root. Put `mitmproxy_rs-0.12.16.tar.gz` in `FLOW_CAPTURE_CACHE`. Prepare the pinned Go, Cargo and SwiftPM dependencies. Some scripts try to download missing archives over HTTPS. To reproduce the build offline, use populated caches in an isolated environment.

`Scripts/qa/verify-dmg.sh` mounts the image read-only and checks the version, build number, architecture, signature, helper hashes and Rust symbols in the main executable. `--trusted-runtime` runs Python from the image. Use it only for a trusted build after the static check.

### Signing and macOS permissions

By default, the script builds for the current Mac’s architecture and signs the app locally. Both local 2.7.2 (58) images contain ad hoc signed apps and lack Apple notarization. To build Flow with one-time authorization for the system VPN, set `FLOW_SIGNING_IDENTITY` to the Developer ID Application identity installed in Keychain. Keep the bundle ID unchanged across upgrades to retain access to the existing VPN profile key.

For public distribution, the script also signs the embedded Python interpreter and its loadable libraries. After packaging, submit the image for notarization using your developer account and staple the ticket to it. Before publishing, check installation on a clean Mac with the default Gatekeeper policy and verify that the persistent helper registers.

The interface uses SwiftUI and AppKit. [Apple materials](https://developer.apple.com/design/human-interface-guidelines/materials) · [NWPathMonitor](https://developer.apple.com/documentation/network/nwpathmonitor) · [mitmproxy Local Capture](https://docs.mitmproxy.org/stable/concepts/modes/#local-capture)

The nightly network test uses a dedicated Apple silicon runner labeled `flow-qa` and a powered-off guest named `flow-killswitch-qa`. Set the repository variable `FLOW_TART` to the absolute path of the Tart wrapper and enable the job with `FLOW_TART_ENABLED=true`. The workflow runs code only from the default branch.

If you have a Developer ID Application identity, package the signed build as a DMG. Set `FLOW_DMG` to the finished image path and `FLOW_NOTARY_PROFILE` to the name of your saved notarytool profile. Run the first command and wait for `Accepted` before running the others:

```sh
xcrun notarytool submit "$FLOW_DMG" --keychain-profile "$FLOW_NOTARY_PROFILE" --wait
xcrun stapler staple "$FLOW_DMG"
xcrun stapler validate "$FLOW_DMG"
hdiutil verify "$FLOW_DMG"
```

Staple only after acceptance. For the temporary ad hoc helper, the hashes reside in the same app bundle. For managed distribution, use Developer ID and the persistent signed service.

## macOS compatibility on Apple silicon

The published `Flow-2.5.22.dmg` requires macOS 26.0. In that image the arm64 binaries `FlowMeter`, `FlowVPNService`, `FlowVPNHost` and `sing-box` specify `26.0` as their minimum OS version. `xray` specifies `13.0`. Changing `LSMinimumSystemVersion` alone is insufficient.

Version 2.6.0 supports macOS 15 Sequoia as its minimum. On macOS 15.8.2 the app launched from the DMG, and tests passed with the bundled VPN engines and the Python limits component. The interface uses system button styles on Sequoia and Liquid Glass from macOS 26 onward. A trial build for Sonoma compiled, but its behavior on macOS 14 remains untested.

Startup of the local 2.7.2 (58) build on macOS 15 and 26 remains untested. See [Compatibility](quality/COMPATIBILITY.en.md).

After the first example on Apple silicon, run `xcrun vtool -show-build build/qa-arm64/Flow.app/Contents/Helpers/sing-box` and look for `minos`. This is the loader’s lower bound. You still need to test the installed app on the target macOS version.

## Publishing to GitHub Releases

In the version PR, change `CFBundleShortVersionString` and increment `CFBundleVersion` in `Packaging/Info.plist`. [GitHub Actions](../.github/workflows/check.yml) runs checks after the merge to `main`. To prepare a draft, start a separate manual run from `main` with the exact version in `draft_version`. The prerequisite jobs must pass. The owner decides separately whether to publish using the [release checklist](quality/RELEASE-CHECKLIST.en.md).

To publish a reviewed draft, dispatch the same workflow from `main` with the same version and `publish_digest`. This is the SHA-256 of a 21-line manifest sorted under `LC_ALL=C`. Each line contains a digest, two spaces, a filename and a newline. Compare it with `Draft manifest SHA-256` in the job summary. Publication rechecks files, attestations and the commit without rebuilding.

`package-release.sh` takes the app path and output directory. It creates `Flow-X.Y.Z.dmg` for both architectures. Keep the images in separate directories. After verification, the examples above keep that name for Apple silicon and rename the Intel image to `Flow-X.Y.Z-x86_64.dmg`. If a file already has that name, `mv -n` leaves both files in place and `test` makes the block fail. Update the manifest paths after renaming and verify the hashes. See [Prepare a report](reports/README.en.md).
