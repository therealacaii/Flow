# Verify and reproduce Flow builds

[Русский](REPRODUCIBLE-BUILDS.md) · [Dependency inventory](../security/DEPENDENCIES.en.md) · [Testing](TESTING.en.md)

## Verify a download from public release 2.7.2 (59)

[v2.7.2](https://github.com/therealacaii/Flow/releases/tag/v2.7.2) includes Flow 2.7.2 (59) for macOS and experimental Linux 0.1.0-2 packages for isolated testing only. GitHub Actions used the same commit for the [build](https://github.com/therealacaii/Flow/actions/runs/53206498870) and [publication](https://github.com/therealacaii/Flow/actions/runs/53215698820).

1. In your downloads directory, set `FILE` to the name of the file you want to check. Compare its SHA-256 digest with the matching entry on the release page, which lists all 21 files. [checksums.sha256](https://github.com/therealacaii/Flow/releases/download/v2.7.2/checksums.sha256) covers only the 18 installers. If the digest differs, do not open the file.
2. Verify the attestation with GitHub CLI. The command contacts GitHub and checks that the file came from the specified commit and workflow. An attestation does not establish publisher identity.

```bash
FILE=Flow-2.7.2.dmg
shasum -a 256 "$FILE"
gh attestation verify "$FILE" --repo therealacaii/Flow \
  --source-digest be2a1c671b3e789ba5e8da1badc39681532d8265 \
  --signer-workflow therealacaii/Flow/.github/workflows/check.yml
```

On Linux, you can use `sha256sum` in place of `shasum -a 256`. Repeat the checks for the manifest itself, the [SBOM](https://github.com/therealacaii/Flow/releases/download/v2.7.2/sbom.cdx.json) and the [report archive](https://github.com/therealacaii/Flow/releases/download/v2.7.2/Flow-report-2.7.2-59.zip). Open `2.7.2-59/index.html` in the extracted archive.

All 16 DEB and RPM packages matched byte for byte across the [`main` run](https://github.com/therealacaii/Flow/actions/runs/53197514297) and the release build of the same commit. Byte-identical DMG rebuilds remain unverified.

## Local candidate 2.7.2 (58)

Steps 1–4 below apply only to the local macOS 2.7.2 (58) and Linux 0.1.0-2 kit. All 16 Linux packages matched in two separate experiments: repacking the existing binaries and recompiling with empty build directories. Both original Mac images, their copies and their contents were verified.

## 1. Check provenance

Obtain the [SHA-256 manifest](../reports/2.7.2-58/checksums.sha256) from a trusted source. Check the build identifier, name, architecture and size against the [report](../reports/2.7.2-58/report.json). Replacing a file and its adjacent manifest together would defeat a comparison confined to that kit.

The build 58 source snapshot includes changes on top of `ded53466b3bcb8b0dda0dcae8fc441d2aef4f77a`. Building the base commit alone produces a different result. From the root of your source tree, run:

```bash
python3 -B Scripts/reports/generate.py --source
```

Compare `source_sha256` and `scope`. The [generator](../../Scripts/reports/generate.py) sorts relative paths of tracked and new non-ignored files in scope. For each file it feeds the path bytes, a zero byte, `x` for an executable or `-` otherwise, and the 32-byte SHA-256 of the contents into SHA-256. This describes files at report time. It excludes external tools and package caches.

For a kit without `.git`, open `review`. The `--verify` command below uses `--sources .` to check each entry in `source.inventory`, including its executable flag. Use an extractor that preserves Unix permissions. Repeating the previous-version experiments requires separate Git history through 2.7.1.

The local build 58 kit has no GitHub attestation. See the [release checklist](RELEASE-CHECKLIST.en.md) for distribution requirements.

## 2. Compare downloads before installation

From the repository root, set `FLOW_ARTIFACTS` to the absolute path of the unpacked kit’s `artifacts` directory. The first command checks the report and the exact set of 18 files. Expect `OK` for each file from the second check.

```bash
python3 -B Scripts/reports/generate.py --verify Docs/reports/2.7.2-58 --artifacts "$FLOW_ARTIFACTS" --sources .
manifest="$PWD/Docs/reports/2.7.2-58/checksums.sha256"
(cd "$FLOW_ARTIFACTS" && shasum -a 256 -c "$manifest")
```

On Linux, `sha256sum --strict -c` can replace `shasum -a 256 -c`. For a single file use `sha256sum "$FILE"` or `shasum -a 256 "$FILE"`. On mismatch, do not open the image or install the package.

### Mac

After matching the digests, use macOS and the corresponding source version. The [script](../../Scripts/qa/verify-dmg.sh) mounts each image read-only, checks for `Flow.app` and a link to `/Applications`, and rejects unexpected files at the volume root. Inside the app it checks version, build, minimum OS, Mach-O slices, app and helper signatures, hashes, help, shared library symbols and local paths.

```bash
bash Scripts/qa/verify-dmg.sh "$FLOW_ARTIFACTS/macOS/Flow-2.7.2.dmg" arm64 --static
bash Scripts/qa/verify-dmg.sh "$FLOW_ARTIFACTS/macOS/Flow-2.7.2-x86_64.dmg" x86_64 --static
```

`--trusted-runtime` runs the embedded interpreter. Use it only with your own trusted image in an isolated environment. The apps have ad hoc signatures without notarization. The third-party Redirector signature covers that component alone.

### Linux

Inspect metadata on a separate Linux test system without installing the files. For ARM64:

```bash
dpkg-deb -f "$FLOW_ARTIFACTS/Linux/arm64/flow_0.1.0-2_arm64.deb" Package Version Architecture
rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n' "$FLOW_ARTIFACTS/Linux/arm64/flow-0.1.0-2.aarch64.rpm"
python3 -B Scripts/security/inventory.py packages "$FLOW_ARTIFACTS/Linux/arm64"
```

Expect `flow`, `0.1.0-2`, and either `arm64` or `aarch64`. For x86_64, the labels are `amd64` in DEB and `x86_64` in RPM. Local packages are unsigned. Distribution needs signed packages or a signed manifest with an independently authenticated key.

The last command needs `dpkg-deb`, `rpm` and `rpm2cpio`. It reads all eight files including their headers, then checks the uncompressed payloads, DEB control files and RPM scriptlets without running installation scripts. Compare names and digests against [the recorded checks](../reports/2.7.2-58/supporting/builds.json). The path scan looks for known home and temporary directory patterns. It does not expand nested archives.

## 3. Rebuild

For macOS, follow the [build instructions](../build.en.md) with a fresh `FLOW_APP_OUTPUT` per architecture. Record Xcode, SDK, Swift, Go, Rust and Python versions and all source archive digests. After signing, regenerate the inventory with `Scripts/security/inventory.py mac`. Compare architecture, version, inventory, applied patches and payload. Signing, timestamps and the DMG filesystem can affect the final bytes.

For Linux, repeat the [build](../../linux/build.en.md) on the pinned Debian 12 base with Rust 1.95.0 and Go 1.27.5. On a BuildKit host, run the following from the project root with two fresh destinations. The second run disables layer reuse.

```bash
docker build --target evidence --output type=local,dest=build/first -f linux/Dockerfile .
docker build --no-cache --target evidence --output type=local,dest=build/second -f linux/Dockerfile .
manifest="$PWD/build/first.sha256"
(cd build/first/packages && sha256sum ./*.deb ./*.rpm > "$manifest")
(cd build/second/packages && sha256sum --strict -c "$manifest")
```

To repack without compiling again in a prepared Bookworm environment, set `ARCH=arm64` or `ARCH=amd64` and use a new output directory:

```bash
SOURCE_DATE_EPOCH=1797513523 bash Packaging/linux/package.sh \
  "$ARCH" "$PWD/build/first/staging/$ARCH" "$PWD/build/repack"
(cd build/repack && sha256sum --strict -c "$manifest")
```

The [local experiment](../reports/2.7.2-58/supporting/builds.json) used the `toolchain` stage of the [Dockerfile](../../linux/Dockerfile) without BuildKit. Separate disposable offline containers first rebuilt sing-box and Xray with an empty `GOCACHE`. The `flowd` changes left those engine hashes unchanged. The final Rust and C rebuild used those same engine archives, an empty `target`, 172 verified Cargo archives and a fixed packaging clock. The x86_64 build used the lab’s cross compiler and target libraries. All six executables and four DEB/RPM pairs matched per architecture. The first separate repack stopped before creating packages because the container lacked `linux/engines`. With all inputs present, repacking reproduced the same 16 packages.

The result applies to this toolchain. APT and DNF package versions can change when repositories update. The local build 58 experiment excluded independent builds on other hardware and verification of the full Dockerfile stage graph in GitHub Actions.

## 4. Investigate differences

Start with the SHA-256 values for the six programs and their [SBOM](../reports/2.7.2-58/sbom.cdx.json). If programs match, compare payloads, permissions, installation scripts, metadata, packaging clock and `dpkg-deb` and `rpmbuild` versions. If programs differ, check compilers, flags, target ABI, lockfiles, module archives and patches. Retain both runs under distinct names and investigate before changing any reference digest.
