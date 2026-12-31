#!/usr/bin/env python3
"""Install checksum-pinned build and audit tools in a private job directory."""
import argparse
import hashlib
import io
from pathlib import Path
import platform
import subprocess
import tarfile


# Release checksums obtained from the upstream GitHub release assets.
TOOLS = {
    "actionlint": (
        "rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_{go}.tar.gz",
        "325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6",
        "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"),
    "shellcheck": (
        "koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.{arch}.tar.gz",
        "67c620344c90f87fe229844d537bc45499c9e6bb93efeb136d0ccf05b6f51aed",
        "11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e"),
    "gitleaks": (
        "gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_{short}.tar.gz",
        "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
        "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
    "cargo-audit": (
        "rustsec/rustsec/releases/download/cargo-audit%2Fv0.23.0/cargo-audit-{arch}-unknown-linux-gnu-v0.23.0.tgz",
        "00eff3158429b9629abe8748e971f29f99ee53d4cff54a25072cbb15167bdda8",
        "b77993532b253fcbf550996d7716465ec3d734d4e74e7f87bfb65a19add0fb59"),
    "cargo-deny": (
        "EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-{arch}-unknown-linux-musl.tar.gz",
        "7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d",
        "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c"),
    "uv": (
        "astral-sh/uv/releases/download/0.14.0/uv-{arch}-unknown-linux-gnu.tar.gz",
        "8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef",
        "5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9"),
}


MAC_UV = {
    "arm64": ("aarch64", "9f29a3f22aff771cb5695eb5e3f77e359177e6d09ea0278b0aa3928ec6b63fb1"),
    "x86_64": ("x86_64", "07fdb9ee2c47f75a690aa112499a47795d16f4d4c6003e1fb039d129a7f75f45"),
}


def install(name, directory):
    arch = platform.machine()
    if platform.system() == "Darwin" and arch in MAC_UV and name == "uv":
        cpu, expected = MAC_UV[arch]
        url = f"https://github.com/astral-sh/uv/releases/download/0.14.0/uv-{cpu}-apple-darwin.tar.gz"
    else:
        if platform.system() != "Linux" or arch not in ("aarch64", "x86_64"):
            raise SystemExit("Use ARM64 or x86_64 Linux for audit tools")
        pattern, arm, x86 = TOOLS[name]
        url = "https://github.com/" + pattern.format(arch=arch, go="arm64" if arch == "aarch64" else "amd64",
                                                      short="arm64" if arch == "aarch64" else "x64")
        expected = arm if arch == "aarch64" else x86
    archive = subprocess.check_output(["curl", "--disable", "--fail", "--silent", "--show-error",
        "--location", "--proto", "=https", "--proto-redir", "=https", "--retry", "3",
        "--max-filesize", str(96 << 20), "--max-time", "180", url])
    if hashlib.sha256(archive).hexdigest() != expected:
        raise SystemExit(f"Unverified {name} download")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as src:
        entry, = [e for e in src if e.isfile() and Path(e.name).name == name]
        if not 0 < entry.size <= 200 << 20:
            raise SystemExit(f"Invalid {name} archive")
        # No archive-controlled paths or permissions are used.
        target = directory / name
        with target.open("xb") as out:
            out.write(src.extractfile(entry).read())
        target.chmod(0o755)
    print(f"{name}: verified {arch}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("tools", nargs="+", choices=sorted(TOOLS))
    args = parser.parse_args()
    args.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for tool in args.tools:
        install(tool, args.directory)
