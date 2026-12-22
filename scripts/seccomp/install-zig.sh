#!/bin/sh
# Installs zig and cargo-zigbuild exactly as the Dockerfile does, with the versions and
# hashes read from its ARG lines, so the native lane builds with the image's toolchain.
# Usage: install-zig.sh <amd64|arm64>. zig goes into ~/.cargo/bin (on the toolchain's PATH).
set -eu
die() { echo "install-zig: $*" >&2; exit 1; }
[ "$#" -eq 1 ] || die "usage: install-zig.sh <amd64|arm64>"
cd "$(dirname "$0")/../.."
arg() {
  v=$(sed -n "s/^ARG $1=\\(.*\\)\$/\\1/p" Dockerfile)
  [ -n "$v" ] || die "Dockerfile has no 'ARG $1=' line"
  printf '%s' "$v"
}
zig_version=$(arg ZIG_VERSION)
zigbuild_version=$(arg CARGO_ZIGBUILD_VERSION)
case $1 in
  amd64) zig_sha=$(arg ZIG_WHEEL_SHA256_AMD64) ;;
  arm64) zig_sha=$(arg ZIG_WHEEL_SHA256_ARM64) ;;
  *) die "unsupported arch '$1' (amd64 or arm64)" ;;
esac
venv=$HOME/.zig-venv
bin=$HOME/.cargo/bin
req=$(mktemp)
trap 'rm -f "$req"' EXIT
printf 'ziglang==%s --hash=sha256:%s\n' "$zig_version" "$zig_sha" > "$req"
python3 -m venv "$venv"
"$venv/bin/pip" install --no-cache-dir --require-hashes --only-binary=:all: --no-deps -r "$req"
mkdir -p "$bin"
ln -sf "$("$venv/bin/python" -c 'import os, ziglang; print(os.path.dirname(ziglang.__file__))')/zig" "$bin/zig"
"$bin/zig" version | grep -Fx "$zig_version" > /dev/null || die "zig is not $zig_version"
# Outside the repo: its rust-toolchain.toml would make rustup sync components.
cd /
cargo install --locked cargo-zigbuild --version "$zigbuild_version"
echo "zig $zig_version and cargo-zigbuild $zigbuild_version installed"
