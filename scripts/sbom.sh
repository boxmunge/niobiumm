#!/bin/sh
# Usage: sbom.sh <rust-target> <out-dir>
# Writes <out-dir>/niobiumm-<rust-target>.cdx.json: a CycloneDX SBOM of the
# normal (non-dev) dependency graph of the niobiumm binary for the target.
# Exit 0 on success; 1 naming the failed assertion; 2 on bad usage or a
# missing cargo-cyclonedx or jq.
set -u

PINNED=0.5.10

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <rust-target> <out-dir>" >&2
  exit 2
fi
target=$1
out_dir=$2
for tool in cargo jq cargo-cyclonedx; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "$tool is required" >&2
    exit 2
  fi
done

have=$(cargo cyclonedx --version 2>&1 | awk '{print $NF}')
if [ "$have" != "$PINNED" ]; then
  echo "cargo-cyclonedx $PINNED is required, found '$have'" >&2
  echo "install it: cargo install --locked cargo-cyclonedx --version $PINNED" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/.." && pwd) || exit 1
manifest=$root/crates/niobiumm/Cargo.toml
stem=sbom-gen-$$
generated=$root/crates/niobiumm/$stem.json
out=$out_dir/niobiumm-$target.cdx.json
# The tool writes one file per workspace member; remove them all on exit.
trap 'exit 130' INT TERM
trap 'rm -f "$root"/crates/*/"$stem".json' EXIT

mkdir -p "$out_dir" || exit 1
rm -f "$out"
# cargo-cyclonedx lists normal and build dependencies only, never dev ones.
# It writes beside each manifest, so move the file out and leave the tree clean.
cargo cyclonedx --manifest-path "$manifest" --format json --target "$target" \
  --override-filename "$stem" --quiet || {
  echo "cargo cyclonedx failed for $target" >&2
  exit 1
}
mv "$generated" "$out" || { echo "no SBOM produced at $generated" >&2; exit 1; }

fail=0
check() { # <description> <jq-filter returning true>
  if [ "$(jq -r "$2" "$out")" != "true" ]; then
    echo "assertion failed: $1" >&2
    fail=1
  fi
}
pkgid=$(cd "$root" && cargo pkgid -p niobiumm) && [ -n "$pkgid" ] || {
  echo "cargo pkgid -p niobiumm failed" >&2
  exit 1
}
version=$(printf '%s\n' "$pkgid" | sed 's/.*[#@]//; s/^niobiumm[@:]//')
check 'metadata.component.name is niobiumm' '.metadata.component.name == "niobiumm"'
check "metadata.component.version is $version" \
  ".metadata.component.version == \"$version\""
for c in rusqlite tokio nbm-signer; do
  check "components include $c" "[.components[].name] | index(\"$c\") != null"
done
for c in jsonwebtoken nbm-testkit tempfile; do
  check "components exclude dev-only $c" "[.components[].name] | index(\"$c\") == null"
done
[ "$fail" -eq 0 ] || { rm -f "$out"; exit 1; }
