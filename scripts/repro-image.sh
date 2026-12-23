#!/bin/sh
# Reproducible image builds: the same commit always gives the same image digests.
#
# Usage:
#   repro-image.sh build [--ref <ref>] <platforms> <oci-tar>
#                                               build the committed tree, or with --ref a clean
#                                               temporary checkout of <ref> (a tag such as m5),
#                                               into an OCI tarball
#   repro-image.sh digests <oci-tar>            print the index digest and each platform's
#                                               manifest digest, one "<name> <digest>" per line
#   repro-image.sh check <platforms>            build twice in two fresh builders and fail
#                                               unless the digests match
#
# build runs in a throwaway buildx builder on the pinned BuildKit below (the image CI pins),
# with SOURCE_DATE_EPOCH set from the commit time, file timestamps rewritten to it, and no
# attestations. The builder and its cache are removed on exit, so every build is cold.
# Exit 0 on success; 1 naming the failed assertion; 2 on bad usage or a missing tool.
set -u

BUILDKIT=moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c

usage() {
  echo "usage: $0 build [--ref <ref>] <platforms> <oci-tar> | digests <oci-tar> | check <platforms>" >&2
  exit 2
}

need() {
  for tool in "$@"; do
    command -v "$tool" >/dev/null 2>&1 || { echo "$tool is required" >&2; exit 2; }
  done
}

root=$(cd "$(dirname "$0")/.." && pwd) || exit 1

build() {
  ref=
  if [ "${1:-}" = "--ref" ]; then
    [ $# -eq 4 ] || usage
    ref=$2
    shift 2
  fi
  [ $# -eq 2 ] || usage
  platforms=$1
  case $2 in /*) out=$2 ;; *) out=$PWD/$2 ;; esac
  need git cargo docker
  cd "$root" || exit 1
  builder=nbm-repro-$$
  src=$root
  tmp=
  # The builder is ours alone: removing it removes its cache with it. A --ref checkout is ours too.
  trap 'docker buildx rm --force "$builder" >/dev/null 2>&1; [ -z "$tmp" ] || git -C "$root" worktree remove --force "$tmp" >/dev/null 2>&1' EXIT
  trap 'exit 130' INT TERM
  if [ -n "$ref" ]; then
    commit=$(git rev-parse --verify --quiet "$ref^{commit}") \
      || { echo "FAIL: $ref is not a commit in this repository; fetch it first" >&2; exit 1; }
    tmp=$(mktemp -d) || exit 1
    rmdir "$tmp" || exit 1
    git worktree add --quiet --detach "$tmp" "$commit" || exit 1
    src=$tmp
  else
    # The build context is the working tree: it must be exactly the commit.
    dirty=$(git status --porcelain --untracked-files=normal) || exit 1
    if [ -n "$dirty" ]; then
      echo "FAIL: the working tree differs from HEAD, so the image would not be the commit's:" >&2
      printf '%s\n' "$dirty" >&2
      exit 1
    fi
    commit=$(git rev-parse HEAD) || exit 1
  fi
  epoch=$(git -C "$src" log -1 --format=%ct) || exit 1
  pkgid=$(cd "$src" && cargo pkgid -p niobiumm) || exit 1
  version=${pkgid##*[#@]}
  docker buildx create --name "$builder" --driver docker-container \
    --driver-opt "image=$BUILDKIT" --bootstrap >/dev/null || exit 1
  docker buildx build --builder "$builder" --platform "$platforms" \
    --build-arg "NBM_VERSION=$version" --build-arg "SOURCE_DATE_EPOCH=$epoch" \
    --label "org.opencontainers.image.revision=$commit" \
    --provenance=false --sbom=false \
    --output "type=oci,dest=$out,rewrite-timestamp=true" "$src" || exit 1
}

digests() {
  tar=$1
  need tar jq
  [ -f "$tar" ] || { echo "FAIL: $tar does not exist" >&2; exit 1; }
  index=$(tar -xOf "$tar" index.json | jq -er '.manifests | if length == 1 then .[0].digest else error("index.json must list one image") end') \
    || { echo "FAIL: $tar has no single image in index.json" >&2; exit 1; }
  echo "image $index"
  # A multi-platform build is an image index: list each platform's manifest digest.
  tar -xOf "$tar" "blobs/sha256/${index#sha256:}" | jq -r '
    if .mediaType == "application/vnd.oci.image.index.v1+json" then
      .manifests[] | "\(.platform.os)/\(.platform.architecture) \(.digest)"
    elif .mediaType == "application/vnd.oci.image.manifest.v1+json" then empty
    else error("unexpected media type: \(.mediaType)") end' \
    || { echo "FAIL: cannot read the image in $tar" >&2; exit 1; }
}

check() {
  platforms=$1
  dir=$(mktemp -d) || exit 1
  trap 'rm -rf "$dir"' EXIT
  for run in a b; do
    (build "$platforms" "$dir/$run.tar") || exit 1
    digests "$dir/$run.tar" > "$dir/$run.digests" || exit 1
  done
  if ! diff "$dir/a.digests" "$dir/b.digests"; then
    echo "FAIL: two builds of $(git -C "$root" rev-parse HEAD) gave different digests" >&2
    exit 1
  fi
  cat "$dir/a.digests"
  echo "image reproducible"
}

[ "$#" -ge 1 ] || usage
cmd=$1
shift
case "$cmd" in
  build) build "$@" ;;
  digests) [ "$#" -eq 1 ] || usage; digests "$1" ;;
  check) [ "$#" -eq 1 ] || usage; check "$1" ;;
  *) usage ;;
esac
