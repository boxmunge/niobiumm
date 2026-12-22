# syntax=docker/dockerfile:1.29.0@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM --platform=$BUILDPLATFORM rust:1.100.0-trixie@sha256:e84068000361bf3d4a5ba2b7647f62893528b1eb9f847d7a23b493f5ce8ea254 AS build

# Accepted gaps, all confined to this build stage (nothing here reaches the
# final image): cargo-zigbuild is version-pinned and installed with
# `cargo install --locked` (crates.io checksums), the rustup target downloads
# are manifest-verified, and python3-venv comes from Debian apt.
# The image's own toolchain is used as is, so rustup does not fetch the
# components named in rust-toolchain.toml.
ENV RUSTUP_TOOLCHAIN=1.98.1

ARG BUILDARCH

# zig comes from the ziglang PyPI wheels, pinned by version and hash (one hash
# per build architecture). 0.17.1 was uploaded on 2026-11-05.
ARG ZIG_VERSION=0.17.1
ARG ZIG_WHEEL_SHA256_AMD64=ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54
ARG ZIG_WHEEL_SHA256_ARM64=b7c5f02fccd40f89b999ee16a1f5ddced56e6182370f8affe494bcf8a28cf07e
ARG CARGO_ZIGBUILD_VERSION=0.24.1

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3-venv \
 && rm -rf /var/lib/apt/lists/*

RUN case "$BUILDARCH" in \
      amd64) zig_sha="$ZIG_WHEEL_SHA256_AMD64" ;; \
      arm64) zig_sha="$ZIG_WHEEL_SHA256_ARM64" ;; \
      *) echo "unsupported BUILDARCH: $BUILDARCH" >&2; exit 1 ;; \
    esac \
 && printf 'ziglang==%s --hash=sha256:%s\n' "$ZIG_VERSION" "$zig_sha" > /tmp/zig-requirements.txt \
 && python3 -m venv /opt/zig-venv \
 && /opt/zig-venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps -r /tmp/zig-requirements.txt \
 && ln -s "$(/opt/zig-venv/bin/python -c 'import os, ziglang; print(os.path.dirname(ziglang.__file__))')/zig" /usr/local/bin/zig \
 && zig version | grep -Fx "$ZIG_VERSION" \
 && rm /tmp/zig-requirements.txt

RUN cargo install --locked cargo-zigbuild --version "${CARGO_ZIGBUILD_VERSION}" \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl

# Per-build arguments come after the tool installs so those layers are shared
# across target architectures.
ARG TARGETARCH
ARG NBM_VERSION
# The commit time (`git log -1 --format=%ct`). BuildKit stamps it as the image's `created`
# time and, with the exporter's rewrite-timestamp=true, as every file's mtime, so the same
# commit always gives the same image digest (scripts/repro-image.sh).
ARG SOURCE_DATE_EPOCH
ARG CARGO_PROFILE=release
ARG CARGO_FEATURES=

# The binary would otherwise carry the cargo home's registry paths, which depend on the
# cargo version and the image layout rather than on the source.
ENV RUSTFLAGS="--remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/src=/niobiumm"

WORKDIR /src
COPY . .

RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,id=niobiumm-target-${TARGETARCH},sharing=locked \
    case "$TARGETARCH" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && case "$CARGO_PROFILE" in \
      release) out_dir=release ;; \
      dev) out_dir=debug ;; \
      *) echo "CARGO_PROFILE must be release or dev, got: $CARGO_PROFILE" >&2; exit 1 ;; \
    esac \
 && if [ -z "$NBM_VERSION" ]; then echo "NBM_VERSION is required" >&2; exit 1; fi \
 && if ! [[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]]; then \
      echo "SOURCE_DATE_EPOCH must be the commit time in seconds (git log -1 --format=%ct), got: '$SOURCE_DATE_EPOCH'" >&2; exit 1; \
    fi \
 && pkgid=$(cargo pkgid -p niobiumm) \
 && pkg_version=${pkgid##*[#@]} \
 && if [ "$NBM_VERSION" != "$pkg_version" ]; then \
      echo "NBM_VERSION ($NBM_VERSION) differs from the workspace version ($pkg_version)" >&2; exit 1; \
    fi \
 && target="${arch}-unknown-linux-musl" \
 && features=() \
 && if [ -n "$CARGO_FEATURES" ]; then features=(--features "$CARGO_FEATURES"); fi \
 && cargo zigbuild --locked -p niobiumm --profile "$CARGO_PROFILE" --target "$target" "${features[@]}" \
 && mkdir /out \
 && cp "target/${target}/${out_dir}/niobiumm" /out/niobiumm \
 && scripts/check-static-binary.sh /out/niobiumm "$arch" \
 && install -D -m 0444 LICENSE /out/doc/niobiumm/LICENSE \
 && chmod 0555 /out/doc/niobiumm \
 && touch -d "@$SOURCE_DATE_EPOCH" /out/niobiumm /out/doc/niobiumm/LICENSE /out/doc/niobiumm

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG NBM_VERSION
ARG CARGO_PROFILE=release
ARG CARGO_FEATURES=
ARG NBM_BUILD_PROFILE=${CARGO_PROFILE/dev/test}
ARG NBM_BUILD_FEATURES=${CARGO_FEATURES:+test}

LABEL org.opencontainers.image.version="${NBM_VERSION}" \
      niobiumm.contract="2" \
      niobiumm.build="${NBM_BUILD_FEATURES:-${NBM_BUILD_PROFILE}}" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build --chmod=0555 /out/niobiumm /niobiumm
# The files carry the commit time: rewrite-timestamp only clamps newer mtimes, so a
# checkout older than the commit would otherwise leak its own time into the layer.
# /usr/share/doc/niobiumm/LICENSE keeps the build stage's modes (directory 0555,
# file 0444): a --chmod here would also apply to the directory and lock out the nonroot user.
COPY --from=build /out/doc/ /usr/share/doc/
ENTRYPOINT ["/niobiumm"]
