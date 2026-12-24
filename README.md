# niobiumm

A small, passkey-only OpenID Connect provider written in Rust. It runs as three least-privilege roles (`front`, `signer`, `admin`) behind a reverse proxy, with realms, WebAuthn passkeys and no passwords.

- **Realm-native.** One instance serves many independent realms. Each realm has its own members, clients, keys, branding and database, and apps in a realm share single sign-on.
- **Passkeys only.** Membership is by invitation; there are no passwords and no email.
- **Login gate.** A forward-auth gate protects routes behind the reverse proxy with no app code.
- **Driven by a control plane.** Realms are provisioned declaratively over a local admin socket, described by the interface contract in `contract/`. The control plane today is boxmunge.

## Status

Pre-1.0 and under active development. The interface contract is versioned (contract 2.7, in `contract/v2/`) and the OIDC core, gate, snapshots and exports are in place. Expect changes before 1.0; breaking changes to the contract are made by publishing a new contract version.

## Build and test

The Rust toolchain is pinned in `rust-toolchain.toml`.

```sh
cargo build --workspace
cargo test -p <crate>        # targeted tests
cargo test --workspace --features test-hooks,containment-demo   # the full suite
```

The container image is built from the `Dockerfile` (see `deploy/compose.yaml` for how the three roles run). See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and style rules.

## Documentation

- `docs/spec.md`: the design specification.
- `docs/threat-model.md`: the threat model.
- `docs/decisions.md`: design decisions and their reasons.
- `contract/v2/`: the normative interface contract and JSON schemas, frozen by the SHA-256 manifest `contract/FROZEN.sha256`. Where the spec and the contract disagree, the contract wins.
- `SECURITY_REGRESSIONS.md`: the security regression checklist and the tests that cover it.

## Releasing

Besides green CI, a release commit needs a `seccomp` workflow run on that commit whose `measure` job passed (the nightly run, or a manual dispatch on that commit; a run that skipped `measure` does not count). Its drift step re-measures every role's syscalls and fails on any the committed lists lack: a dependency or toolchain change can add one on a path the per-PR container suite never reaches, and it would surface as `Operation not permitted` in production. It also fails on a committed line the fresh run did not reach, unless `deploy/seccomp/carry-over.txt` names it with a reason. On drift, take the lists from the run's `seccomp-x86_64` artifact into `deploy/seccomp/measured/` (never by hand), review any line only the in-process suites reached into `deploy/seccomp/inproc-only.txt`, run `sh scripts/seccomp-profiles.sh generate`, and re-run until it is green.

## Verifying an image

The image is reproducible: building the same commit gives the same digests, so anyone can check a published digest. With git, cargo, Docker (with buildx), tar and jq installed, check out the commit with a clean working tree and run:

```sh
sh scripts/repro-image.sh build linux/amd64,linux/arm64 image.tar
sh scripts/repro-image.sh digests image.tar
```

The first line is the image index digest; the others are each platform's manifest digest, which is what `docker pull` resolves to on that platform. They must equal the published ones. The script builds in a throwaway builder on the pinned BuildKit, with `SOURCE_DATE_EPOCH` set to the commit time and file timestamps rewritten to it, and without attestations. `sh scripts/repro-image.sh check linux/amd64` builds twice and fails if the digests differ. Every image build must pass `SOURCE_DATE_EPOCH` (`git log -1 --format=%ct`) and export with `rewrite-timestamp=true`; the Dockerfile refuses to build without it. The image also carries the label `org.opencontainers.image.revision` set to the full commit SHA, given on the build command line (`--label`), not in the Dockerfile. To check a published image built from an earlier tag, run this script from a newer checkout with `--ref`, which builds a clean temporary checkout of that tag: `sh scripts/repro-image.sh build --ref m5 linux/amd64,linux/arm64 image.tar`.

## Security and community

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Contributions are welcome under the [Code of Conduct](CODE_OF_CONDUCT.md); commits need a DCO sign-off.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
