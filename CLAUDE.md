# Working in niobiumm

A small, passkey-only OpenID Connect provider in Rust. Three roles from one binary (`front`, `signer`, `admin`); see `README.md`, `docs/spec.md` and `CONTRIBUTING.md`.

## Layout
- `crates/`: `niobiumm` (the binary), `nbm-front`, `nbm-signer`, `nbm-admin`, `nbm-store`, `nbm-journal`, `nbm-jws`, `nbm-proto`, `nbm-types`, `nbm-testkit`.
- `contract/`: the normative interface contract and JSON schemas. `docs/`: spec, threat model, decisions. `scripts/`: CI gates and checks. `fuzz/`, `conformance/`, `e2e/`, `deploy/`.

## Build and test
- `cargo build --workspace`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --features test-hooks,containment-demo -- -D warnings`.
- Run targeted tests (`cargo test -p <crate> <filter>`). CI runs the full suite, plus the fuzz, container and conformance jobs.
- `sh scripts/pre-push.sh` before every push; push once per PR, when it is ready.

## Contract
- `contract/v2/` is normative and frozen: `contract/FROZEN.sha256` pins every file's SHA-256 and the `contract_vectors` test checks it. Any change is a new contract version: update the contract's version notes and the manifest in the same commit. When the contract and `docs/spec.md` conflict, the contract wins.
- Every error carries `{code, field, message, fix}`. No fallbacks that hide problems: fail noisily.

## Code
- `#![forbid(unsafe_code)]` everywhere. Clippy lints in `Cargo.toml` are errors outside tests.
- Source files: 650 lines soft limit, 900 hard limit (`scripts/check-file-length.sh`).
- `nbm-front` must not depend on `nbm-signer` or `nbm-journal`, and must not write configuration or witness files (`scripts/check-deps-boundary.sh`).
- The `test-hooks` and `containment-demo` features are for debug builds only; a release build refuses them.
- The previous project name and its shorthand must not appear in any tracked path or file (`scripts/check-old-names.sh`; exemptions in `scripts/old-names-allowlist.txt`, each with a reason).
- CI actions are pinned to full commit SHAs and base images to digests (`scripts/check-ci-config.sh`).
- Examples use `example.com`. Commits are signed off (`git commit -s`).
