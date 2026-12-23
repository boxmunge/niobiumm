# Contributing to niobiumm

Thanks for helping. niobiumm is a small, security-sensitive identity provider, so changes are reviewed carefully and kept deliberately small. Please read `README.md`, `docs/spec.md` and the contract in `contract/` first; the contract is normative.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and do not open a public issue.

## Build and test

The toolchain is pinned in `rust-toolchain.toml` (rustup picks it up automatically).

```sh
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features test-hooks,containment-demo -- -D warnings
cargo test -p <crate> <filter>        # targeted tests while you work
cargo test --workspace --features test-hooks,containment-demo   # the full suite
```

While you work, run the tests of the crates you touched. CI runs the full suite and the heavier jobs (fuzz build, container tests, the OpenID conformance suite), so you do not need to run those locally.

## Before every push

Run the local gate, and push only when it passes:

```sh
export NBM_DENYLIST=<path to the denylist file>
sh scripts/pre-push.sh
```

It runs what CI's fast jobs run, with the same flags and features: `cargo fmt --check`, clippy with `-D warnings`, the unit tests, the contract checks, the release feature guard, the budget, CI-config, dependency-boundary and file-length checks, the denylist scan, the old-names guard, and `actionlint` on any workflow changed since `origin/main`. It prints one line per check and exits non-zero if any failed. The image, container, browser and fuzz jobs run only in CI.

It needs `tokei` (`cargo install --locked tokei --version 15.0.0`) and, when a workflow changed, `actionlint` (`go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.12`). It won't start while the 1-minute load average is above 20 (`NBM_PREPUSH_MAX_LOAD`).

## Push once per PR

CI minutes are capped. Every push to a PR runs CI again, so push when the work is ready, not to see whether it builds. A newer push cancels the PR's running CI, but the minutes it already used are spent.

CI runs once per change: on the pull request, not again when it merges to main. The nightly workflow runs the full CI on main when main has moved, which catches what two separately green PRs break together. On a pull request the image, fuzz-build and browser-smoke jobs run only when their inputs change (the `changes` job in `.github/workflows/ci.yml` lists them); `ci-ok` passes only when every job passed or was skipped by its filter.

## The denylist

The repository must never contain certain strings, such as private hostnames. They are kept in a denylist file outside the repository, one string per line, and `NBM_DENYLIST` names it. Enable the pre-commit hook with `git config core.hooksPath .githooks`: it runs `scripts/denylist-check.sh` on the staged files and fails if the variable is unset. Never copy the denylist, or its path, into the repository. CI runs the same check from a repository secret.

## Sign off your commits (DCO)

Every commit must carry a `Signed-off-by` line matching its author, certifying the [Developer Certificate of Origin](https://developercertificate.org/). Use `git commit -s`. A check on every pull request (`scripts/check-dco.sh`) fails when a commit is missing it. A merge commit is exempt only when it is the clean merge of two parents that pass the check; a merge where you resolved a conflict needs its own sign-off (`git commit -s` when you conclude it). If you forget, `git commit --amend -s` (last commit) or `git rebase --signoff <base>` fixes it before you push.

## Style rules

- **File length:** source files stay under 650 lines (soft limit), and must not exceed 900 (hard limit, enforced by `scripts/check-file-length.sh`). Split a file by responsibility before it gets there.
- **No fallbacks, fail loudly:** if an assumption is violated, return an error; do not paper over it with a default. Every error carries `{code, field, message, fix}` all the way to the page or the socket.
- **No unsafe code:** every crate uses `#![forbid(unsafe_code)]`. The clippy lints in `Cargo.toml` (no `unwrap`, `expect`, `panic`, indexing, lossy casts or unchecked arithmetic outside tests) are errors.
- **Dependency boundary:** `nbm-front` must depend on neither `nbm-signer` nor `nbm-journal` and must not write configuration or witness files. `scripts/check-deps-boundary.sh` enforces it. New dependencies are checked by `cargo deny` against `deny.toml`, and the build has crate-count and line-count budgets (`scripts/check-budgets.sh`).
- **Contract first:** `contract/v2/` is normative and frozen by `contract/FROZEN.sha256`; any change to it is a new contract version. If your change alters what a control plane sees, change the contract and its schemas in the same pull request, and say so.
- **Debug-only features:** `test-hooks` and `containment-demo` exist for tests and proofs. A release build refuses them; keep it that way.
- **Pinned actions and images:** every GitHub Action is pinned to a full commit SHA, and every base image and BuildKit image to a digest. `scripts/check-ci-config.sh` fails otherwise.
- **Examples use `example.com`:** no real hostnames, people or customers in code, docs or tests.
- **Tests:** add a test for what you change. Security properties are listed in `SECURITY_REGRESSIONS.md` with the tests that cover them; keep that list accurate.

## Pull requests

Keep a pull request to one change, explain why it is needed, and note any contract or spec change. Reviewers may ask for changes; please answer by adding commits rather than rewriting history once review has started. Licensing: contributions are accepted under the Apache-2.0 licence in `LICENSE`.
