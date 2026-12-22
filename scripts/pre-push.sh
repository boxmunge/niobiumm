#!/bin/sh
# The mandatory local gate before every push: the checks CI's fast jobs run, with the same
# flags and features, so a PR's CI run is a confirmation rather than the first test.
# Container, image, browser and fuzz jobs stay in CI. Every step runs; the script exits
# non-zero if any failed, after a one-line summary per step.
#
#   sh scripts/pre-push.sh        needs NBM_DENYLIST (see CONTRIBUTING.md), tokei and, when a
#                                 workflow changed, actionlint
#
# NBM_PREPUSH_BASE (default origin/main) is what "changed" is measured against. The script
# refuses to start while the 1-minute load is above NBM_PREPUSH_MAX_LOAD (default 20).
set -u
cd "$(dirname "$0")/.." || exit 2

ACTIONLINT_VERSION=1.7.12
base=${NBM_PREPUSH_BASE:-origin/main}
max_load=${NBM_PREPUSH_MAX_LOAD:-20}
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-6}"

case "$max_load" in '' | *[!0-9]*) echo "FAIL: NBM_PREPUSH_MAX_LOAD must be an integer" >&2; exit 2 ;; esac
up=$(uptime) || { echo "FAIL: uptime failed" >&2; exit 2; }
load=$(printf '%s\n' "$up" | sed -n 's/.*load averages*: *\([0-9]*\).*/\1/p')
case "$load" in '' | *[!0-9]*) echo "FAIL: could not read the load from: $up" >&2; exit 2 ;; esac
if [ "$load" -gt "$max_load" ]; then
  echo "FAIL: 1-minute load is $load (limit $max_load); wait for it to drop" >&2
  exit 2
fi

summary=''
failed=0
# step NAME COMMAND...: runs one check, records its exit code, never through a pipe.
step() {
  name=$1
  shift
  echo "==> $name"
  "$@"
  rc=$?
  if [ "$rc" -eq 0 ]; then
    summary="$summary
  ok    $name"
  else
    summary="$summary
  FAIL  $name (exit $rc)"
    failed=1
  fi
}

# Workflows changed since the merge base with $base, committed or not.
mb=$(git merge-base HEAD "$base")
rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: no merge base with $base (fetch it, or set NBM_PREPUSH_BASE)" >&2; exit 2; }
workflows=$(git diff --name-only --diff-filter=ACMR "$mb" -- .github/workflows)
rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: git diff against $mb failed" >&2; exit 2; }

actionlint_changed() {
  if ! command -v actionlint > /dev/null 2>&1; then
    echo "actionlint is not installed and these workflows changed: $workflows" >&2
    echo "Install the pinned version: go install github.com/rhysd/actionlint/cmd/actionlint@v$ACTIONLINT_VERSION" >&2
    return 127
  fi
  # shellcheck disable=SC2086 # one path per word; workflow file names have no spaces
  actionlint $workflows
}

step "cargo fmt --check" cargo fmt --all -- --check
step "clippy -D warnings" cargo clippy --workspace --all-targets --features test-hooks,containment-demo -- -D warnings
step "unit tests (workspace)" cargo test --workspace --features test-hooks,containment-demo
step "unit tests (no test-hooks bins)" cargo test -p niobiumm --bins
step "contract schemas" cargo test -p niobiumm --test contract_schemas
step "contract vectors" cargo test -p niobiumm --features test-hooks --test contract_vectors
step "release feature guard" sh scripts/check-release-feature-guard.sh
step "budgets" sh scripts/check-budgets.sh
step "ci config" sh scripts/check-ci-config.sh
step "deps boundary" sh scripts/check-deps-boundary.sh
step "file length" sh scripts/check-file-length.sh
step "denylist" sh scripts/denylist-check.sh
step "old names" sh scripts/check-old-names.sh
step "old-names guard test" sh scripts/tests/test-check-old-names.sh
if [ -n "$workflows" ]; then
  step "actionlint (changed workflows)" actionlint_changed
else
  summary="$summary
  skip  actionlint (no workflow changed since $base)"
fi

echo
echo "pre-push summary:$summary"
if [ "$failed" -ne 0 ]; then
  echo "pre-push: FAILED. Fix the failures before pushing." >&2
  exit 1
fi
echo "pre-push: all checks passed."
