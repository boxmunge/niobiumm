#!/bin/sh
# Asserts the CI workflow keeps its required shape: runs on pull_request,
# has every required job, and the test and deny jobs run the required commands.
# Whenever a CI job is added or removed, update this script.
set -u
cd "$(dirname "$0")/.." || exit 2
wf=.github/workflows/ci.yml
status=0
fail() { echo "FAIL: $1"; status=1; }

[ -f "$wf" ] || { echo "FAIL: $wf is missing"; exit 1; }
grep -Eq '^  pull_request:' "$wf" || fail "ci.yml does not run on pull_request"
for job in changes lint test deny budgets boundary denylist fuzz-build release-feature-guard contract-schemas image browser-smoke ci-ok; do
  grep -Eq "^  $job:" "$wf" || fail "ci.yml has no job '$job'"
done
# The full feature lists: without containment-demo the process-level containment proof
# (tests/containment_e2e.rs) compiles to zero tests and passes silently.
for cmd in 'cargo test --workspace --features test-hooks,containment-demo' \
  'cargo clippy --workspace --all-targets --features test-hooks,containment-demo -- -D warnings'; do
  grep -Fq "$cmd" "$wf" || fail "ci.yml does not run '$cmd'"
done
grep -Fq 'containment-demo' scripts/check-release-feature-guard.sh || fail "check-release-feature-guard.sh does not check containment-demo"
grep -Fq 'cargo test -p niobiumm --bins' "$wf" || fail "test job does not run the no-test-hooks bin tests"
grep -Fq 'cargo deny check' "$wf" || fail "deny job does not run 'cargo deny check'"
for cmd in 'sh scripts/check-fuzz-inventory.sh' 'sh scripts/check-old-names.sh' 'sh scripts/tests/test-check-old-names.sh' 'sh scripts/tests/test-check-static-binary.sh' 'sh scripts/sbom.sh' \
  'sudo -n sh deploy/prepare-mounts.sh' \
  'sh scripts/tests/test-image-default-user.sh niobiumm:ci' \
  'sh scripts/tests/test-image-license.sh niobiumm:ci' \
  'cargo test -p niobiumm --features test-hooks --test containers -- --ignored --test-threads=1' \
  'npx playwright install --with-deps chromium' 'npx playwright test'; do
  grep -Fq "$cmd" "$wf" || fail "ci.yml does not run '$cmd'"
done
# Every lane that runs the container suite (enrol.rs asserts fs.protected_regular=2) sets the
# sysctl in an earlier line of the same file.
for f in .github/workflows/*.yml scripts/seccomp/measure.sh; do
  awk -v f="$f" '/sysctl -w fs\.protected_regular=2/ { set = 1 }
    /--test containers/ && !/--exact/ && !set { print "FAIL: " f " runs the container suite before setting fs.protected_regular=2"; bad = 1 }
    END { exit bad }' "$f" || status=1
done
# The DCO gate runs the base branch's workflow (pull_request_target only), checks out the base
# commit, runs no pull-request code and uses no secrets; the rule's own test runs apart.
dco=.github/workflows/dco.yml
dco_triggers=$(awk '/^on:/ { on = 1; next } /^[^ ]/ { on = 0 } on' "$dco" | grep -E '^  [a-z_]+:')
[ "$dco_triggers" = '  pull_request_target:' ] || fail "dco.yml must run on pull_request_target only"
grep -Fq 'ref: ${{ github.event.pull_request.base.sha }}' "$dco" || fail "dco.yml's gate does not check out the base commit"
[ "$(grep -c 'ref:' "$dco")" -eq 1 ] || fail "dco.yml checks out more than the base commit"
grep -Fq 'persist-credentials: false' "$dco" || fail "dco.yml keeps the checkout's credentials"
grep -Eq 'secrets\.[A-Za-z_]' "$dco" && fail "dco.yml uses a secret"
grep -Fq "GIT_NO_REPLACE_OBJECTS: '1'" "$dco" || fail "dco.yml's gate does not set GIT_NO_REPLACE_OBJECTS"
grep -Eq '^  contents: read$' "$dco" && [ "$(awk '/^permissions:/ { p = 1; next } /^[^ ]/ { p = 0 } p' "$dco" | wc -l)" -eq 1 ] \
  || fail "dco.yml must have only contents: read"
grep -Eq '^  dco-script-test:' .github/workflows/dco-script-test.yml || fail "dco-script-test.yml does not run the DCO test"
# The conformance job costs capped CI minutes: it runs only on a manual dispatch.
conf=.github/workflows/conformance.yml
[ -f "$conf" ] || fail "$conf is missing"
grep -Eq '^  workflow_dispatch:' "$conf" || fail "conformance.yml has no workflow_dispatch trigger"
grep -Eq '^  (push|pull_request|pull_request_target|schedule|workflow_run):' "$conf" && fail "conformance.yml has a trigger other than workflow_dispatch"
nightly=.github/workflows/nightly.yml
grep -Eq '^  image-multiarch:' "$nightly" || fail "nightly.yml has no job 'image-multiarch'"
grep -Fq "sh scripts/ci-already-proven.sh nightly.yml 'ci / ci-ok' image-multiarch" "$nightly" \
  || fail "nightly.yml's scheduled skip does not require the ci and image-multiarch jobs to have passed on main's commit"
# A scheduled skip trusts only scripts/ci-already-proven.sh (schedule or dispatch runs on main's
# exact commit whose heavy jobs succeeded), never a bare run query.
for f in .github/workflows/*.yml; do
  grep -Fq 'gh run list' "$f" && fail "$f queries runs itself; use scripts/ci-already-proven.sh"
done
# shellcheck disable=SC2016 # literal script text.
grep -Fq -- '--event "$ev"' scripts/ci-already-proven.sh && grep -Fq -- '--commit "$GITHUB_SHA"' scripts/ci-already-proven.sh \
  || fail "scripts/ci-already-proven.sh does not filter runs by event and commit"
grep -Fq 'linux/amd64,linux/arm64' "$nightly" || fail "nightly.yml does not build linux/amd64,linux/arm64"
# The nightly fuzz job rotates one target per night, so CI minutes stay flat.
grep -Eq '^  fuzz:' "$nightly" || fail "nightly.yml has no job 'fuzz'"
grep -Eq 'matrix\.target|^ +target: \[' "$nightly" && fail "nightly.yml's fuzz job still has a static target matrix"
grep -Fq 'cargo +nightly fuzz list' "$nightly" || fail "nightly.yml's fuzz job does not pick its target from 'cargo +nightly fuzz list'"
grep -Fq -- '-max_total_time=600' "$nightly" || fail "nightly.yml's fuzz job does not keep -max_total_time=600"
grep -Fq 'sh fuzz/run.sh flags' "$nightly" || fail "nightly.yml's fuzz job does not take its flags from 'sh fuzz/run.sh flags'"
grep -Fq 'fuzz run -a' "$nightly" || fail "nightly.yml's fuzz job does not run with debug assertions (-a)"
# Fuzz findings stay off the public log and artifacts: the output goes to a file, and only a
# sealed (age-encrypted) archive is uploaded.
grep -Fq '> "$RUNNER_TEMP/fuzz.log" 2>&1' "$nightly" || fail "nightly.yml's fuzz run does not keep its output off the log"
grep -Fq 'sh fuzz/run.sh seal ' "$nightly" && grep -Fq 'name: fuzz-findings-sealed' "$nightly" \
  || fail "nightly.yml's fuzz job does not upload its findings sealed"
grep -Eq '^ +path: .*fuzz/artifacts' "$nightly" && fail "nightly.yml uploads fuzz/artifacts unsealed"
# The PR fuzz job runs the harness self-checks, not just the build.
for cmd in 'sh scripts/tests/test-fuzz-runner.sh' 'cargo +nightly fuzz build -a' 'sh fuzz/run.sh seeds' \
  'NBM_FUZZ_EXPECT_SOME=1 sh fuzz/run.sh seeds txn_cookie'; do
  grep -Fq -- "$cmd" "$wf" || fail "ci.yml's fuzz-build job does not run '$cmd'"
done
grep -Eq '^# syntax=docker/dockerfile:[0-9.]+@sha256:[0-9a-f]{64}$' Dockerfile || fail "Dockerfile syntax frontend is not pinned by version and digest"
# The container proofs (spec §15 budgets, spec §18.4 containment) run nightly and on dispatch.
proofs=.github/workflows/proofs.yml
grep -Eq '^  schedule:' "$proofs" && grep -Eq '^  workflow_dispatch:' "$proofs" || fail "proofs.yml must run on schedule and workflow_dispatch"
grep -Eq '^  (push|pull_request_target):' "$proofs" && fail "proofs.yml must not run on push"
# Pull requests only on demand: the `container-proofs` label, never on every PR.
if grep -Eq '^  pull_request:' "$proofs"; then
  grep -Fq 'types: [labeled]' "$proofs" && grep -Fq "github.event.label.name == 'container-proofs'" "$proofs" \
    || fail "proofs.yml may run on a pull request only when the container-proofs label is added"
fi
for s in 'CARGO_FEATURES=containment-demo' 'sh scripts/ci-already-proven.sh proofs.yml container-proofs' "needs.changed.outputs.run == 'true'" 'set -o pipefail' 'NBM_DEMO_IMAGE: niobiumm:ci-demo' "grep -Fq 'test result: ok. 2 passed'" \
  'rss::idle_rss_within_budget_64_realms containment::containment_proof_in_containers'; do
  grep -Fq "$s" "$proofs" || fail "proofs.yml does not contain '$s'"
done
grep -Fq -- '--skip idle_rss_within_budget_64_realms --skip containment_proof_in_containers' "$wf" || fail "the PR container step does not skip the proofs.yml tests"
for f in "$wf" "$nightly" "$proofs" .github/workflows/seccomp.yml; do
  nb=$(grep -c 'docker/setup-buildx-action@' "$f")
  np=$(grep -Ec 'driver-opts: image=moby/buildkit:v[0-9.]+@sha256:[0-9a-f]{64}$' "$f")
  [ "$nb" -eq "$np" ] || fail "$f: every setup-buildx step needs a digest-pinned buildkit driver-opts image"
  # Reproducible images: every build stamps the commit time and rewrites file timestamps to it.
  ni=$(grep -c 'docker/build-push-action@' "$f")
  ne=$(grep -Fc 'SOURCE_DATE_EPOCH=${{ steps.version.outputs.epoch }}' "$f")
  nr=$(grep -Ec '^ +outputs: type=(docker|oci)(,.*)?,rewrite-timestamp=true$' "$f")
  [ "$ni" -eq "$ne" ] || fail "$f: every image build needs SOURCE_DATE_EPOCH from the commit time"
  [ "$ni" -eq "$nr" ] || fail "$f: every image build needs an output with rewrite-timestamp=true"
  grep -Eq '^ +load: true' "$f" && fail "$f: 'load: true' skips rewrite-timestamp; use outputs: type=docker,rewrite-timestamp=true"
  # The reproducibility script builds on the same BuildKit as CI, or digests would not compare.
  for pin in $(grep -Eo 'moby/buildkit:v[0-9.]+@sha256:[0-9a-f]{64}' "$f"); do
    grep -Fqx "BUILDKIT=$pin" scripts/repro-image.sh || fail "$f pins $pin but scripts/repro-image.sh does not"
  done
done
grep -Eq '^ARG SOURCE_DATE_EPOCH$' Dockerfile || fail "Dockerfile does not take SOURCE_DATE_EPOCH"
grep -Fq 'SOURCE_DATE_EPOCH must be the commit time' Dockerfile || fail "Dockerfile does not fail on a missing SOURCE_DATE_EPOCH"
grep -Fq 'sh scripts/repro-image.sh build linux/amd64,linux/arm64' "$nightly" \
  && grep -Fq 'name: image_is_reproducible' "$nightly" || fail "nightly.yml does not check that the image is reproducible"
# The release image carries the labels boxmunge reads, and the licence. The CI image build
# passes no CARGO_PROFILE or CARGO_FEATURES, so it is the release build the labels describe.
grep -Fq 'niobiumm.contract="2"' Dockerfile || fail "Dockerfile does not label niobiumm.contract=2"
grep -Fq 'niobiumm.build="${NBM_BUILD_FEATURES:-${NBM_BUILD_PROFILE}}"' Dockerfile || fail "Dockerfile does not label niobiumm.build"
grep -Eq '^ARG CARGO_PROFILE=release$' Dockerfile || fail "Dockerfile does not default CARGO_PROFILE to release"
grep -Fq '/out/doc/niobiumm/LICENSE' Dockerfile && grep -Fxq 'COPY --from=build /out/doc/ /usr/share/doc/' Dockerfile \
  || fail "Dockerfile does not ship the LICENSE as /usr/share/doc/niobiumm/LICENSE"
grep -Fxq '!LICENSE' .dockerignore || fail ".dockerignore does not let LICENSE into the build context"
grep -Eq 'CARGO_(PROFILE|FEATURES)' "$wf" && fail "ci.yml overrides CARGO_PROFILE or CARGO_FEATURES for the image build"
# Every base image must be pinned by digest.
froms=$(grep -E '^FROM ' Dockerfile)
[ -n "$froms" ] || fail "Dockerfile has no FROM line"
bad=$(printf '%s\n' "$froms" | grep -Ev '@sha256:[0-9a-f]{64}')
[ -z "$bad" ] || fail "Dockerfile FROM lines not pinned by digest:
$bad"
# shellcheck disable=SC2016
grep -Fq '${NBM_IMAGE:?' deploy/compose.yaml || fail "deploy/compose.yaml does not require NBM_IMAGE"
tagged=$(grep -E '^[[:space:]]*image:' deploy/compose.yaml | grep -Ev '\$\{NBM_IMAGE:\?')
[ -z "$tagged" ] || fail "deploy/compose.yaml has an image other than NBM_IMAGE:
$tagged"
# Per-role seccomp profiles: the budgets job tests and checks them, the image job applies them.
# shellcheck disable=SC2016
for cmd in 'sh scripts/tests/test-seccomp-profiles.sh' 'sh scripts/seccomp-profiles.sh check' \
  'NBM_SECCOMP_DIR="$GITHUB_WORKSPACE/deploy/seccomp"'; do
  grep -Fq "$cmd" "$wf" || fail "ci.yml does not run '$cmd'"
done
# shellcheck disable=SC2016
n=$(grep -cF 'seccomp=${NBM_SECCOMP_DIR:?' deploy/compose.yaml)
[ "$n" -eq 3 ] || fail "deploy/compose.yaml applies a seccomp profile $n times, want 3"
# The seccomp measurement workflow costs CI minutes: nightly when main moved, and on dispatch.
sec=.github/workflows/seccomp.yml
if [ -f "$sec" ]; then
  grep -Eq '^on: *[^ ]' "$sec" && fail "seccomp.yml must declare its triggers in block style"
  grep -Eq '^  schedule:' "$sec" && grep -Eq '^  workflow_dispatch:' "$sec" || fail "seccomp.yml must run on schedule and workflow_dispatch"
  triggers=$(awk '/^on:/ { on = 1; next } /^[^ ]/ { on = 0 } on' "$sec" | grep -E '^  [a-z_]+:' | grep -Ev '^  (schedule|workflow_dispatch):')
  [ -z "$triggers" ] || fail "seccomp.yml may run only on schedule and workflow_dispatch, not:
$triggers"
  # shellcheck disable=SC2016
  for s in 'sh scripts/ci-already-proven.sh seccomp.yml measure' "needs.changed.outputs.run == 'true'"; do
    grep -Fq "$s" "$sec" || fail "seccomp.yml's scheduled run is not skipped on an unchanged main (no '$s')"
  done
  grep -Fq 'runner: ubuntu-24.04,' "$sec" || fail "seccomp.yml does not measure on ubuntu-24.04"
  grep -Fq 'sh scripts/seccomp/measure.sh' "$sec" || fail "seccomp.yml does not run scripts/seccomp/measure.sh"
  grep -Fq 'sh scripts/seccomp-profiles.sh drift' "$sec" || fail "seccomp.yml does not run the drift check"
  # The measurement covers the library crates' own suites too, where each role's code runs in
  # the test process (paths the binary suites may not reach).
  for c in nbm-admin nbm-signer nbm-front; do
    grep -Eq "^for pair in .*:$c( |;)" scripts/seccomp/measure.sh || fail "scripts/seccomp/measure.sh does not measure $c's suites"
  done
  grep -Fq 'scripts/seccomp/trace-inproc.bt' scripts/seccomp/measure.sh || fail "scripts/seccomp/measure.sh does not run trace-inproc.bt"
  # shellcheck disable=SC2016
  grep -Fq 'NBM_SECCOMP_DIR="$GITHUB_WORKSPACE/deploy/seccomp" cargo test' "$sec" || fail "seccomp.yml has no enforcing container run"
else
  fail "$sec is missing"
fi
# The PR image job enforces the profiles (no seccomp:: skip); the proofs run under the runtime default.
grep -E 'test containers' "$wf" | grep -Fq -- '--skip seccomp' && fail "ci.yml skips the seccomp container tests"
grep -Fq 'NBM_SECCOMP_RUNTIME_DEFAULT: "1"' "$proofs" || fail "proofs.yml does not run under the runtime default seccomp profile"
# Every third-party action must be pinned to a full commit SHA.
unpinned=$(grep -E '^\s*-?\s*uses:' .github/workflows/*.yml | grep -Ev '@[0-9a-f]{40}( |$)|uses: \./\.github/workflows/')
[ -z "$unpinned" ] || fail "actions not pinned to a full SHA:
$unpinned"
# One CI run per change (CI cost): pull requests, tags, dispatch and the nightly call; never a
# push to a branch, which would re-run what the PR run already proved.
for t in pull_request workflow_dispatch workflow_call; do
  grep -Eq "^  $t:" "$wf" || fail "ci.yml has no $t trigger"
done
awk '/^on:/ { on = 1; next } /^[^ ]/ { on = 0 } on' "$wf" | grep -Eq '^ +branches(-ignore)?:' \
  && fail "ci.yml must not run on a push to a branch"
grep -Fq 'uses: ./.github/workflows/ci.yml' "$nightly" || fail "nightly.yml does not run ci.yml on main"
# Every workflow a pull request triggers cancels its superseded runs.
for f in .github/workflows/*.yml; do
  grep -Eq '^  pull_request:' "$f" || continue
  grep -Eq '^concurrency:' "$f" && grep -Fq "cancel-in-progress: \${{ github.event_name == 'pull_request' }}" "$f" \
    || fail "$f runs on pull_request but has no workflow concurrency that cancels superseded PR runs"
done
# Path-filtered jobs: each runs on every non-PR event, and ci-ok (the required check) waits on
# every job, so a skipped or broken filter can't pass silently.
for o in image fuzz browser; do
  grep -Fq "$o: \${{ github.event_name != 'pull_request' || steps.filter.outputs.$o == 'true' }}" "$wf" \
    || fail "ci.yml's changes output '$o' is not forced true outside pull requests"
done
jobs=$(awk '/^jobs:/ { j = 1; next } j && /^  [a-z][a-z0-9-]*:$/ { sub(/^  /, ""); sub(/:$/, ""); print }' "$wf")
needs=$(awk '/^  ci-ok:/ { c = 1; next } c && /^  [a-z]/ { c = 0 } c && /^    needs:/ { print }' "$wf")
for job in $jobs; do
  [ "$job" = ci-ok ] && continue
  case "$needs" in *"[$job,"* | *" $job,"* | *" $job]"*) ;; *) fail "ci-ok does not wait on job '$job'" ;; esac
done
grep -Fq "if: always()" "$wf" || fail "ci-ok does not run when a job fails"
[ "$status" -eq 0 ] && echo "ci config ok"
exit $status
