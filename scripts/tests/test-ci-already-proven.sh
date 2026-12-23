#!/bin/sh
# shellcheck disable=SC2015 # ok/bad never fail, so `a && ok || bad` is if/else here.
# Tests scripts/ci-already-proven.sh against a stub `gh`. Run: sh scripts/tests/test-ci-already-proven.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../ci-already-proven.sh"
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }

# The stub answers `run list` from list-<event> (already-filtered ids) and `run view <id>`
# from jobs-<id>; it fails unless the list query pins main, the commit and success.
mkdir -p "$tmp/bin" "$tmp/d"
cat > "$tmp/bin/gh" << 'EOF'
#!/bin/sh
d=$STUB_DIR
case "$1 $2" in
"run list")
  shift 2
  ev='' br='' sha='' st=''
  while [ "$#" -gt 0 ]; do
    case $1 in --event) ev=$2 ;; --branch) br=$2 ;; --commit) sha=$2 ;; --status) st=$2 ;; esac
    shift
  done
  [ "$br" = main ] && [ "$sha" = "$GITHUB_SHA" ] && [ "$st" = success ] || exit 3
  echo "$ev" >> "$d/events"
  [ ! -f "$d/list-$ev" ] || cat "$d/list-$ev"
  ;;
"run view") cat "$d/jobs-$3" ;;
*) exit 4 ;;
esac
EOF
chmod +x "$tmp/bin/gh"
export STUB_DIR="$tmp/d" GITHUB_REPOSITORY=example/repo GITHUB_SHA=abc123
PATH="$tmp/bin:$PATH"
tab=$(printf '\t')
reset() { rm -f "$tmp/d"/*; }
run() { sh "$script" "$@" > "$tmp/out" 2>&1; }

reset
run seccomp.yml measure; [ "$?" = 1 ] && ok "no run: not proven" || bad "no run: not proven"
grep -qx schedule "$tmp/d/events" && grep -qx workflow_dispatch "$tmp/d/events" && ! grep -q pull_request "$tmp/d/events" \
  && ok "asks only for schedule and dispatch runs" || bad "asks only for schedule and dispatch runs: $(cat "$tmp/d/events")"

reset
echo 11 > "$tmp/d/list-schedule"
printf 'success%schanged\nsuccess%smeasure (ubuntu-24.04, x86_64, amd64)\n' "$tab" "$tab" > "$tmp/d/jobs-11"
run seccomp.yml measure && ok "a scheduled run whose matrix job succeeded proves the commit" || bad "a scheduled run whose matrix job succeeded proves the commit: $(cat "$tmp/out")"

reset
echo 12 > "$tmp/d/list-schedule"
printf 'success%schanged\nskipped%smeasure\n' "$tab" "$tab" > "$tmp/d/jobs-12"
run seccomp.yml measure; [ "$?" = 1 ] && ok "a run whose heavy job was skipped proves nothing" || bad "a run whose heavy job was skipped proves nothing"

reset
echo 13 > "$tmp/d/list-schedule"
printf 'success%schanged\n' "$tab" > "$tmp/d/jobs-13"
run seccomp.yml measure; [ "$?" = 1 ] && ok "a run without the heavy job proves nothing" || bad "a run without the heavy job proves nothing"

reset
echo 14 > "$tmp/d/list-schedule"
printf 'success%smeasurement-extra\n' "$tab" > "$tmp/d/jobs-14"
run seccomp.yml measure; [ "$?" = 1 ] && ok "a job name that only starts with the name does not match" || bad "a job name that only starts with the name does not match"

reset
echo 15 > "$tmp/d/list-schedule"
echo 16 > "$tmp/d/list-workflow_dispatch"
printf 'skipped%sci\nskipped%simage-multiarch\n' "$tab" "$tab" > "$tmp/d/jobs-15"
printf 'success%sci / ci-ok\nsuccess%sci / test\nsuccess%simage-multiarch\n' "$tab" "$tab" "$tab" > "$tmp/d/jobs-16"
run nightly.yml 'ci / ci-ok' image-multiarch && ok "a dispatch run with every named job green proves the commit" || bad "a dispatch run with every named job green proves the commit: $(cat "$tmp/out")"

reset
echo 17 > "$tmp/d/list-schedule"
printf 'success%sci / ci-ok\nskipped%simage-multiarch\n' "$tab" "$tab" > "$tmp/d/jobs-17"
run nightly.yml 'ci / ci-ok' image-multiarch; [ "$?" = 1 ] && ok "every named job must have succeeded" || bad "every named job must have succeeded"

reset
echo 'not-an-id' > "$tmp/d/list-schedule"
run seccomp.yml measure; [ "$?" = 2 ] && ok "an unexpected answer is an error" || bad "an unexpected answer is an error"
GITHUB_SHA='' sh "$script" seccomp.yml measure > /dev/null 2>&1; [ "$?" = 2 ] && ok "a missing GITHUB_SHA is an error" || bad "a missing GITHUB_SHA is an error"

[ "$fail" = 0 ] && echo "ci-already-proven ok"
exit $fail
