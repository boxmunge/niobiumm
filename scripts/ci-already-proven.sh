#!/bin/sh
# Whether a scheduled run may skip its heavy jobs because main's commit is already proven.
#   ci-already-proven.sh <workflow-file> <job>...
# Proven: a successful run of <workflow-file> on main for exactly $GITHUB_SHA, started by the
# schedule or a manual dispatch (never a pull request), in which every named job ran and
# concluded success. A name J matches the job J, its matrix legs "J (...)", and nothing else;
# a job of a called workflow is named "<caller job> / <job>" (for example "ci / ci-ok").
# Exit 0: proven. Exit 1: not proven. Exit 2: an error (the caller fails, never skips).
# Needs gh, GH_TOKEN, GITHUB_REPOSITORY and GITHUB_SHA.
set -u
die() { echo "ci-already-proven: $*" >&2; exit 2; }
[ "$#" -ge 2 ] || die "usage: ci-already-proven.sh <workflow-file> <job>..."
[ -n "${GITHUB_REPOSITORY:-}" ] || die "GITHUB_REPOSITORY is not set"
[ -n "${GITHUB_SHA:-}" ] || die "GITHUB_SHA is not set"
wf=$1
shift
case "$*" in *'|'*) die "a job name holds '|'" ;; esac
# The run's jobs as "<conclusion><TAB><name>" lines on stdin; 0 when every named job matched
# at least one job and every matching job concluded success.
all_succeeded() {
  # Job names never hold "|", so it separates them (awk -v cannot carry a newline).
  awk -F '\t' -v want="$(printf '%s|' "$@")" '
    BEGIN { n = split(want, w, "|") - 1 }
    {
      for (i = 1; i <= n; i++) {
        if ($2 == w[i] || index($2, w[i] " (") == 1) {
          seen[i] = 1
          if ($1 != "success") bad[i] = 1
        }
      }
    }
    END { for (i = 1; i <= n; i++) if (!seen[i] || bad[i]) exit 1 }'
}
for ev in schedule workflow_dispatch; do
  ids=$(gh run list --repo "$GITHUB_REPOSITORY" --workflow "$wf" --branch main --commit "$GITHUB_SHA" \
    --event "$ev" --status success --limit 20 --json databaseId --jq '.[].databaseId') \
    || die "gh run list failed"
  for id in $ids; do
    case $id in *[!0-9]*) die "unexpected run id '$id'" ;; esac
    jobs=$(gh run view "$id" --repo "$GITHUB_REPOSITORY" --json jobs --jq '.jobs[] | "\(.conclusion)\t\(.name)"') \
      || die "gh run view $id failed"
    if printf '%s\n' "$jobs" | all_succeeded "$@"; then
      echo "main is still $GITHUB_SHA, proven by $ev run $id ($*): skipping"
      exit 0
    fi
  done
done
echo "no schedule or dispatch run on main proved $GITHUB_SHA ($*): running"
exit 1
