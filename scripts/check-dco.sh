#!/bin/sh
# Usage: check-dco.sh [base [head]]   (defaults: origin/main, HEAD)
# DCO gate: every commit in base..head must carry a `Signed-off-by: Name <email>` trailer
# matching its author, with two exemptions:
#  - the bot identity dependabot.yml configures, matched by exact name AND email (an author
#    name is free text, so a "[bot]" substring proves nothing);
#  - a merge commit whose every parent is reachable from base or was itself accepted in this
#    run (it adds no change of its own beyond conflict resolution, which review covers).
#    Any other merge needs its own sign-off.
# There is no cutoff: the repository's root commit is signed off, and a pull request's range
# never includes it anyway.
set -u
cd "$(dirname "$0")/.." || exit 2
base=${1:-origin/main}
head=${2:-HEAD}
git rev-parse --verify --quiet "$base^{commit}" >/dev/null || { echo "FAIL: base $base not found" >&2; exit 2; }
git rev-parse --verify --quiet "$head^{commit}" >/dev/null || { echo "FAIL: head $head not found" >&2; exit 2; }
status=0
checked=0
accepted=$(mktemp) || exit 2
trap 'rm -f "$accepted"' EXIT
# Parents before children, so a merge sees its parents' verdicts.
for c in $(git rev-list --reverse --topo-order "$base..$head"); do
  who=$(git log -1 --format='%an <%ae>' "$c")
  if [ "$who" = 'dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>' ]; then
    echo "$c" >>"$accepted"
    continue
  fi
  if git log -1 --format=%B "$c" | grep -Fxq "Signed-off-by: $who"; then
    checked=$((checked + 1))
    echo "$c" >>"$accepted"
    continue
  fi
  parents=$(git rev-list --no-walk --parents "$c" | cut -d' ' -f2-)
  case "$parents" in
    *' '*)
      all=1
      for p in $parents; do
        git merge-base --is-ancestor "$p" "$base" || grep -Fxq "$p" "$accepted" || all=0
      done
      if [ "$all" = 1 ]; then echo "$c" >>"$accepted"; continue; fi ;;
  esac
  echo "FAIL: $(git log -1 --format='%h %s' "$c") has no 'Signed-off-by: $who' line (use git commit -s)"
  status=1
done
[ "$status" -eq 0 ] && echo "dco ok ($checked commits checked)"
exit $status
