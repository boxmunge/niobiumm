#!/bin/sh
# Usage: check-dco.sh [base [head]]   (defaults: origin/main, HEAD)
# DCO gate: every non-merge commit in base..head must carry a `Signed-off-by: Name <email>`
# trailer matching its author. Bot authors (`[bot]`) are exempt. There is no cutoff: the
# repository's root commit is signed off, and a pull request's range never includes it anyway.
set -u
cd "$(dirname "$0")/.." || exit 2
base=${1:-origin/main}
head=${2:-HEAD}
git rev-parse --verify --quiet "$base^{commit}" >/dev/null || { echo "FAIL: base $base not found" >&2; exit 2; }
git rev-parse --verify --quiet "$head^{commit}" >/dev/null || { echo "FAIL: head $head not found" >&2; exit 2; }
status=0
checked=0
for c in $(git rev-list --no-merges "$base..$head"); do
  who=$(git log -1 --format='%an <%ae>' "$c")
  case "$who" in *'[bot]'*) continue ;; esac
  checked=$((checked + 1))
  if ! git log -1 --format=%B "$c" | grep -Fxq "Signed-off-by: $who"; then
    echo "FAIL: $(git log -1 --format='%h %s' "$c") has no 'Signed-off-by: $who' line (use git commit -s)"
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "dco ok ($checked commits checked)"
exit $status
