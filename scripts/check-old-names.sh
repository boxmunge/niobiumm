#!/bin/sh
# Usage: check-old-names.sh
# Fails if the project's previous name, or its three-letter shorthand, appears in any tracked
# path or in the content of any tracked file (binary files included, read as text). Matching
# is case-insensitive. The patterns below are written with a bracketed letter so that this
# file does not match itself.
#
# scripts/old-names-allowlist.txt may exempt a tracked file's content (never its path). Each
# entry is `<path>  # <why>`: a path with no justification, or one that is not tracked, fails.
# Exit 1 on a hit or a bad allowlist entry, 2 on misuse.
set -u
cd "$(dirname "$0")/.." || exit 2
pattern='tungsten[n]|(^|[^[:alnum:]])t[n]g|t[n]g[-_]'
allow=scripts/old-names-allowlist.txt
[ -f "$allow" ] || { echo "FAIL: $allow is missing" >&2; exit 2; }
status=0

exempt=''
while IFS= read -r line; do
  case "$line" in '' | '#'*) continue ;; esac
  path=${line%%  #*}
  why=${line#*  #}
  if [ "$path" = "$line" ] || [ -z "$(printf '%s' "$why" | tr -d '[:space:]')" ]; then
    echo "FAIL: $allow: entry without a justification ('<path>  # <why>'): $line"
    status=1
    continue
  fi
  if [ -z "$(git ls-files -- "$path")" ]; then
    echo "FAIL: $allow: $path is not a tracked file"
    status=1
    continue
  fi
  exempt="$exempt :(exclude,literal)$path"
done < "$allow"

paths=$(git ls-files | grep -i -E "$pattern")
if [ -n "$paths" ]; then
  echo "FAIL: tracked paths with an old name:"
  echo "$paths"
  status=1
fi
# shellcheck disable=SC2086 # one pathspec per word; allowlisted paths have no spaces
hits=$(git grep -a -n -i -E "$pattern" -- . $exempt)
rc=$?
case "$rc" in 0 | 1) ;; *) echo "FAIL: git grep failed ($rc)" >&2; exit 2 ;; esac
if [ -n "$hits" ]; then
  echo "FAIL: tracked content with an old name:"
  echo "$hits"
  status=1
fi
[ "$status" -eq 0 ] && echo "old names: none found"
exit $status
