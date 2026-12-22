#!/bin/sh
# Usage: denylist-check.sh [--cached | files...]
# Case-insensitive fixed-string match of every line of $NBM_DENYLIST against
# the given files (default: all tracked files). With --cached, scans the staged
# content (index blobs) of staged files, not the working tree.
# Exit 1 on a hit, 2 on misuse.
set -u
if [ -z "${NBM_DENYLIST:-}" ]; then
  echo "NBM_DENYLIST is not set; the denylist lives outside the repo." >&2
  exit 2
fi
if [ ! -r "$NBM_DENYLIST" ]; then
  echo "NBM_DENYLIST=$NBM_DENYLIST is not a readable file." >&2
  exit 2
fi
pat=$(mktemp)
trap 'rm -f "$pat"' EXIT
# Drop blank lines, which would match everything.
grep -v '^[[:space:]]*$' "$NBM_DENYLIST" > "$pat"
# Output is the signal: grep exit codes are ambiguous across xargs batches.
if [ "${1:-}" = "--cached" ]; then
  out=$(git diff --cached --name-only -z --diff-filter=ACMR |
    xargs -0 -r git grep --cached -InHiF -f "$pat" --)
elif [ "$#" -eq 0 ]; then
  out=$(git ls-files -z | xargs -0 -r grep -InHiF -f "$pat" --)
else
  out=$(printf '%s\0' "$@" | xargs -0 -r grep -InHiF -f "$pat" --)
fi
status=0
# Print only path:line, never the matched text: CI logs are public.
if [ -n "$out" ]; then printf '%s\n' "$out" | cut -d: -f1,2; status=1; fi
[ "$status" = 0 ] || echo "denylist-check: forbidden term(s) found (see above)." >&2
exit $status
