#!/bin/sh
# Source file length gate: warn above 650 lines, fail above 900.
set -u
status=0
for f in $(git ls-files '*.rs'); do
  n=$(wc -l < "$f" | tr -d ' ')
  if [ "$n" -gt 900 ]; then echo "FAIL: $f has $n lines (hard limit 900)"; status=1
  elif [ "$n" -gt 650 ]; then echo "warning: $f has $n lines (soft limit 650)"; fi
done
exit $status
