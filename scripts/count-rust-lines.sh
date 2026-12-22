#!/bin/sh
# Prints "<production> <test>" Rust line counts under crates/*/src, excluding the
# dev-only nbm-testkit. A line counts when it is non-blank and not a // comment.
# Test code is any `*_tests.rs` file and any item marked #[cfg(test)]: a braced
# item ends at the first closing brace at the attribute's own indentation, a
# `;`-terminated item (`mod tests;`) ends at that line. Exits 2 on anything
# it cannot parse (an unterminated test item).
set -u
cd "$(dirname "$0")/.." || exit 2
files=$(find crates/*/src -name '*.rs' -not -path 'crates/nbm-testkit/*' | sort) || exit 2
[ -n "$files" ] || { echo "FAIL: no Rust sources found" >&2; exit 2; }
# shellcheck disable=SC2086
awk '
function code(l) { return l !~ /^[ \t]*$/ && l !~ /^[ \t]*\/\// }
FNR == 1 {
  if (skip) { fail("unterminated #[cfg(test)] item in " prev) }
  pending = 0; skip = 0; prev = FILENAME
  whole = (FILENAME ~ /_tests\.rs$/)
}
{
  if (!code($0)) next
  if (whole) { test++; next }
  if (skip) {
    test++
    if (match($0, /^[ \t]*/) && substr($0, 1, RLENGTH) == indent && substr($0, RLENGTH + 1) ~ /^\}/) skip = 0
    else if (!braced && $0 ~ /;[ \t]*$/) skip = 0
    else if (!braced && $0 ~ /\{/) braced = 1
    next
  }
  if ($0 ~ /^[ \t]*#\[cfg\(test\)\][ \t]*$/) {
    match($0, /^[ \t]*/); indent = substr($0, 1, RLENGTH)
    skip = 1; braced = 0; test++; next
  }
  prod++
}
function fail(m) { print "FAIL: " m > "/dev/stderr"; exit 2 }
END { if (skip) fail("unterminated #[cfg(test)] item in " prev); print prod + 0, test + 0 }
' $files
