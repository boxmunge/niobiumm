#!/bin/sh
# Budget gates (spec section 15): <= 52,000 production Rust lines, <= 250 crates in the
# release build, and the source file length limits.
set -u
cd "$(dirname "$0")/.." || exit 2
# The limit grew from 38,000 to 42,000 then 46,000 for contract 2.4's bounded-resource and restore handling, and then 50,000 for contract 2.5 and 2.6's store, journal and restore handling, and then 52,000 for removing access on a nearly full disk and finishing interrupted removals.
max_lines=52000
max_crates=250
status=0

# Production Rust lines under crates/*/src (tests and the nbm-testkit excluded).
counts=$(sh scripts/count-rust-lines.sh) || { echo "FAIL: could not count Rust lines" >&2; exit 2; }
lines=${counts% *}
test_lines=${counts#* }
echo "rust lines: $lines production (limit $max_lines), $test_lines test lines excluded"
[ "$lines" -le "$max_lines" ] || { echo "FAIL: $lines Rust lines exceed $max_lines"; status=1; }

# Crates in the release build, normal dependencies only, workspace crates excluded.
# `cargo tree` marks a repeated subtree with " (*)" and a proc-macro crate with " (proc-macro)";
# strip both so each crate version counts once. `--color never`: CI sets CARGO_TERM_COLOR=always,
# and colour codes would hide the markers from the sed.
tree=$(cargo tree --color never -e normal --prefix none --target all -p niobiumm | sed -e 's/ (\*)$//' -e 's/ (proc-macro)//' | sort -u)
total=$(printf '%s\n' "$tree" | wc -l | tr -d ' ')
ws=$(printf '%s\n' "$tree" | grep -c '(/' || true)
crates=$((total - ws))
echo "crates: $crates (limit $max_crates)"
[ "$crates" -le "$max_crates" ] || { echo "FAIL: $crates crates exceed $max_crates"; status=1; }

sh scripts/check-file-length.sh || status=1
exit $status
