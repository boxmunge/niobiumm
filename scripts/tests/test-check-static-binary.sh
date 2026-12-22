#!/bin/sh
# Tests scripts/check-static-binary.sh. Run: sh scripts/tests/test-check-static-binary.sh
# Needs readelf and an x86_64 dynamically linked /bin/ls (the Linux CI runner).
set -u
here=$(cd "$(dirname "$0")" && pwd)
check="$here/../check-static-binary.sh"
fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }

out=$(sh "$check" /bin/ls x86_64 2>&1); rc=$?
[ "$rc" = 1 ] && ok "dynamic binary exits 1" || bad "dynamic binary exits 1 (got $rc)"
case "$out" in *"dynamically linked"*) ok "names dynamic linking";; *) bad "names dynamic linking: $out";; esac

out=$(sh "$check" /bin/ls aarch64 2>&1); rc=$?
[ "$rc" = 1 ] && ok "wrong architecture exits 1" || bad "wrong architecture exits 1 (got $rc)"
case "$out" in *"architecture"*) ok "names architecture";; *) bad "names architecture: $out";; esac

sh "$check" >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "no arguments exits 2" || bad "no arguments exits 2 (got $rc)"

sh "$check" /bin/ls riscv >/dev/null 2>&1; rc=$?
[ "$rc" = 2 ] && ok "unknown architecture exits 2" || bad "unknown architecture exits 2 (got $rc)"

[ "$fail" = 0 ] && echo "static-binary check ok"
exit "$fail"
