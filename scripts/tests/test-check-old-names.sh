#!/bin/sh
# Tests scripts/check-old-names.sh in a scratch repository. Run: sh scripts/tests/test-check-old-names.sh
# The old names are built from pieces ('tu''ng...') so this file does not match the guard.
set -u
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }
long='tung''stenn'
short='t''ng'
mkdir -p "$tmp/scripts"
cp "$here/../check-old-names.sh" "$tmp/scripts/"
cd "$tmp" || exit 2
git init -q -b main .
printf '# empty\n' > scripts/old-names-allowlist.txt
printf 'nbm_store niobiumm settings batng NBM_X\n' > clean.txt
git add -A
guard() { sh scripts/check-old-names.sh >/dev/null 2>&1; }
# expect_fail NAME FILE CONTENT: one tracked file with CONTENT fails the guard.
expect_fail() {
  printf '%s\n' "$3" > "$2"; git add -- "$2"
  guard; rc=$?
  [ "$rc" = 1 ] && ok "$1 fails" || bad "$1 fails (rc $rc)"
  git rm -q -f -- "$2"
}
guard && ok "clean tree passes" || bad "clean tree passes"
expect_fail "long name, any case" a.txt "$(printf '%s' "$long" | tr a-z A-Z)-NG"
expect_fail "capitalised long name" a.txt "Tung""stenn"
expect_fail "shorthand at a word start" a.txt "the $short crate"
expect_fail "upper-case env prefix" a.txt "FOO_$(printf '%s' "$short" | tr a-z A-Z)_BAR=1"
expect_fail "shorthand with a hyphen" a.txt "x${short}-store"
expect_fail "shorthand with an underscore" a.txt "x${short}_store"
printf 'bin\000\001%s\000' "__Host-$short-pre" > seed.bin; git add seed.bin
guard; [ "$?" = 1 ] && ok "binary content fails" || bad "binary content fails"
git rm -q -f seed.bin
mkdir -p "crates/$short-front"; printf 'x\n' > "crates/$short-front/lib.rs"; git add -A
guard; [ "$?" = 1 ] && ok "a path with the shorthand fails" || bad "a path with the shorthand fails"
git rm -q -r -f crates
printf '%s\n' "$long" > fixture.bin; git add fixture.bin
printf 'fixture.bin  # random bytes that spell it\n' > scripts/old-names-allowlist.txt
guard && ok "an allowlisted file with a reason passes" || bad "an allowlisted file with a reason passes"
printf 'fixture.bin\n' > scripts/old-names-allowlist.txt
guard; [ "$?" = 1 ] && ok "an entry without a reason fails" || bad "an entry without a reason fails"
printf 'fixture.bin  #   \n' > scripts/old-names-allowlist.txt
guard; [ "$?" = 1 ] && ok "an empty reason fails" || bad "an empty reason fails"
printf 'gone.bin  # was here once\n' > scripts/old-names-allowlist.txt
guard; [ "$?" = 1 ] && ok "an untracked entry fails" || bad "an untracked entry fails"
rm scripts/old-names-allowlist.txt
guard; [ "$?" = 2 ] && ok "a missing allowlist exits 2" || bad "a missing allowlist exits 2"
[ "$fail" = 0 ] && echo "check-old-names ok"
exit $fail
