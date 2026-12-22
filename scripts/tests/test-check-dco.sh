#!/bin/sh
# Tests scripts/check-dco.sh in a scratch repository. Run: sh scripts/tests/test-check-dco.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }
mkdir -p "$tmp/scripts"
cp "$here/../check-dco.sh" "$tmp/scripts/"
cd "$tmp" || exit 2
git init -q -b main .
git config user.name "Dev One"; git config user.email "dev@example.com"
git commit -q --allow-empty -m "root commit" -s
base=$(git rev-parse HEAD)
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1 && ok "a fresh repository (root commit only) passes" || bad "a fresh repository (root commit only) passes"
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1 && ok "no new commits passes" || bad "no new commits passes"
git commit -q --allow-empty -m "signed" -s
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1 && ok "signed commit passes" || bad "signed commit passes"
git commit -q --allow-empty -m "unsigned"
out=$(sh scripts/check-dco.sh "$base" HEAD 2>&1); rc=$?
[ "$rc" = 1 ] && ok "unsigned commit fails" || bad "unsigned commit fails (rc $rc)"
case "$out" in *"git commit -s"*) ok "failure says how to fix it";; *) bad "failure says how to fix it: $out";; esac
git reset -q --hard HEAD~1
git commit -q --allow-empty -m "someone else's sign-off" -m "Signed-off-by: Other Person <other@example.com>"
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1; [ "$?" = 1 ] && ok "sign-off by another person fails" || bad "sign-off by another person fails"
git reset -q --hard HEAD~1
git commit -q --allow-empty -m "bot" --author="dependabot[bot] <1+dependabot[bot]@users.noreply.github.com>"
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1 && ok "bot commit exempt" || bad "bot commit exempt"
sh scripts/check-dco.sh nosuchref HEAD >/dev/null 2>&1; [ "$?" = 2 ] && ok "unknown base exits 2" || bad "unknown base exits 2"
[ "$fail" = 0 ] && echo "check-dco ok"
exit $fail
