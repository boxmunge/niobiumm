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
git commit -q --allow-empty -m "bot" --author="dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"
sh scripts/check-dco.sh "$base" HEAD 'dependabot[bot]' Bot >/dev/null 2>&1 && ok "the configured bot identity is exempt in a pull request opened by the bot" || bad "the configured bot identity is exempt in a pull request opened by the bot"
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1; [ "$?" = 1 ] && ok "without pull request context the bot identity is not exempt" || bad "without pull request context the bot identity is not exempt"
sh scripts/check-dco.sh "$base" HEAD someone User >/dev/null 2>&1; [ "$?" = 1 ] && ok "the bot identity in a pull request opened by a person fails" || bad "the bot identity in a pull request opened by a person fails"
sh scripts/check-dco.sh "$base" HEAD 'dependabot[bot]' User >/dev/null 2>&1; [ "$?" = 1 ] && ok "the bot login with a non-Bot type fails" || bad "the bot login with a non-Bot type fails"
git reset -q --hard HEAD~1
git commit -q --allow-empty -m "lookalike" --author="other[bot] <other@example.com>"
sh scripts/check-dco.sh "$base" HEAD 'dependabot[bot]' Bot >/dev/null 2>&1; [ "$?" = 1 ] && ok "a [bot] name that is not the configured identity fails" || bad "a [bot] name that is not the configured identity fails"
git reset -q --hard HEAD~1
git commit -q --allow-empty -m "lookalike email" --author="dependabot[bot] <other@example.com>"
sh scripts/check-dco.sh "$base" HEAD 'dependabot[bot]' Bot >/dev/null 2>&1; [ "$?" = 1 ] && ok "the bot name with another email fails" || bad "the bot name with another email fails"
git reset -q --hard HEAD~1
git checkout -q -b side
git commit -q --allow-empty -m "side work" -s
git checkout -q main
git commit -q --allow-empty -m "main work" -s
git merge -q --no-ff side -m "merge of signed work" >/dev/null 2>&1
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1 && ok "an unsigned merge of checked commits passes" || bad "an unsigned merge of checked commits passes"
git reset -q --hard "$base"
git checkout -q -b side2
git commit -q --allow-empty -m "unsigned side work"
git checkout -q main
git commit -q --allow-empty -m "main work 2" -s
git merge -q --no-ff side2 -m "merge of unsigned work" >/dev/null 2>&1
out=$(sh scripts/check-dco.sh "$base" HEAD 2>&1); rc=$?
[ "$rc" = 1 ] && ok "an unsigned merge of an unsigned commit fails" || bad "an unsigned merge of an unsigned commit fails (rc $rc)"
git reset -q --hard "$base"
# A merge counts as adding nothing only when its tree is the clean merge of its parents.
git checkout -q -b side3
echo side > side.txt; git add side.txt; git commit -q -m "side file" -s
git checkout -q main
echo main > main.txt; git add main.txt; git commit -q -m "main file" -s
git merge -q --no-ff side3 -m "merge" >/dev/null 2>&1
echo extra > extra.txt; git add extra.txt; git commit -q --amend --no-edit
out=$(sh scripts/check-dco.sh "$base" HEAD 2>&1); rc=$?
[ "$rc" = 1 ] && ok "an unsigned merge that carries its own change fails" || bad "an unsigned merge that carries its own change fails (rc $rc): $out"
git reset -q --hard HEAD~1
git merge -q --no-ff side3 -m "clean merge" >/dev/null 2>&1
sh scripts/check-dco.sh "$base" HEAD >/dev/null 2>&1 && ok "an unsigned clean merge of signed commits passes" || bad "an unsigned clean merge of signed commits passes"
git reset -q --hard HEAD~1
m=$(git rev-parse HEAD)
deg=$(git commit-tree -p "$m" -p "$m~1" -m "degenerate merge" "$m^{tree}")
sh scripts/check-dco.sh "$base" "$deg" >/dev/null 2>&1; [ "$?" = 1 ] && ok "an unsigned merge of a commit and its own ancestor fails" || bad "an unsigned merge of a commit and its own ancestor fails"
git checkout -q -b side4 "$m~1"
echo four > four.txt; git add four.txt; git commit -q -m "side four" -s
s4=$(git rev-parse HEAD)
git checkout -q main
oct=$(git commit-tree -p "$m" -p "$(git rev-parse side3)" -p "$s4" -m "octopus" "$m^{tree}")
sh scripts/check-dco.sh "$base" "$oct" >/dev/null 2>&1; [ "$?" = 1 ] && ok "an unsigned octopus merge fails" || bad "an unsigned octopus merge fails"
git reset -q --hard "$base"
sh scripts/check-dco.sh nosuchref HEAD >/dev/null 2>&1; [ "$?" = 2 ] && ok "unknown base exits 2" || bad "unknown base exits 2"
[ "$fail" = 0 ] && echo "check-dco ok"
exit $fail
