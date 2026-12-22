#!/bin/sh
# Tests scripts/denylist-check.sh. Run: sh scripts/tests/test-denylist.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
check="$here/../denylist-check.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }

printf 'forbiddenword\n' > "$tmp/list"
printf 'line one\nthis has ForbiddenWord inside\n' > "$tmp/dirty.txt"
printf 'nothing to see\n' > "$tmp/clean.txt"

out=$(NBM_DENYLIST="$tmp/list" sh "$check" "$tmp/dirty.txt" 2>&1); rc=$?
[ "$rc" = 1 ] && ok "dirty file exits 1" || bad "dirty file exits 1 (got $rc)"
case "$out" in *"dirty.txt:2"*) ok "output names file and line";; *) bad "output names file and line: $out";; esac
case "$out" in *[Ff]orbidden[Ww]ord*) bad "output must not echo the matched text: $out";; *) ok "output omits the matched text";; esac

NBM_DENYLIST="$tmp/list" sh "$check" "$tmp/clean.txt" >/dev/null 2>&1; rc=$?
[ "$rc" = 0 ] && ok "clean file exits 0" || bad "clean file exits 0 (got $rc)"

out=$(env -u NBM_DENYLIST sh "$check" "$tmp/clean.txt" 2>&1); rc=$?
[ "$rc" = 2 ] && ok "unset denylist exits 2" || bad "unset denylist exits 2 (got $rc)"
case "$out" in *"NBM_DENYLIST is not set; the denylist lives outside the repo."*) ok "unset message";; *) bad "unset message: $out";; esac

# File names containing spaces are scanned, not skipped.
printf 'has forbiddenword\n' > "$tmp/with space.txt"
NBM_DENYLIST="$tmp/list" sh "$check" "$tmp/with space.txt" >/dev/null 2>&1; rc=$?
[ "$rc" = 1 ] && ok "explicit file with space caught" || bad "explicit file with space caught (got $rc)"

# Temp git repo: tracked-file scan and staged-blob scan.
repo="$tmp/repo"
mkdir "$repo"
(
  cd "$repo" || exit 9
  git init -q .
  git config user.email t@example.com
  git config user.name t
  printf 'has forbiddenword\n' > "my file.txt"
  git add "my file.txt"
  NBM_DENYLIST="$tmp/list" sh "$check" >/dev/null 2>&1; rc=$?
  [ "$rc" = 1 ] && echo "ok   - default scan catches tracked file with space" || { echo "FAIL - default scan with space (got $rc)"; exit 1; }
  NBM_DENYLIST="$tmp/list" sh "$check" --cached >/dev/null 2>&1; rc=$?
  [ "$rc" = 1 ] && echo "ok   - --cached catches staged file with space" || { echo "FAIL - --cached with space (got $rc)"; exit 1; }
  # Working copy cleaned, staged blob still dirty.
  printf 'clean now\n' > "my file.txt"
  out=$(NBM_DENYLIST="$tmp/list" sh "$check" --cached 2>&1); rc=$?
  [ "$rc" = 1 ] && echo "ok   - --cached catches staged blob despite clean working copy" || { echo "FAIL - staged blob (got $rc)"; exit 1; }
  case "$out" in *"my file.txt:1"*) echo "ok   - --cached output names file and line";; *) echo "FAIL - --cached output: $out"; exit 1;; esac
  # Staging the clean content passes.
  git add "my file.txt"
  NBM_DENYLIST="$tmp/list" sh "$check" --cached >/dev/null 2>&1; rc=$?
  [ "$rc" = 0 ] && echo "ok   - --cached passes once staged content is clean" || { echo "FAIL - clean staged (got $rc)"; exit 1; }
  env -u NBM_DENYLIST sh "$check" --cached >/dev/null 2>&1; rc=$?
  [ "$rc" = 2 ] && echo "ok   - --cached unset list exits 2" || { echo "FAIL - --cached unset (got $rc)"; exit 1; }
) || fail=1

exit $fail
