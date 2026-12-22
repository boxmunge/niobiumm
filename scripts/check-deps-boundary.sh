#!/bin/sh
# Spec 2.5: nbm-front must depend on neither nbm-signer nor nbm-journal.
set -u
cd "$(dirname "$0")/.." || exit 2
tree=$(cargo tree --color never -p nbm-front -e normal --prefix none) || { echo "FAIL: cargo tree failed" >&2; exit 2; }
status=0
if ! printf '%s\n' "$tree" | grep -q "^nbm-front "; then
  echo "FAIL: cargo tree did not list nbm-front"; status=1
fi
for forbidden in nbm-signer nbm-journal; do
  if printf '%s\n' "$tree" | grep -q "^$forbidden "; then
    echo "FAIL: nbm-front depends on $forbidden"; status=1
  fi
done
# Spec 2.5: front is not on the configuration writer. Test fixtures may write files: they
# live in sibling *_tests.rs files, which are checked below to be mounted only under cfg(test).
git grep -nE 'write_config|write_registry|witness::write_|atomic_write' -- crates/nbm-front/src \
  ':(exclude,glob)crates/nbm-front/src/**/*_tests.rs'
case $? in
  0) echo "FAIL: nbm-front uses a configuration or witness writer"; status=1 ;;
  1) ;;
  *) echo "FAIL: git grep failed" >&2; exit 2 ;;
esac
# Every *_tests.rs mount (by #[path] or by module name) sits right under #[cfg(test)], and
# every *_tests.rs file is mounted that way.
mounts=$(git ls-files -- 'crates/nbm-front/src/*.rs' | xargs awk '
  FNR == 1 { prev = ""; prev2 = "" }
  /^[[:space:]]*#\[path = "[^"]*_tests\.rs"\]/ || /^[[:space:]]*(pub(\([a-z]+\))? )?mod [a-z0-9_]*_tests;/ {
    if (prev !~ /^[[:space:]]*#\[cfg\(test\)\][[:space:]]*$/ && !(prev ~ /#\[path = / && prev2 ~ /^[[:space:]]*#\[cfg\(test\)\]/)) {
      print FILENAME ":" FNR ": a *_tests.rs mount without #[cfg(test)] directly above"
    }
  }
  { prev2 = prev; prev = $0 }
') || { echo "FAIL: awk failed" >&2; exit 2; }
if [ -n "$mounts" ]; then
  printf '%s\n' "$mounts"; echo "FAIL: test fixtures could be compiled into front"; status=1
fi
for f in $(git ls-files -- 'crates/nbm-front/src/*_tests.rs'); do
  base=$(basename "$f")
  if ! git grep -qF "#[path = \"$base\"]" -- crates/nbm-front/src; then
    echo "FAIL: $f is not mounted by #[path] under #[cfg(test)]"; status=1
  fi
done
[ "$status" -eq 0 ] && echo "boundary ok"
exit $status
