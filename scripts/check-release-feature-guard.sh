#!/bin/sh
# A release-profile check of niobiumm with any debug-only feature must fail, and must fail
# because of that feature's compile_error guard, not for an unrelated reason. `cargo check`
# evaluates the guard (debug_assertions follows the profile) without the codegen of a build.
set -u
cd "$(dirname "$0")/.." || exit 2
for f in test-hooks containment-demo; do
  if out=$(cargo check --release -p niobiumm --features "$f" 2>&1); then
    echo "FAIL: release check with $f succeeded"; exit 1
  fi
  if printf '%s\n' "$out" | grep -q "$f is for debug builds only"; then
    echo "release guard ok: $f"
  else
    echo "FAIL: release check with $f failed, but not because of the $f guard:"
    printf '%s\n' "$out" | tail -n 20; exit 1
  fi
done
