#!/bin/sh
# Lists the test executables in a `cargo build --tests --message-format=json` log, one per
# line, and checks the niobiumm binary they spawn was built for <triple>.
# Usage: test-exes.sh [--bin] <cargo-json-log> <triple>; --bin prints the niobiumm binary instead.
set -eu
die() { echo "test-exes: $*" >&2; exit 1; }
want=tests
[ "${1:-}" = --bin ] && { want=bin; shift; }
[ "$#" -eq 2 ] || die "usage: test-exes.sh [--bin] <cargo-json-log> <triple>"
[ -f "$1" ] || die "$1 is missing"
awk -v triple="$2" -v want="$want" '
  function fail(m) { print "test-exes: " m > "/dev/stderr"; failed = 1; exit 1 }
  function exe(l) { if (!match(l, /"executable":"[^"]+"/)) return ""; return substr(l, RSTART + 14, RLENGTH - 15) }
  index($0, "\"reason\":\"compiler-artifact\"") == 0 { next }
  {
    e = exe($0)
    if (e == "") next
    # The target object has its own "test" flag; only the profile flag marks a test build.
    if ($0 ~ /"profile":\{[^}]*"test":true/) { n++; if (want == "tests") print e; next }
    if (index($0, "\"kind\":[\"bin\"]") && index($0, "\"name\":\"niobiumm\"")) {
      bin = e
      if (index(e, "/" triple "/") == 0) fail("niobiumm binary " e " is not built for " triple)
    }
  }
  END {
    if (failed) exit 1
    if (bin == "") fail("no niobiumm binary in the build log")
    if (n == 0) fail("no test executables in the build log")
    if (want == "bin") print bin
  }' "$1"
