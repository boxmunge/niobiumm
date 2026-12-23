#!/bin/sh
# Turns one lane's raw trace into a measured list: `sys <role> <name>` and
# `af <role> <family>` lines, sorted and unique.
#   collect.sh native    <bpftrace-out> <x86_64|aarch64> <out.txt>   (scripts/seccomp/trace.bt)
#   collect.sh inproc    <bpftrace-out> <x86_64|aarch64> <out.txt>   (scripts/seccomp/trace-inproc.bt)
#   collect.sh container <ausearch-raw> <x86_64|aarch64> <out.txt>   (SCMP_ACT_LOG + auditd)
# Syscall numbers become names through `scmp_sys_resolver -a <arch> <nr>`, never a hand-made table;
# NBM_SYS_RESOLVER swaps that command, for the test fixtures only.
set -eu
export LC_ALL=C
die() { echo "collect: $*" >&2; exit 1; }

[ "$#" -eq 4 ] || die "usage: collect.sh native|inproc|container <input> <x86_64|aarch64> <out.txt>"
mode=$1 in=$2 arch=$3 out=$4
[ -f "$in" ] || die "$in is missing"
case $arch in
  x86_64) audit_arch=c000003e ;;
  aarch64) audit_arch=c00000b7 ;;
  *) die "unknown arch '$arch' (x86_64 or aarch64)" ;;
esac
resolver=${NBM_SYS_RESOLVER:-scmp_sys_resolver}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Both parsers write `<kind> <role> <value>` lines (kind nr|af) to $tmp/raw and print one
# report line on stdout; they exit 1 with a message on anything unexpected.
# trace-inproc.bt keys its maps by the process name, nbm-in-<role>.
pfx=''
[ "$mode" = inproc ] && pfx=nbm-in-
case $mode in
native | inproc)
  awk -v pfx="$pfx" '
    function fail(m) { print "collect: native: " m > "/dev/stderr"; failed = 1; exit 1 }
    function role_ok(r) { return r == "front" || r == "signer" || r == "admin" }
    function shown(x) {
      if (role_ok(x) || x == "healthcheck" || x ~ /^--(root|port|gid|front-uid|signer-uid|admin-uid)$/) return x
      return "<other:" length(x) " bytes>"
    }
    /^Lost [0-9]+ events/ { fail("bpftrace lost events: " $0) }
    /^@/ {
      line = $0
      if (!match(line, /^@[a-z_]+/)) fail("unreadable line: " line)
      map = substr(line, 2, RLENGTH - 1)
      n = line; sub(/^.*: */, "", n)
      if (n !~ /^[0-9]+$/) fail("unreadable count: " line)
      if (map ~ /^unknown/) {
        # Privacy: argv values print only when they are roles, the subcommand or flags;
        # anything else prints as its length, so no argument value reaches the artifact.
        v = ""
        if (line ~ /^@unknown(_hc)?\[/) { v = line; sub(/^@[a-z_]+\[/, "", v); sub(/\]: *[0-9]+$/, "", v); gsub(/"/, "", v) }
        if (map == "unknown") { a1 = shown(v); a2 = "<none>"; if (v == "") empty += n }
        else if (map == "unknown_hc") { a1 = "healthcheck"; a2 = shown(v) }
        else if (map == "unknown_hc_norole") { a1 = "healthcheck"; a2 = "<none>" }
        else if (map == "unknown_noargs") { a1 = "<none>"; a2 = "<none>" }
        else fail("unexpected map @" map)
        if (n + 0 == 0) next
        unknown += n
        detail = detail "\n  unknown argv[1], argv[2] = " a1 ", " a2 ": " n
        next
      }
      # bpftrace prints a scalar count map even when it never counted (`@x: 0`).
      if (map == "bad_argv_zero") {
        if (n + 0 > 0) fail(n " niobiumm execs had an argv[0] that is not the measured binary path, so they got no role")
        next
      }
      key = line; sub(/^@[a-z_]+\[/, "", key); sub(/\]: *[0-9]+$/, "", key)
      gsub(/"/, "", key); gsub(/, */, " ", key)
      split(key, k, " ")
      if (pfx != "") {
        if (index(k[1], pfx) != 1) fail("unknown role in: " line)
        k[1] = substr(k[1], length(pfx) + 1)
      }
      if (!role_ok(k[1])) fail("unknown role in: " line)
      if (map == "calls" || map == "af") {
        if (k[2] !~ /^[0-9]+$/) fail("unreadable key: " line)
        print (map == "calls" ? "nr" : "af"), k[1], k[2] > raw
        seen++
      } else if (map == "clone_ns") {
        if (n + 0 > 0) fail(k[1] " called clone with namespace flags " n " times")
      } else fail("unexpected map @" map ": " line)
    }
    END {
      if (failed) exit 1
      if (empty > 1) fail(empty " processes with an empty argv[1]: argv was not read, roles may be unattributed")
      if (seen == 0) fail("no @calls lines: the trace measured nothing")
      print "dropped unknown-argv processes: " unknown + 0 detail
    }' raw="$tmp/raw" "$in"
  ;;
container)
  awk -v want="$audit_arch" '
    function fail(m) { print "collect: container: " m > "/dev/stderr"; failed = 1; exit 1 }
    {
      # ausearch --raw appends interpreted fields after a GS byte (0x1d): drop them.
      sub(/\035.*/, "")
      delete f
      for (i = 1; i <= NF; i++) { eq = index($i, "="); if (eq > 1) f[substr($i, 1, eq - 1)] = substr($i, eq + 1) }
      if (f["type"] != "SECCOMP") next
      if (f["code"] !~ /^0x[0-9a-f]+$/) fail("unreadable SECCOMP record: " $0)
      if (f["code"] != "0x7ffc0000") next
      u = f["uid"]
      if (u == "64101") r = "front"; else if (u == "64102") r = "signer"; else if (u == "64103") r = "admin"
      else { dropped++; next }
      if (f["compat"] != "0") fail("compat syscall from " r ": " $0)
      if (f["arch"] != want) fail("arch " f["arch"] " is not the runner arch " want ": " $0)
      if (f["syscall"] !~ /^[0-9]+$/) fail("unreadable syscall in: " $0)
      print "nr", r, f["syscall"] > raw
    }
    END { if (failed) exit 1; print "dropped other-uid records: " dropped + 0 }' raw="$tmp/raw" "$in"
  ;;
*) die "unknown mode '$mode' (native, inproc or container)" ;;
esac
touch "$tmp/raw"

# Resolve each distinct number once; an unresolvable number fails.
awk '$1 == "nr" { print $3 }' "$tmp/raw" > "$tmp/nrs.all"
sort -un "$tmp/nrs.all" > "$tmp/nrs"
: > "$tmp/names"
while read -r nr; do
  # shellcheck disable=SC2086 # NBM_SYS_RESOLVER may carry its own arguments.
  name=$($resolver -a "$arch" "$nr" < /dev/null) || die "$resolver cannot resolve $arch syscall $nr"
  printf '%s\n' "$name" | grep -Eqx '[a-z_][a-z0-9_]*' || die "$arch syscall $nr resolved to '$name'"
  printf '%s %s\n' "$nr" "$name" >> "$tmp/names"
done < "$tmp/nrs"

awk -v mode="$mode" -v names="$tmp/names" '
  FILENAME == names { name[$1] = $2; next }
  $1 == "af" { print "af", $2, $3; next }
  {
    s = name[$3]
    if (mode == "container" && (s == "socket" || s == "clone")) {
      print "collect: container: " $2 " logged " s ": its arguments fell outside the measured rules" > "/dev/stderr"
      exit 1
    }
    print "sys", $2, s
  }' "$tmp/names" "$tmp/raw" > "$tmp/lines"
sort -u "$tmp/lines" > "$tmp/out"
mv "$tmp/out" "$out"
