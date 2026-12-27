#!/bin/sh
# One architecture's seccomp measurement, shared by .github/workflows/seccomp.yml and
# the arm64 lane so both run the same steps:
#   native lane:    bpftrace (trace.bt) around the musl test-hooks binary suites;
#   inproc lane:    bpftrace (trace-inproc.bt) around the musl test-hooks suites of nbm-admin,
#                   nbm-signer and nbm-front, which run each role's code in the test process;
#   container lane: the container suite under SCMP_ACT_LOG profiles, read back from auditd.
# Usage: measure.sh <x86_64|aarch64> <image> <out-dir>. Needs passwordless sudo, docker,
# bpftrace, auditd, scmp_sys_resolver, cargo-zigbuild (install-zig.sh) and the musl target.
# Writes <out>/fresh/{native,inproc,container}-<arch>.txt, <out>/draft/*.json (profiles generated
# from the fresh lists plus the committed lines carry-over.txt names) and <out>/raw/.
set -eu
die() { echo "measure: $*" >&2; exit 1; }
[ "$#" -eq 3 ] || die "usage: measure.sh <x86_64|aarch64> <image> <out-dir>"
arch=$1 image=$2 out=$3
case $out in /*) ;; *) die "<out-dir> must be absolute (compose needs an absolute NBM_SECCOMP_DIR)" ;; esac
cd "$(dirname "$0")/../.."
repo=$(pwd)
[ "$(uname -m)" = "$arch" ] || die "uname -m is $(uname -m), not $arch: measure each architecture on its own kernel"
grep -qw log /proc/sys/kernel/seccomp/actions_logged || die "the kernel does not log SCMP_ACT_LOG"
command -v cargo-zigbuild > /dev/null || die "cargo-zigbuild is not on PATH (install-zig.sh): $PATH"
command -v zig > /dev/null || die "zig is not on PATH (install-zig.sh): $PATH"
triple=$arch-unknown-linux-musl
mkdir -p "$out/raw" "$out/fresh"

# Native lane. cargo-zigbuild has no `test` subcommand: build the test executables
# with zig's musl toolchain, as the image is built, and run them the way `cargo test` does
# (sequentially, from the package directory). They spawn the musl niobiumm binary.
cargo zigbuild --locked -p niobiumm --features test-hooks --target "$triple" --tests \
  --message-format=json-render-diagnostics > "$out/raw/build.json"
sh scripts/seccomp/test-exes.sh "$out/raw/build.json" "$triple" > "$out/raw/test-exes.txt"
# trace.bt finds argv[1] after argv[0], the binary path every suite passes (CARGO_BIN_EXE).
bin=$(sh scripts/seccomp/test-exes.sh --bin "$out/raw/build.json" "$triple")
run_tests() {
  while IFS= read -r exe; do
    echo "measure: running $exe"
    (cd crates/niobiumm && "$exe" < /dev/null) || return 1
  done < "$out/raw/test-exes.txt"
}

# In-process lane build: each library crate's own suites (unit and integration tests), copied
# as nbm-in-<role> so trace-inproc.bt attributes the process to that role by its name.
# nbm-admin's suites drive the admin ops, restore and finalise, exports and the marker poll
# through the same SharedDir and store code the admin role runs.
: > "$out/raw/inproc-exes.txt"
for pair in admin:nbm-admin signer:nbm-signer front:nbm-front; do
  role=${pair%%:*} crate=${pair#*:}
  cargo zigbuild --locked -p "$crate" --features test-hooks --target "$triple" --tests \
    --message-format=json-render-diagnostics > "$out/raw/build-$crate.json"
  sh scripts/seccomp/test-exes.sh --no-bin "$out/raw/build-$crate.json" "$triple" > "$out/raw/exes-$crate.txt"
  n=0
  while IFS= read -r exe; do
    n=$((n + 1))
    mkdir -p "$out/raw/inproc/$crate-$n"
    cp "$exe" "$out/raw/inproc/$crate-$n/nbm-in-$role"
    echo "$crate $out/raw/inproc/$crate-$n/nbm-in-$role" >> "$out/raw/inproc-exes.txt"
  done < "$out/raw/exes-$crate.txt"
done
run_inproc_tests() {
  while read -r crate copy; do
    echo "measure: running $crate's $(basename "$(dirname "$copy")") as $(basename "$copy")"
    (cd "crates/$crate" && "$copy" < /dev/null) || return 1
  done < "$out/raw/inproc-exes.txt"
}

pidfile=$out/raw/bpftrace.pid
# SIGINT makes bpftrace print its maps and exit; a bounded wait so a stuck trace fails
# the lane instead of hanging it.
stop_trace() {
  [ -s "$pidfile" ] || return 0
  tpid=$(cat "$pidfile")
  rm -f "$pidfile"
  sudo kill -INT "$tpid" 2> /dev/null || true
  n=0
  while sudo kill -0 "$tpid" 2> /dev/null; do
    n=$((n + 1))
    [ "$n" -le 60 ] || { sudo kill -KILL "$tpid" || true; die "bpftrace did not exit within 60 s of SIGINT"; }
    sleep 1
  done
  wait || true
}
trap stop_trace EXIT
# start_trace <script> <out-base> [arg...]: bpftrace in the background, writing
# <out-base>.bt and <out-base>.bt.err; returns once it prints `ready`.
start_trace() {
  script=$1 tout=$2
  shift 2
  # The output files stay the caller's (SC2024); $$ expands in the root shell, which execs bpftrace.
  # shellcheck disable=SC2016,SC2024
  sudo sh -c 'echo $$ > "$1"; s=$2; shift 2; exec bpftrace -B line "$s" "$@"' sh "$pidfile" "$script" "$@" \
    > "$tout.bt" 2> "$tout.bt.err" &
  tries=0
  until grep -qx ready "$tout.bt" 2> /dev/null; do
    tries=$((tries + 1))
    [ "$tries" -le 60 ] || { cat "$tout.bt.err" >&2; die "bpftrace not ready after 60 s"; }
    sleep 1
  done
}
start_trace "$repo/scripts/seccomp/trace.bt" "$out/raw/native" "${#bin}"
rc=0
run_tests || rc=$?
stop_trace
[ "$rc" -eq 0 ] || die "the binary suites failed under the trace (exit $rc)"
sh scripts/seccomp/collect.sh native "$out/raw/native.bt" "$arch" "$out/fresh/native-$arch.txt"

start_trace "$repo/scripts/seccomp/trace-inproc.bt" "$out/raw/inproc"
rc=0
run_inproc_tests || rc=$?
stop_trace
[ "$rc" -eq 0 ] || die "the in-process suites failed under the trace (exit $rc)"
sh scripts/seccomp/collect.sh inproc "$out/raw/inproc.bt" "$arch" "$out/fresh/inproc-$arch.txt"

# A repo root for the generator holding this run's lists, each with the committed lines that
# carry-over.txt names (the lines the drift check accepts a run missing, so the draft and the
# log-mode profiles allow what the committed profiles do). The committed lists, test-only.txt
# and the rest may not exist yet (first measurement).
draft=$out/draft-root
mkdir -p "$draft/deploy/seccomp/measured"
for f in test-only.txt inproc-only.txt carry-over.txt; do
  if [ -f "deploy/seccomp/$f" ]; then cp "deploy/seccomp/$f" "$draft/deploy/seccomp/"; else : > "$draft/deploy/seccomp/$f"; fi
done
awk '!/^[ \t]*(#|$)/ { print $1, $2, $3 }' "$draft/deploy/seccomp/carry-over.txt" > "$out/raw/carried.txt"
# draft_list <lane>: the fresh list plus its committed lines that carry-over.txt names.
draft_list() {
  l=$1-$arch.txt
  { cat "$out/fresh/$l"; [ ! -f "deploy/seccomp/measured/$l" ] || grep -Fxf "$out/raw/carried.txt" "deploy/seccomp/measured/$l" || true; } \
    | LC_ALL=C sort -u > "$draft/deploy/seccomp/measured/$l"
}
draft_list native
draft_list inproc

# Container lane. The two seccomp:: tests assert enforcement, which log mode does not do.
lost() { sudo auditctl -s | awk '$1 == "lost" { print $2 }'; }
sudo auditctl -b 65536 -r 0 > /dev/null
lost_before=$(lost)
[ -n "$lost_before" ] || die "auditctl -s reports no lost counter: is auditd running?"
NBM_SECCOMP_ROOT=$draft NBM_SECCOMP_ARCHS=$arch sh scripts/seccomp-profiles.sh log "$out/logmode" "$draft/deploy/seccomp/measured/native-$arch.txt"
# Canaries: a container under a log-everything profile, as a uid the collector drops, before
# (64198) and after (64199) the suite. Their records prove the SCMP_ACT_LOG -> auditd ->
# ausearch path works over the whole run (a rotated-away log loses the first canary), so an
# empty result can never pass as "no unmeasured syscalls".
printf '{\n  "defaultAction": "SCMP_ACT_LOG"\n}\n' > "$out/raw/canary.json"
canary() {
  docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --security-opt "seccomp=$out/raw/canary.json" --user "$1:$1" --network none \
    "$image" healthcheck front > /dev/null 2>&1 || true
}
canary 64198
# enrol.rs asserts fs.protected_regular=2 (what boxmunge sets).
sudo -n sysctl -w fs.protected_regular=2 > /dev/null
NBM_IMAGE=$image NBM_SECCOMP_DIR=$out/logmode \
  cargo test --locked -p niobiumm --features test-hooks --test containers -- --ignored --test-threads=1 --skip seccomp:: \
    --skip idle_rss_within_budget_64_realms --skip containment_proof_in_containers
canary 64199
# --input-logs: without it ausearch reads stdin whenever stdin is not a terminal (as in CI).
rc=0
# shellcheck disable=SC2024 # the dump stays the caller's file.
sudo ausearch --input-logs -m SECCOMP --raw < /dev/null > "$out/raw/container.raw" 2> "$out/raw/ausearch.err" || rc=$?
if [ "$rc" -ne 0 ] || ! grep -q ' uid=64198 ' "$out/raw/container.raw" || ! grep -q ' uid=64199 ' "$out/raw/container.raw"; then
  cat "$out/raw/ausearch.err" >&2
  sudo auditctl -s >&2 || true
  sudo dmesg 2> /dev/null | grep -m 5 'type=1326' >&2 || true
  die "ausearch (exit $rc) lacks the records of one or both canaries: the audit path lost records"
fi
[ "$(lost)" = "$lost_before" ] || die "auditd lost records during the run ($lost_before -> $(lost))"
sh scripts/seccomp/collect.sh container "$out/raw/container.raw" "$arch" "$out/fresh/container-$arch.txt"

# The runtime that loaded the filters: runc's post-filter calls depend on its version.
docker version --format '{{range .Server.Components}}{{.Name}} {{.Version}}{{"\n"}}{{end}}' \
  > "$out/fresh/runtime-$arch.info"

# Draft profiles from this run's lists and the carried lines.
draft_list container
NBM_SECCOMP_ROOT=$draft NBM_SECCOMP_ARCHS=$arch sh scripts/seccomp-profiles.sh generate "$out/draft"
echo "measure: $arch done; lists in $out/fresh, draft profiles in $out/draft"
