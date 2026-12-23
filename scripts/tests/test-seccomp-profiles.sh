#!/bin/sh
# shellcheck disable=SC2015 # ok/bad never fail, so `a && bad || ok` is if/else here.
# Tests scripts/seccomp/collect.sh and scripts/seccomp-profiles.sh against fixtures.
# Run: sh scripts/tests/test-seccomp-profiles.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
fx="$here/seccomp-fixtures"
collect="$here/../seccomp/collect.sh"
gen="$here/../seccomp-profiles.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fail=1; }
NBM_SYS_RESOLVER="sh $fx/resolver/resolve.sh"
export NBM_SYS_RESOLVER

# A fixture repo root for the generator: measured lists, test-only.txt, inproc-only.txt,
# carry-over.txt, compose.yaml.
mkroot() {
  rm -rf "$1"
  mkdir -p "$1/deploy/seccomp/measured"
  cp "$fx"/measured/*.txt "$1/deploy/seccomp/measured/"
  cp "$fx/test-only.txt" "$1/deploy/seccomp/test-only.txt"
  cp "$fx/inproc-only.txt" "$1/deploy/seccomp/inproc-only.txt"
  cp "$fx/carry-over.txt" "$1/deploy/seccomp/carry-over.txt"
  cp "$fx/compose.yaml" "$1/deploy/compose.yaml"
}
gen_in() { r=$1; shift; NBM_SECCOMP_ROOT="$r" sh "$gen" "$@"; }

# --- native lane ---
# trace.bt keys counts by role in the kernel: the healthcheck signer process and the
# reused pid re-exec'd as admin arrive as signer and admin entries.
out=$(sh "$collect" native "$fx/bpftrace.out" x86_64 "$tmp/native.txt" 2>&1); rc=$?
if [ "$rc" = 0 ] && cmp -s "$tmp/native.txt" "$fx/expected-native-x86_64.txt"; then
  ok native_attributes_roles
else bad "native_attributes_roles (rc $rc): $out"; fi

case $out in *"dropped unknown-argv processes: 6"*) ok native_drops_unknown_argv ;; *) bad "native_drops_unknown_argv: $out" ;; esac
# Privacy: only role, subcommand and flag values are printed; anything else as its length.
case $out in *"argv[1], argv[2] = <other:5 bytes>, <none>: 1"*"= <other:20 bytes>, <none>: 1"*"= <none>, <none>: 1"*"= healthcheck, <none>: 1"*"= healthcheck, <other:6 bytes>: 2"*)
  case $out in *bogus* | *s3cr3t* | *nobody*) bad "native_redacts_unknown_argv: raw value printed: $out" ;; *) ok native_redacts_unknown_argv ;; esac ;;
  *) bad "native_redacts_unknown_argv: $out" ;;
esac
grep -q bogus "$tmp/native.txt" && bad "native_drops_unknown_argv: bogus is in the measured lines"
printf '@calls[bogus, 0]: 3\n' >> "$tmp/bad-role.out"
cat "$fx/bpftrace.out" >> "$tmp/bad-role.out"
out=$(sh "$collect" native "$tmp/bad-role.out" x86_64 "$tmp/x.txt" 2>&1) && bad "native_rejects_unknown_role: passed" \
  || case $out in *"unknown role"*) ok native_rejects_unknown_role ;; *) bad "native_rejects_unknown_role: $out" ;; esac

{ cat "$fx/bpftrace.out"; printf '@clone_ns[front]: 2\n'; } > "$tmp/clone.out"
out=$(sh "$collect" native "$tmp/clone.out" x86_64 "$tmp/x.txt" 2>&1) && bad "native_fails_on_clone_namespace_flags: passed" \
  || case $out in *"front called clone with namespace flags"*) ok native_fails_on_clone_namespace_flags ;; *) bad "native_fails_on_clone_namespace_flags: $out" ;; esac

{ cat "$fx/bpftrace.out"; printf '@calls[front, 999]: 1\n'; } > "$tmp/unres.out"
out=$(sh "$collect" native "$tmp/unres.out" x86_64 "$tmp/x.txt" 2>&1) && bad "native_fails_on_unresolvable: passed" \
  || case $out in *"cannot resolve x86_64 syscall 999"*) ok native_fails_on_unresolvable ;; *) bad "native_fails_on_unresolvable: $out" ;; esac

{ cat "$fx/bpftrace.out"; printf '@unknown[]: 2\n'; } > "$tmp/noargv.out"
out=$(sh "$collect" native "$tmp/noargv.out" x86_64 "$tmp/x.txt" 2>&1) && bad "native_fails_on_unread_argv: passed" \
  || case $out in *"2 processes with an empty argv[1]"*) ok native_fails_on_unread_argv ;; *) bad "native_fails_on_unread_argv: $out" ;; esac
{ cat "$fx/bpftrace.out"; printf '@bad_argv_zero: 4\n'; } > "$tmp/argv0.out"
out=$(sh "$collect" native "$tmp/argv0.out" x86_64 "$tmp/x.txt" 2>&1) && bad "native_fails_on_argv0_mismatch: passed" \
  || case $out in *"4 niobiumm execs had an argv[0] that is not the measured binary path"*) ok native_fails_on_argv0_mismatch ;; *) bad "native_fails_on_argv0_mismatch: $out" ;; esac

printf 'Attaching 9 probes...\nready\n' > "$tmp/empty.out"
sh "$collect" native "$tmp/empty.out" x86_64 "$tmp/x.txt" >/dev/null 2>&1 && bad "native_fails_on_empty_trace: passed" || ok native_fails_on_empty_trace

# --- in-process lane ---
# trace-inproc.bt keys counts by the nbm-in-<role> process name; collect strips the prefix.
out=$(sh "$collect" inproc "$fx/bpftrace-inproc.out" x86_64 "$tmp/inproc.txt" 2>&1); rc=$?
[ "$rc" = 0 ] && cmp -s "$tmp/inproc.txt" "$fx/expected-inproc-x86_64.txt" && ok inproc_attributes_roles_by_name \
  || bad "inproc_attributes_roles_by_name (rc $rc): $out $(cat "$tmp/inproc.txt" 2>&1)"
out=$(sh "$collect" inproc "$fx/bpftrace.out" x86_64 "$tmp/x.txt" 2>&1) && bad "inproc_rejects_unprefixed_role: passed" \
  || case $out in *"unknown role"*) ok inproc_rejects_unprefixed_role ;; *) bad "inproc_rejects_unprefixed_role: $out" ;; esac
out=$(sh "$collect" native "$fx/bpftrace-inproc.out" x86_64 "$tmp/x.txt" 2>&1) && bad "native_rejects_inproc_names: passed" \
  || case $out in *"unknown role"*) ok native_rejects_inproc_names ;; *) bad "native_rejects_inproc_names: $out" ;; esac

# --- test executables ---
exes="$here/../seccomp/test-exes.sh"
out=$(sh "$exes" "$fx/cargo-build.json" x86_64-unknown-linux-musl 2>&1); rc=$?
want="/src/target/x86_64-unknown-linux-musl/debug/deps/roles-e2d222b3ad74e843
/src/target/x86_64-unknown-linux-musl/debug/deps/niobiumm-e5f5de267d44f1d7"
[ "$rc" = 0 ] && [ "$out" = "$want" ] && ok test_exes_lists_test_builds_only || bad "test_exes_lists_test_builds_only (rc $rc): $out"
out=$(sh "$exes" "$fx/cargo-build.json" aarch64-unknown-linux-musl 2>&1) && bad "test_exes_rejects_other_triple: passed" \
  || case $out in *"is not built for aarch64-unknown-linux-musl"*) ok test_exes_rejects_other_triple ;; *) bad "test_exes_rejects_other_triple: $out" ;; esac
out=$(sh "$exes" --bin "$fx/cargo-build.json" x86_64-unknown-linux-musl 2>&1)
[ "$out" = /src/target/x86_64-unknown-linux-musl/debug/niobiumm ] && ok test_exes_bin_prints_the_binary || bad "test_exes_bin_prints_the_binary: $out"
grep -v 'debug/niobiumm"' "$fx/cargo-build.json" > "$tmp/nobin.json"
sh "$exes" "$tmp/nobin.json" x86_64-unknown-linux-musl >/dev/null 2>&1 && bad "test_exes_requires_the_binary: passed" || ok test_exes_requires_the_binary
out=$(sh "$exes" --no-bin "$tmp/nobin.json" x86_64-unknown-linux-musl 2>&1); rc=$?
want="/src/target/x86_64-unknown-linux-musl/debug/deps/roles-e2d222b3ad74e843
/src/target/x86_64-unknown-linux-musl/debug/deps/niobiumm-e5f5de267d44f1d7"
[ "$rc" = 0 ] && [ "$out" = "$want" ] && ok test_exes_no_bin_lists_library_tests || bad "test_exes_no_bin_lists_library_tests (rc $rc): $out"

# --- container lane ---
out=$(sh "$collect" container "$fx/ausearch.raw" x86_64 "$tmp/container.txt" 2>&1); rc=$?
if [ "$rc" = 0 ] && cmp -s "$tmp/container.txt" "$fx/expected-container-x86_64.txt"; then
  case $out in *"dropped other-uid records: 1"*) ok container_maps_uids_and_ignores_others ;; *) bad "container_maps_uids_and_ignores_others: $out" ;; esac
else bad "container_maps_uids_and_ignores_others (rc $rc): $out"; fi

sed '1s/compat=0/compat=1/' "$fx/ausearch.raw" > "$tmp/compat.raw"
out=$(sh "$collect" container "$tmp/compat.raw" x86_64 "$tmp/x.txt" 2>&1) && bad "container_fails_on_compat: passed" \
  || case $out in *"compat syscall from front"*) ok container_fails_on_compat ;; *) bad "container_fails_on_compat: $out" ;; esac

sed '1s/syscall=232/syscall=41/' "$fx/ausearch.raw" > "$tmp/socket.raw"
out=$(sh "$collect" container "$tmp/socket.raw" x86_64 "$tmp/x.txt" 2>&1) && bad "container_fails_on_logged_socket: passed" \
  || case $out in *"front logged socket"*) ok container_fails_on_logged_socket ;; *) bad "container_fails_on_logged_socket: $out" ;; esac

out=$(sh "$collect" container "$fx/ausearch.raw" aarch64 "$tmp/x.txt" 2>&1) && bad "container_fails_on_wrong_arch: passed" \
  || case $out in *"is not the runner arch c00000b7"*) ok container_fails_on_wrong_arch ;; *) bad "container_fails_on_wrong_arch: $out" ;; esac

# --- generator ---
mkroot "$tmp/r1"
gen_in "$tmp/r1" generate "$tmp/g1" && gen_in "$tmp/r1" generate "$tmp/g2"
if cmp -s "$tmp/g1/front.json" "$fx/golden/front.json" && cmp -s "$tmp/g1/front.json" "$tmp/g2/front.json" \
  && cmp -s "$tmp/g1/signer.json" "$tmp/g2/signer.json"; then
  ok generate_is_deterministic_and_matches_golden
else bad "generate_is_deterministic_and_matches_golden: $(diff "$fx/golden/front.json" "$tmp/g1/front.json" 2>&1 | head -20)"; fi
n=$(grep -c '"op": "SCMP_CMP_EQ"' "$tmp/g1/signer.json")
grep -q '"value": 1,' "$tmp/g1/signer.json" && [ "$n" = 1 ] && ! grep -q '"value": 2,' "$tmp/g1/signer.json" \
  && ok generate_signer_unix_only || bad "generate_signer_unix_only: $(cat "$tmp/g1/signer.json")"

# The fixed entries the measurement can't see are in every role's allow list.
fixed_ok=1
for r in front signer admin; do
  for n in execve clock_gettime clock_getres gettimeofday time getcpu restart_syscall clock_nanosleep tkill rt_sigreturn; do
    grep -q "\"$n\"" "$tmp/g1/$r.json" || { fixed_ok=0; echo "  $r lacks $n"; }
  done
done
[ "$fixed_ok" = 1 ] && ok generate_adds_fixed_entries || bad generate_adds_fixed_entries
# The runtime group (runc's Go runtime after the filter loads) is in every role's profile,
# measured or not: the names in the allow list, clone as one masked rule.
rt_ok=1
for r in front signer admin; do
  for n in exit gettid prctl madvise nanosleep sched_yield tgkill; do
    grep -q "\"$n\"" "$tmp/g1/$r.json" || { rt_ok=0; echo "  $r lacks $n"; }
  done
  [ "$(grep -c '"clone"' "$tmp/g1/$r.json")" = 1 ] && grep -q '"value": 2114060288,' "$tmp/g1/$r.json" \
    && grep -q '"op": "SCMP_CMP_MASKED_EQ"' "$tmp/g1/$r.json" || { rt_ok=0; echo "  $r lacks the masked clone rule"; }
done
grep -q '^sys signer clone$' "$fx"/measured/*.txt && { rt_ok=0; echo "  fixture measures signer clone, so the test proves nothing"; }
[ "$rt_ok" = 1 ] && ok generate_adds_runtime_group_to_every_role || bad generate_adds_runtime_group_to_every_role
# No allow-all log twins are generated for deployment.
[ ! -e "$tmp/g1/log" ] && ok generate_writes_no_log_twins || bad generate_writes_no_log_twins

mkroot "$tmp/r2"
echo 'sys front memfd_create' >> "$tmp/r2/deploy/seccomp/measured/native-x86_64.txt"
out=$(gen_in "$tmp/r2" generate "$tmp/g3" 2>&1) && bad "generate_fails_on_banned: passed" \
  || case $out in *"banned syscall memfd_create measured for front: remove the call"*) ok generate_fails_on_banned ;; *) bad "generate_fails_on_banned: $out" ;; esac

mkroot "$tmp/r3"
echo 'front write # cfg(feature = "test-hooks") only: example' >> "$tmp/r3/deploy/seccomp/test-only.txt"
if gen_in "$tmp/r3" generate "$tmp/g4" && ! grep -q '"write"' "$tmp/g4/front.json" && grep -q '"read"' "$tmp/g4/front.json"; then
  echo 'front futex # seen in the container lane' >> "$tmp/r3/deploy/seccomp/test-only.txt"
  out=$(gen_in "$tmp/r3" generate "$tmp/g5" 2>&1) && bad "generate_honours_test_only: container name accepted" \
    || case $out in *"seen in the container lane, so it is not test-only"*) ok generate_honours_test_only ;; *) bad "generate_honours_test_only: $out" ;; esac
else bad "generate_honours_test_only: write not dropped"; fi

gen_in "$tmp/r1" log "$tmp/logmode" "$fx/measured/native-x86_64.txt" \
  && grep -q '"defaultAction": "SCMP_ACT_LOG",' "$tmp/logmode/front.json" && ! grep -q defaultErrnoRet "$tmp/logmode/front.json" \
  && ok log_mode_default_is_log || bad log_mode_default_is_log

mkdir -p "$tmp/fresh1" "$tmp/fresh2" "$tmp/fresh3" "$tmp/fresh4"
cp "$fx"/measured/*.txt "$tmp/fresh1/"
echo 'sys front newcall' >> "$tmp/fresh1/native-x86_64.txt"
out=$(gen_in "$tmp/r1" drift "$tmp/fresh1" 2>&1) && bad "drift_detects_new_line: passed" \
  || case $out in *"drift: native-x86_64.txt: sys front newcall"*) ok drift_detects_new_line ;; *) bad "drift_detects_new_line: $out" ;; esac
cp "$fx"/measured/*.txt "$tmp/fresh2/"
gen_in "$tmp/r1" drift "$tmp/fresh2" > /dev/null 2>&1 && ok drift_passes_on_equal_lists || bad drift_passes_on_equal_lists
# The other direction: a committed line no measurement produced fails, unless it is carried.
cp "$fx"/measured/*.txt "$tmp/fresh3/"
grep -v '^sys front epoll_wait$' "$fx/measured/native-x86_64.txt" > "$tmp/fresh3/native-x86_64.txt"
out=$(gen_in "$tmp/r1" drift "$tmp/fresh3" 2>&1) && bad "drift_detects_committed_only_line: passed" \
  || case $out in *"drift: native-x86_64.txt: sys front epoll_wait (committed, not measured"*) ok drift_detects_committed_only_line ;; *) bad "drift_detects_committed_only_line: $out" ;; esac
mkroot "$tmp/r6"
echo 'sys front epoll_wait # example: reached only under load' >> "$tmp/r6/deploy/seccomp/carry-over.txt"
gen_in "$tmp/r6" drift "$tmp/fresh3" > /dev/null 2>&1 && ok drift_honours_carry_over || bad "drift_honours_carry_over: $(gen_in "$tmp/r6" drift "$tmp/fresh3" 2>&1)"
# A runtime-group line on one side only is not drift: those calls are allowed either way.
mkdir -p "$tmp/fresh5"
cp "$fx"/measured/*.txt "$tmp/fresh5/"
echo 'sys signer prctl' >> "$tmp/fresh5/container-x86_64.txt"
gen_in "$tmp/r1" drift "$tmp/fresh5" > /dev/null 2>&1 && ok drift_ignores_runtime_group \
  || bad "drift_ignores_runtime_group: $(gen_in "$tmp/r1" drift "$tmp/fresh5" 2>&1)"
cp "$fx/measured/native-x86_64.txt" "$tmp/fresh4/"
out=$(gen_in "$tmp/r1" drift "$tmp/fresh4" 2>&1) && bad "drift_detects_unmeasured_committed_list: passed" \
  || case $out in *"drift: container-x86_64.txt: committed, but this measurement wrote no such list"*) ok drift_detects_unmeasured_committed_list ;; *) bad "drift_detects_unmeasured_committed_list: $out" ;; esac
mkroot "$tmp/r7"
gen_in "$tmp/r7" generate > /dev/null 2>&1
echo 'sys front nosuchline # example' >> "$tmp/r7/deploy/seccomp/carry-over.txt"
out=$(gen_in "$tmp/r7" check 2>&1) && bad "check_detects_stale_carry_over: passed" \
  || case $out in *"names lines no committed list has: sys front nosuchline"*) ok check_detects_stale_carry_over ;; *) bad "check_detects_stale_carry_over: $out" ;; esac

# --- *at forms, architectures, socket families ---
mkroot "$tmp/r8"
printf 'sys admin rename\nsys admin stat\nsys admin open\n' >> "$tmp/r8/deploy/seccomp/measured/native-x86_64.txt"
if gen_in "$tmp/r8" generate "$tmp/g8" > /dev/null 2>&1; then
  miss=''
  for n in renameat renameat2 newfstatat openat rename stat open; do grep -q "\"$n\"" "$tmp/g8/admin.json" || miss="$miss $n"; done
  grep -q '"renameat"' "$tmp/g8/front.json" && miss="$miss (front gained renameat)"
  [ -z "$miss" ] && ok generate_adds_at_forms || bad "generate_adds_at_forms: missing$miss"
else bad "generate_adds_at_forms: generate failed"; fi
gen_in "$tmp/r8" log "$tmp/log8" "$tmp/r8/deploy/seccomp/measured/native-x86_64.txt" \
  && ! grep -q '"renameat"' "$tmp/log8/admin.json" && ok log_mode_adds_no_at_forms || bad log_mode_adds_no_at_forms
mkroot "$tmp/r9"
cp "$fx/measured/native-x86_64.txt" "$tmp/r9/deploy/seccomp/measured/native-aarch64.txt"
out=$(gen_in "$tmp/r9" generate "$tmp/g9" 2>&1) && bad "generate_refuses_unmeasured_arch: passed" \
  || case $out in *"aarch64 is not a measured architecture"*) ok generate_refuses_unmeasured_arch ;; *) bad "generate_refuses_unmeasured_arch: $out" ;; esac
mkroot "$tmp/r10"
echo 'af signer 2' >> "$tmp/r10/deploy/seccomp/measured/native-x86_64.txt"
out=$(gen_in "$tmp/r10" generate "$tmp/g10" 2>&1) && bad "generate_refuses_unlisted_family: passed" \
  || case $out in *"socket family 2 measured for signer is not on its allowed list"*) ok generate_refuses_unlisted_family ;; *) bad "generate_refuses_unlisted_family: $out" ;; esac

# --- in-process lane ---
# inproc <root> <lines>: writes the root's inproc-x86_64.txt.
# shellcheck disable=SC2059 # the fixture lines are the format, with \n escapes.
inproc() { printf "$2" > "$1/deploy/seccomp/measured/inproc-x86_64.txt"; }
# shellcheck disable=SC2059 # as above.
review() { printf "$2" >> "$1/deploy/seccomp/inproc-only.txt"; }
mkroot "$tmp/r11"
echo 'sys admin rename' >> "$tmp/r11/deploy/seccomp/measured/native-x86_64.txt"
inproc "$tmp/r11" 'sys admin read\nsys admin renameat\naf admin 1\n'
gen_in "$tmp/r11" generate "$tmp/g11" > /dev/null 2>&1 && ok inproc_line_already_allowed_needs_no_review \
  || bad "inproc_line_already_allowed_needs_no_review: $(gen_in "$tmp/r11" generate "$tmp/g11" 2>&1)"
inproc "$tmp/r11" 'sys admin symlink\naf admin 2\n'
out=$(gen_in "$tmp/r11" generate "$tmp/g11" 2>&1) && bad "inproc_unreviewed_line_fails: passed" \
  || case $out in *"no binary lane reaches"*"sys admin symlink"*"af admin 2"*) ok inproc_unreviewed_line_fails ;; *) bad "inproc_unreviewed_line_fails: $out" ;; esac
mkroot "$tmp/r12"
inproc "$tmp/r12" 'sys admin fsync\nsys admin symlink\nsys admin mknodat\naf admin 2\nsys admin chmod\n'
review "$tmp/r12" 'keep sys admin fsync # example call site\ndrop sys admin symlink # example fixture\ndrop sys admin mknodat # example fixture\ndrop af admin 2 # example fixture\nkeep sys admin chmod # example call site\n'
if gen_in "$tmp/r12" generate "$tmp/g12" > /dev/null 2>&1; then
  grep -q '"fsync"' "$tmp/g12/admin.json" && grep -q '"fchmodat"' "$tmp/g12/admin.json" && ! grep -q '"symlink"' "$tmp/g12/admin.json" \
    && ! grep -q '"mknodat"' "$tmp/g12/admin.json" && ! grep -q '"value": 2,' "$tmp/g12/admin.json" \
    && ! grep -q '"fsync"' "$tmp/g12/front.json" && ok inproc_review_keeps_and_drops || bad "inproc_review_keeps_and_drops: $(cat "$tmp/g12/admin.json")"
else bad "inproc_review_keeps_and_drops: $(gen_in "$tmp/r12" generate "$tmp/g12" 2>&1)"; fi
mkroot "$tmp/r13"
inproc "$tmp/r13" 'sys admin mknodat\n'
review "$tmp/r13" 'keep sys admin mknodat # example\n'
out=$(gen_in "$tmp/r13" generate "$tmp/g13" 2>&1) && bad "inproc_keep_of_banned_fails: passed" \
  || case $out in *"banned syscall mknodat kept for admin"*) ok inproc_keep_of_banned_fails ;; *) bad "inproc_keep_of_banned_fails: $out" ;; esac
mkroot "$tmp/r14"
inproc "$tmp/r14" 'sys admin read\n'
review "$tmp/r14" 'drop sys admin read # example\n'
out=$(gen_in "$tmp/r14" generate "$tmp/g14" 2>&1) && bad "inproc_stale_review_fails: passed" \
  || case $out in *"\"sys read\" for admin is not an in-process-only measured line"*) ok inproc_stale_review_fails ;; *) bad "inproc_stale_review_fails: $out" ;; esac
gen_in "$tmp/r12" log "$tmp/log12" "$tmp/r12/deploy/seccomp/measured/inproc-x86_64.txt" > /dev/null 2>&1 \
  && bad "log_mode_refuses_inproc: passed" || ok log_mode_refuses_inproc

mkroot "$tmp/r4"
gen_in "$tmp/r4" generate >/dev/null 2>&1
if gen_in "$tmp/r4" check >/dev/null 2>&1; then
  sed 's/"read"/"readv"/' "$tmp/r4/deploy/seccomp/front.json" > "$tmp/edited" && mv "$tmp/edited" "$tmp/r4/deploy/seccomp/front.json"
  out=$(gen_in "$tmp/r4" check 2>&1) && bad "check_detects_hand_edit: passed" \
    || case $out in *"front.json differs"*) ok check_detects_hand_edit ;; *) bad "check_detects_hand_edit: $out" ;; esac
else bad "check_detects_hand_edit: clean copy fails check"; fi
gen_in "$tmp/r4" generate >/dev/null 2>&1
gen_in "$tmp/r4" generate >/dev/null 2>&1
grep -v 'signer.json' "$fx/compose.yaml" > "$tmp/r4/deploy/compose.yaml"
out=$(gen_in "$tmp/r4" check 2>&1) && bad "check_requires_compose_profiles: passed" \
  || case $out in *"applies a seccomp profile 2 times"*) ok check_requires_compose_profiles ;; *) bad "check_requires_compose_profiles: $out" ;; esac

[ "$fail" = 0 ] && echo "seccomp profile tests ok"
exit $fail
