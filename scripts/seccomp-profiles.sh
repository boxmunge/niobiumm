#!/bin/sh
# Per-role seccomp profiles generated from the measured syscall lists.
#   seccomp-profiles.sh generate [<out-dir>]           deploy/seccomp/{front,signer,admin}.json
#   seccomp-profiles.sh log <out-dir> <measured>...    log-mode profiles for the container lane
#   seccomp-profiles.sh check                          committed JSON == generated; compose applies it
#   seccomp-profiles.sh drift <fresh-dir>              fresh and committed lists differ, either way
# Inputs (deploy/seccomp/): measured/<lane>-<arch>.txt with lane native (the binary suites),
# container (the container suite) or inproc (the library crates' own suites, run in the test
# process); test-only.txt; inproc-only.txt; carry-over.txt (drift only).
# NBM_SECCOMP_ROOT overrides the repo root (tests only); NBM_SECCOMP_ARCHS the measured
# architectures (scripts/seccomp/measure.sh's draft profiles only).
set -eu
export LC_ALL=C
root=${NBM_SECCOMP_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
dir=$root/deploy/seccomp
measured=$dir/measured
testonly=$dir/test-only.txt
inproconly=$dir/inproc-only.txt
carryover=$dir/carry-over.txt
roles="front signer admin"
# The architectures the seccomp workflow measures; a list for any other is refused, because
# every list is applied under both architectures.
archs=${NBM_SECCOMP_ARCHS:-x86_64}
# Socket families each role may open; any other measured family is a hard failure.
families="front=1,2 signer=1 admin=1"
# The dirfd-relative form of each path-based call (docs/decisions.md): a measured call also
# allows the same operation through its *at form, which rustix and newer libcs issue instead
# (and the only form arm64 has). Applied to the deployed profiles, not the log-mode ones.
at_forms="rename=renameat,renameat2 stat=newfstatat lstat=newfstatat mkdir=mkdirat unlink=unlinkat
link=linkat readlink=readlinkat chown=fchownat chmod=fchmodat access=faccessat,faccessat2 open=openat"
# A measured name on this list is a hard failure; there is no exception mechanism.
banned="ptrace process_vm_readv process_vm_writev mount umount2 pivot_root chroot unshare setns
bpf perf_event_open keyctl add_key request_key userfaultfd io_uring_setup io_uring_enter
io_uring_register kexec_load kexec_file_load init_module finit_module delete_module memfd_create
open_by_handle_at name_to_handle_at reboot swapon swapoff syslog acct quotactl mknod mknodat
personality setuid setgid setreuid setregid setresuid setresgid setgroups capset fanotify_init
fsopen fsmount move_mount open_tree pidfd_getfd kcmp iopl ioperm modify_ldt settimeofday
clock_settime adjtimex clock_adjtime sethostname setdomainname mount_setattr fspick
process_madvise pidfd_open pidfd_send_signal migrate_pages move_pages seccomp"
# Always allowed: calls the measurement cannot see or must not depend on.
#   execve           runc execs the entrypoint and every healthcheck after loading the filter
#   clock_gettime clock_getres gettimeofday time getcpu
#                    vDSO calls: the real syscall happens only on hosts without a vDSO-capable
#                    clocksource, and Rust std unwraps clock_gettime (a refusal aborts the role)
#   restart_syscall  the kernel resumes an interrupted sleep or wait (SIGSTOP/SIGCONT, freezer thaw)
#   clock_nanosleep  arm64 musl's sleep path (x86_64 uses nanosleep), for parity
#   tkill            musl's abort() raises SIGABRT with it; without it a panic dies by SIGSEGV
#   rt_sigreturn     return from any signal handler (Rust std installs SIGSEGV/SIGBUS handlers)
fixed="execve clock_gettime clock_getres gettimeofday time getcpu restart_syscall clock_nanosleep tkill rt_sigreturn"
# Also always allowed: runc's Go runtime between loading the filter and the exec (container
# start, and every `docker exec` healthcheck). Its scheduler, GC and sysmon threads run there
# on their own timing, so a measurement sees each call on only some runs, and a refused clone
# is fatal to Go ("failed to create new OS thread").
#   clone        start a thread (Go directly, or glibc's pthread_create after clone3 gets
#                ENOSYS); emitted with the same namespace-flag mask as every clone rule
#   exit         end a thread (Go's thread exit; glibc's thread exit)
#   gettid       a new thread's setup
#   prctl        the runtime names new anonymous mappings (PR_SET_VMA)
#   madvise      the scavenger and GC return memory; glibc frees an exited thread's stack
#   nanosleep    Go's usleep: sysmon's poll interval and spin back-off
#   sched_yield  Go's osyield in its spin locks and stop-the-world
#   tgkill       Go's goroutine preemption signal to one of its own threads
# The rest of what runs there (futex, mmap, munmap, mprotect, rt_sigprocmask, sigaltstack,
# getpid, epoll_pwait, arch_prctl) is measured for every role already. Not added: lseek
# (neither runc's last steps nor the Go runtime seek), set_robust_list and rseq (glibc
# carries on when a new thread's call is refused).
runtime="clone exit gettid prctl madvise nanosleep sched_yield tgkill"
fixed="$fixed $runtime"

die() { echo "seccomp-profiles: $*" >&2; exit 1; }

# One role's profile on stdout. Rule order (fixed, so `cmp` works): the allow list,
# one socket rule per family, the clone namespace mask, clone3 -> ENOSYS.
# shellcheck disable=SC2016 # awk program, not shell.
profile_awk='
function fail(m) { print "seccomp-profiles: " m > "/dev/stderr"; failed = 1; exit 1 }
function sortk(a, out,   k, n, i, j, t) {
  n = 0
  for (k in a) out[++n] = k
  for (i = 2; i <= n; i++) {
    t = out[i]
    for (j = i - 1; j > 0 && (num ? out[j] + 0 > t + 0 : out[j] > t); j--) out[j + 1] = out[j]
    out[j + 1] = t
  }
  return n
}
BEGIN {
  nb = split(ENVIRON["banned"], b, /[ \t\n]+/)
  for (i = 1; i <= nb; i++) if (b[i] != "") isbanned[b[i]] = 1
  na = split(ENVIRON["archs"], b, " ")
  for (i = 1; i <= na; i++) okarch[b[i]] = 1
  nf = split(ENVIRON["families"], b, " ")
  for (i = 1; i <= nf; i++) {
    split(b[i], kv, "=")
    if (kv[1] != role) continue
    nfm = split(kv[2], fm, ",")
    for (j = 1; j <= nfm; j++) okfam[fm[j] + 0] = 1
  }
  ne = split(ENVIRON["at_forms"], b, /[ \t\n]+/)
  for (i = 1; i <= ne; i++) {
    if (b[i] == "") continue
    split(b[i], kv, "=")
    atform[kv[1]] = kv[2]
  }
  while ((getline l < testonly) > 0) {
    if (l ~ /^[ \t]*(#|$)/) continue
    if (l !~ /^(front|signer|admin) [a-z_][a-z0-9_]* # ./) fail(testonly ": bad line (want <role> <name> # <reason>): " l)
    split(l, t, " ")
    if (t[1] == role) drop[t[2]] = 1
  }
  # In-process lane lines the binary lanes do not reach: each is reviewed as keep (a real
  # call site in the code of the role) or drop (the test harness or a fixture, never the role).
  if (mode != "log") while ((getline l < inproconly) > 0) {
    if (l ~ /^[ \t]*(#|$)/) continue
    if (l !~ /^(keep|drop) (sys|af) (front|signer|admin) [a-z0-9_]+ # ./)
      fail(inproconly ": bad line (want <keep|drop> <sys|af> <role> <value> # <reason>): " l)
    split(l, t, " ")
    if (t[3] == role) cls[t[2] " " t[4]] = t[1]
  }
}
FNR == 1 {
  fn = FILENAME; sub(/.*\//, "", fn)
  if (fn !~ /^(native|container|inproc)-[a-z0-9_]+\.txt$/) fail(FILENAME ": not a <native|container|inproc>-<arch>.txt list")
  lane = fn; sub(/-.*/, "", lane)
  arch = fn; sub(/^[a-z]+-/, "", arch); sub(/\.txt$/, "", arch)
  if (!(arch in okarch)) fail(FILENAME ": " arch " is not a measured architecture (" ENVIRON["archs"] ")")
  if (lane == "inproc" && mode == "log") fail(FILENAME ": log-mode profiles take the native lane only")
}
NF == 0 { next }
{
  if (NF != 3 || ($1 != "sys" && $1 != "af") || ($2 != "front" && $2 != "signer" && $2 != "admin"))
    fail(FILENAME ":" FNR ": bad line: " $0)
  if ($1 == "sys" && $3 !~ /^[a-z_][a-z0-9_]*$/) fail(FILENAME ":" FNR ": bad name: " $0)
  if ($1 == "af" && $3 !~ /^[0-9]+$/) fail(FILENAME ":" FNR ": bad family: " $0)
  if ($2 != role) next
  if ($1 == "af") { if (lane == "inproc") ifam[$3 + 0] = 1; else fam[$3 + 0] = 1; next }
  if (lane == "inproc") { inproc[$3] = 1; next }
  names[$3] = 1
  if (lane == "container") container[$3] = 1
}
END {
  if (failed) exit 1
  for (n in names) { any = 1; if (n in isbanned) fail("banned syscall " n " measured for " role ": remove the call; a banned syscall is never allowed") }
  if (!any) fail("no measured syscalls for " role)
  for (d in drop) {
    if (!(d in names)) fail("test-only entry " role " " d " is not measured")
    if (d in container) fail("test-only entry " role " " d " was seen in the container lane, so it is not test-only")
    delete names[d]
  }
  nfx = split(ENVIRON["fixed"], fx, " ")
  for (i = 1; i <= nfx; i++) names[fx[i]] = 1
  if (mode != "log") widen()
  # The in-process lane adds only what it alone reached, and only as inproc-only.txt says.
  for (n in inproc) {
    if (n in names || n == "clone3") continue
    k = "sys " n
    if (!(k in cls)) { unclassified = unclassified "\n  sys " role " " n; continue }
    used[k] = 1
    if (cls[k] == "keep") { names[n] = 1; kept = 1 }
  }
  for (f in ifam) {
    if (f in fam) continue
    k = "af " f
    if (!(k in cls)) { unclassified = unclassified "\n  af " role " " f; continue }
    used[k] = 1
    if (cls[k] == "keep") fam[f] = 1
  }
  if (unclassified != "")
    fail("in-process lane lines no binary lane reaches; review each into " inproconly " as keep or drop:" unclassified)
  for (k in cls) if (!(k in used)) fail(inproconly ": \"" k "\" for " role " is not an in-process-only measured line: remove it")
  if (kept) widen()
  for (n in names) if (n in isbanned) fail("banned syscall " n " kept for " role " from the in-process lane: a banned syscall is never allowed")
  for (f in fam) if (!(f in okfam)) fail("socket family " f " measured for " role " is not on its allowed list (" ENVIRON["families"] ")")
  sock = ("socket" in names); cl = ("clone" in names)
  nf = 0; for (f in fam) nf++
  if (sock != (nf > 0)) fail(role ": socket and its af lines disagree")
  delete names["socket"]; delete names["clone"]; delete names["clone3"]
  print "{"
  print "  \"defaultAction\": \"" (mode == "log" ? "SCMP_ACT_LOG" : "SCMP_ACT_ERRNO") "\","
  if (mode != "log") print "  \"defaultErrnoRet\": 1,"
  print "  \"archMap\": ["
  print "    {"; print "      \"architecture\": \"SCMP_ARCH_X86_64\","; print "      \"subArchitectures\": []"; print "    },"
  print "    {"; print "      \"architecture\": \"SCMP_ARCH_AARCH64\","; print "      \"subArchitectures\": []"; print "    }"
  print "  ],"
  print "  \"syscalls\": ["
  print "    {"; print "      \"names\": ["
  num = 0; n = sortk(names, s)
  for (i = 1; i <= n; i++) print "        \"" s[i] "\"" (i < n ? "," : "")
  print "      ],"; print "      \"action\": \"SCMP_ACT_ALLOW\""; print "    },"
  num = 1; n = sortk(fam, s)
  for (i = 1; i <= n; i++) arg("socket", "SCMP_ACT_ALLOW", s[i], "SCMP_CMP_EQ")
  if (cl) arg("clone", "SCMP_ACT_ALLOW", 2114060288, "SCMP_CMP_MASKED_EQ")
  print "    {"; print "      \"names\": ["; print "        \"clone3\""; print "      ],"
  print "      \"action\": \"SCMP_ACT_ERRNO\","; print "      \"errnoRet\": 38"; print "    }"
  print "  ]"
  print "}"
}
# Adds the *at form of every allowed path-based call (at_forms).
function widen(   n, m, i, w) {
  for (n in names) if (n in atform) {
    m = split(atform[n], w, ",")
    for (i = 1; i <= m; i++) names[w[i]] = 1
  }
}
function arg(name, action, value, op) {
  print "    {"; print "      \"names\": ["; print "        \"" name "\""; print "      ],"
  print "      \"action\": \"" action "\","
  print "      \"args\": ["; print "        {"
  print "          \"index\": 0,"; print "          \"value\": " value ","; print "          \"valueTwo\": 0,"
  print "          \"op\": \"" op "\""; print "        }"; print "      ]"; print "    },"
}
'

# render <generate|log> <out-dir> <measured-file>...
render() {
  mode=$1 out=$2
  shift 2
  [ "$#" -gt 0 ] || die "no measured lists"
  for f in "$@"; do [ -f "$f" ] || die "$f is missing"; done
  [ -f "$testonly" ] || die "$testonly is missing"
  [ "$mode" = log ] || [ -f "$inproconly" ] || die "$inproconly is missing"
  mkdir -p "$out"
  for role in $roles; do
    banned="$banned" fixed="$fixed" archs="$archs" families="$families" at_forms="$at_forms" \
      awk -v role="$role" -v mode="$mode" -v testonly="$testonly" -v inproconly="$inproconly" \
      "$profile_awk" "$@" > "$out/$role.json.tmp" || { rm -f "$out/$role.json.tmp"; exit 1; }
    mv "$out/$role.json.tmp" "$out/$role.json"
  done
}

# carried_lines <out>: the carried lines, without their reasons, sorted; fails on a malformed line.
carried_lines() {
  [ -f "$carryover" ] || die "$carryover is missing"
  awk -v f="$carryover" '
    /^[ \t]*(#|$)/ { next }
    !/^(sys|af) (front|signer|admin) [a-z0-9_]+ # ./ { print "seccomp-profiles: " f ": bad line (want <sys|af> <role> <value> # <reason>): " $0 > "/dev/stderr"; bad = 1; next }
    { print $1, $2, $3 }
    END { exit bad }' "$carryover" > "$1.raw" || exit 1
  sort -u "$1.raw" > "$1"
}

committed_lists() {
  set -- "$measured"/*.txt
  [ -f "$1" ] || die "no measured lists in $measured"
  printf '%s\n' "$@"
}

cmd=${1:-}
[ "$#" -gt 0 ] && shift
case $cmd in
generate)
  [ "$#" -le 1 ] || die "usage: generate [<out-dir>]"
  lists=$(committed_lists)
  # shellcheck disable=SC2086 # list paths come from our own glob and hold no spaces.
  render generate "${1:-$dir}" $lists
  ;;
log)
  [ "$#" -ge 2 ] || die "usage: log <out-dir> <measured-file>..."
  out=$1
  shift
  render log "$out" "$@"
  ;;
check)
  [ "$#" -eq 0 ] || die "usage: check"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  sh "$0" generate "$tmp"
  for role in $roles; do
    [ -f "$dir/$role.json" ] || die "$dir/$role.json is missing: run seccomp-profiles.sh generate"
    cmp -s "$tmp/$role.json" "$dir/$role.json" || die "$dir/$role.json differs from the generated profile: run seccomp-profiles.sh generate"
  done
  # shellcheck disable=SC2016 # literal compose text.
  n=$(grep -cF 'seccomp=${NBM_SECCOMP_DIR:?' "$root/deploy/compose.yaml" || true)
  [ "$n" -eq 3 ] || die "deploy/compose.yaml applies a seccomp profile $n times, want 3 (one per role)"
  carried_lines "$tmp/carried"
  cat "$measured"/*.txt | sort -u > "$tmp/all"
  comm -23 "$tmp/carried" "$tmp/all" > "$tmp/stale"
  [ ! -s "$tmp/stale" ] || die "$carryover names lines no committed list has: $(tr '\n' ';' < "$tmp/stale")"
  echo "seccomp profiles ok"
  ;;
drift)
  # Both directions: a fresh line the committed list lacks (a new call), and a committed line
  # the fresh list lacks (a call no longer made, or a line nothing measured) unless
  # carry-over.txt names it with a reason. A committed list for a measured architecture
  # needs a fresh counterpart.
  [ "$#" -eq 1 ] || die "usage: drift <fresh-dir>"
  fresh=$1
  set -- "$fresh"/*.txt
  [ -f "$1" ] || die "no fresh measured lists"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  carried_lines "$tmp/carried"
  # Runtime-group lines are allowed whether or not a run reaches them, so they never drift.
  for role in $roles; do for n in $runtime; do echo "sys $role $n"; done; done | sort -u > "$tmp/runtime"
  found=0
  : > "$tmp/archs"
  for f in "$@"; do
    base=$(basename "$f")
    case $base in native-*.txt | container-*.txt | inproc-*.txt) ;; *) die "$f: not a <native|container|inproc>-<arch>.txt list" ;; esac
    a=${base#*-}
    echo "${a%.txt}" >> "$tmp/archs"
    sort -u "$f" | comm -23 - "$tmp/runtime" > "$tmp/fresh"
    if [ -f "$measured/$base" ]; then sort -u "$measured/$base" | comm -23 - "$tmp/runtime" > "$tmp/committed"; else : > "$tmp/committed"; fi
    comm -23 "$tmp/fresh" "$tmp/committed" > "$tmp/new"
    comm -13 "$tmp/fresh" "$tmp/committed" | comm -23 - "$tmp/carried" > "$tmp/gone"
    while IFS= read -r l; do
      echo "drift: $base: $l"
      found=1
    done < "$tmp/new"
    while IFS= read -r l; do
      echo "drift: $base: $l (committed, not measured: remove it, or carry it in carry-over.txt with a reason)"
      found=1
    done < "$tmp/gone"
  done
  for c in "$measured"/*.txt; do
    [ -f "$c" ] || continue
    base=$(basename "$c")
    a=${base#*-}
    grep -Fqx "${a%.txt}" "$tmp/archs" || continue
    [ -f "$fresh/$base" ] || { echo "drift: $base: committed, but this measurement wrote no such list"; found=1; }
  done
  [ "$found" -eq 0 ] || die "the fresh measurement and $measured differ"
  echo "no drift"
  ;;
*) die "usage: seccomp-profiles.sh generate [<out-dir>] | log <out-dir> <measured>... | check | drift <fresh-dir>" ;;
esac
