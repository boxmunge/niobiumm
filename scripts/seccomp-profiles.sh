#!/bin/sh
# Per-role seccomp profiles generated from the measured syscall lists.
#   seccomp-profiles.sh generate [<out-dir>]           deploy/seccomp/{front,signer,admin}.json
#   seccomp-profiles.sh log <out-dir> <measured>...    log-mode profiles for the container lane
#   seccomp-profiles.sh check                          committed JSON == generated; compose applies it
#   seccomp-profiles.sh drift <fresh-dir>              fresh lines missing from the committed lists
# Inputs: deploy/seccomp/measured/*.txt and deploy/seccomp/test-only.txt.
# NBM_SECCOMP_ROOT overrides the repo root (tests only).
set -eu
export LC_ALL=C
root=${NBM_SECCOMP_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
dir=$root/deploy/seccomp
measured=$dir/measured
testonly=$dir/test-only.txt
roles="front signer admin"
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
  while ((getline l < testonly) > 0) {
    if (l ~ /^[ \t]*(#|$)/) continue
    if (l !~ /^(front|signer|admin) [a-z_][a-z0-9_]* # ./) fail(testonly ": bad line (want <role> <name> # <reason>): " l)
    split(l, t, " ")
    if (t[1] == role) drop[t[2]] = 1
  }
}
NF == 0 { next }
{
  if (NF != 3 || ($1 != "sys" && $1 != "af") || ($2 != "front" && $2 != "signer" && $2 != "admin"))
    fail(FILENAME ":" FNR ": bad line: " $0)
  if ($1 == "sys" && $3 !~ /^[a-z_][a-z0-9_]*$/) fail(FILENAME ":" FNR ": bad name: " $0)
  if ($1 == "af" && $3 !~ /^[0-9]+$/) fail(FILENAME ":" FNR ": bad family: " $0)
  if ($2 != role) next
  if ($1 == "af") { fam[$3 + 0] = 1; next }
  names[$3] = 1
  if (FILENAME ~ /(^|\/)container-[^\/]*$/) container[$3] = 1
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
  sock = ("socket" in names); cl = ("clone" in names)
  nf = 0; for (f in fam) nf++
  if (sock != (nf > 0)) fail(role ": socket and its af lines disagree")
  delete names["socket"]; delete names["clone"]; delete names["clone3"]
  nfx = split(ENVIRON["fixed"], fx, " ")
  for (i = 1; i <= nfx; i++) names[fx[i]] = 1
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
function arg(name, action, value, op) {
  print "    {"; print "      \"names\": ["; print "        \"" name "\""; print "      ],"
  print "      \"action\": \"" action "\","
  print "      \"args\": ["; print "        {"
  print "          \"index\": 0,"; print "          \"value\": " value ","; print "          \"valueTwo\": 0,"
  print "          \"op\": \"" op "\""; print "        }"; print "      ]"; print "    },"
}'

# render <generate|log> <out-dir> <measured-file>...
render() {
  mode=$1 out=$2
  shift 2
  [ "$#" -gt 0 ] || die "no measured lists"
  for f in "$@"; do [ -f "$f" ] || die "$f is missing"; done
  [ -f "$testonly" ] || die "$testonly is missing"
  mkdir -p "$out"
  for role in $roles; do
    banned="$banned" fixed="$fixed" awk -v role="$role" -v mode="$mode" -v testonly="$testonly" \
      "$profile_awk" "$@" > "$out/$role.json.tmp" || { rm -f "$out/$role.json.tmp"; exit 1; }
    mv "$out/$role.json.tmp" "$out/$role.json"
  done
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
  echo "seccomp profiles ok"
  ;;
drift)
  [ "$#" -eq 1 ] || die "usage: drift <fresh-dir>"
  set -- "$1"/*.txt
  [ -f "$1" ] || die "no fresh measured lists"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  found=0
  for f in "$@"; do
    base=$(basename "$f")
    sort -u "$f" > "$tmp/fresh"
    if [ -f "$measured/$base" ]; then sort -u "$measured/$base" > "$tmp/committed"; else : > "$tmp/committed"; fi
    comm -23 "$tmp/fresh" "$tmp/committed" > "$tmp/new"
    while IFS= read -r l; do
      echo "drift: $base: $l"
      found=1
    done < "$tmp/new"
  done
  [ "$found" -eq 0 ] || die "fresh measurement has lines missing from $measured"
  echo "no drift"
  ;;
*) die "usage: seccomp-profiles.sh generate [<out-dir>] | log <out-dir> <measured>... | check | drift <fresh-dir>" ;;
esac
