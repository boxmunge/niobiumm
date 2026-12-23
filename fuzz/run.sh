#!/bin/sh
# The fuzz runner: the per-target table and every way a target is run.
#
#   sh fuzz/run.sh seeds    [target...]   every seed (and regression) once, -runs=0
#                                         (NBM_FUZZ_EXPECT_SOME=1: wrapped-valid-* seeds only)
#   sh fuzz/run.sh campaign [target...]   the long run; needs NBM_FUZZ_CAMPAIGN_GO=yes
#   sh fuzz/run.sh timing   [target...]   replay with -s none and NBM_FUZZ_BUDGET_MS=100
#   sh fuzz/run.sh tmin <target> <file>   minimise one artifact
#   sh fuzz/run.sh cmin <target>          minimise one corpus
#   sh fuzz/run.sh flags <target>         the long-run libFuzzer flags (the nightly job's)
#   sh fuzz/run.sh table                  the target table
#   sh fuzz/run.sh seal <out.age> <path>...  tar the paths and encrypt them to the age public
#                                         key in NBM_FUZZ_RECIPIENT (the nightly job's findings)
#
# Campaign limits: at most NBM_FUZZ_SLOTS (2) running fuzz binaries on the whole machine (a
# stopped one doesn't count), at nice 19; a new target starts only while the 1-minute load is
# at most NBM_FUZZ_MAX_LOAD (20). NBM_FUZZ_SECONDS overrides the per-tier duration (for
# re-running a stopped target for its remaining time). Every limit must be an integer and the
# load must parse, or the runner stops: it never fails open.
set -u
cd "$(dirname "$0")/.." || exit 2

# name tier max_len parsers kind
#   parsers: the spec §18.1 item 5 parsers the target covers, comma-separated (the inventory
#   guard requires every one); kind: str = the target reads UTF-8 text
# BEGIN TARGETS
TARGETS='
authorize_query 1 65536 authorize-query str
cookie_header 1 65536 cookie bytes
txn_cookie 1 65536 txn-cookie bytes
form_token 1 65536 form-token bytes
jws 1 65536 jws bytes
end_session_query 1 65536 authorize-query bytes
token_form 1 65536 token-form,basic-auth bytes
redirect_uri 1 65536 redirect-uri str
config_file 2 65536 config bytes
journal_line 2 65536 journal-line bytes
journal_line_diff 2 65536 journal-line bytes
journal_file 2 65536 journal-line bytes
staged_event 2 65536 staged-event bytes
intent_record 2 65536 intent-record bytes
store_open 2 65536 store-open bytes
journal_history 2 65536 journal-line bytes
socket_line 3 600000 socket-line bytes
realm_apply 3 600000 realm-apply bytes
finalise_args 3 65536 socket-line bytes
'
# END TARGETS

# The fuzz settings' single home. A replay is short; a long run
# (campaign, nightly) gets 2 GiB of RSS, as allocator retention under ASan grows with the
# corpus. The 64 MiB per-allocation limit is the per-input bound in both.
FLAGS='-timeout=1 -malloc_limit_mb=64 -use_value_profile=1'
SHORT_RSS=1024
LONG_RSS=2048
# NBM_FUZZ_SLOTS overrides the slot count on a machine with spare compute (default 2).
SLOTS=${NBM_FUZZ_SLOTS:-2}
MAX_LOAD=${NBM_FUZZ_MAX_LOAD:-20}
# The nightly toolchain; CI uses the floating `nightly`, a workstation may pin a dated one.
TC=${NBM_FUZZ_TOOLCHAIN:-nightly}
POLL=${NBM_FUZZ_POLL:-30}
LOGS=fuzz/logs

die() { echo "run.sh: $*" >&2; exit 1; }

row() { printf '%s\n' "$TARGETS" | awk -v t="$1" '$1 == t'; }
field() { row "$1" | awk -v n="$2" '{print $n}'; }
all_targets() { printf '%s\n' "$TARGETS" | awk 'NF {print $2, $1}' | sort -n | awk '{print $2}'; }

check_target() { [ -n "$(row "$1")" ] || die "unknown target '$1' (not in the TARGETS table)"; }

targets_or_all() {
  if [ "$#" -eq 0 ]; then all_targets; else
    for t in "$@"; do check_target "$t"; echo "$t"; done
  fi
}

# flags_for <target> [long]
flags_for() {
  rss=$SHORT_RSS
  [ "${2:-}" = long ] && rss=$LONG_RSS
  echo "$FLAGS -rss_limit_mb=$rss -max_len=$(field "$1" 3)"
}

is_int() { case $1 in '' | *[!0-9]*) return 1 ;; *) return 0 ;; esac; }

# Fail closed: a limit that isn't a number would open the gates.
check_limits() {
  is_int "$SLOTS" && [ "$SLOTS" -ge 1 ] || die "NBM_FUZZ_SLOTS must be a positive integer, not '$SLOTS'"
  is_int "$MAX_LOAD" || die "NBM_FUZZ_MAX_LOAD must be an integer, not '$MAX_LOAD'"
  is_int "$POLL" && [ "$POLL" -ge 1 ] || die "NBM_FUZZ_POLL must be a positive integer, not '$POLL'"
  [ -z "${NBM_FUZZ_SECONDS:-}" ] || is_int "$NBM_FUZZ_SECONDS" ||
    die "NBM_FUZZ_SECONDS must be an integer, not '$NBM_FUZZ_SECONDS'"
}

tier_seconds() {
  if [ -n "${NBM_FUZZ_SECONDS:-}" ]; then echo "$NBM_FUZZ_SECONDS"; return; fi
  case $(field "$1" 2) in
    1) echo 14400 ;;
    2) echo 7200 ;;
    3) echo 3600 ;;
    *) die "target $1 has no tier" ;;
  esac
}

# The 1-minute load. macOS separates the averages with spaces, Linux with ", "; a comma
# decimal ("0,50") or anything else that isn't a plain number stops the runner.
load1() {
  l=$(LC_ALL=C uptime | sed 's/.*load averages*: *//; s/,  */ /g' | awk '{print $1}')
  case $l in
    '' | *[!0-9.]* | *.*.* | .*) die "cannot read the 1-minute load from uptime (got '$l'); not starting anything" ;;
  esac
  echo "$l"
}

# Input directories for a replay: seeds, then regressions and corpus when present.
replay_dirs() {
  d="fuzz/seeds/$1"
  [ -d "fuzz/regressions/$1" ] && d="$d fuzz/regressions/$1"
  [ "${2:-}" = corpus ] && [ -d "fuzz/corpus/$1" ] && d="$d fuzz/corpus/$1"
  echo "$d"
}

cmd_seeds() {
  status=0
  for t in $(targets_or_all "$@"); do
    [ -d "fuzz/seeds/$t" ] || { echo "FAIL $t: no seeds"; status=1; continue; }
    echo "== seeds $t"
    inputs=$(replay_dirs "$t")
    # txn_wrap_round_trips: with NBM_FUZZ_EXPECT_SOME=1 only the wrapped-valid-* seeds run,
    # and the target panics if one of them does not open.
    if [ "${NBM_FUZZ_EXPECT_SOME:-}" = 1 ]; then
      inputs=$(ls "fuzz/seeds/$t"/wrapped-valid-* 2>/dev/null)
      [ -n "$inputs" ] || { echo "FAIL $t: no wrapped-valid-* seeds"; status=1; continue; }
    fi
    # shellcheck disable=SC2046,SC2086
    if cargo "+$TC" fuzz run -a "$t" $inputs -- $(flags_for "$t") -runs=0; then
      echo "ok $t"
    else
      echo "FAIL $t"; status=1
    fi
  done
  return $status
}

# Alive and not a zombie (a shell that hasn't reaped a child yet still answers kill -0).
alive() { kill -0 "$1" 2>/dev/null && ! ps -o stat= -p "$1" 2>/dev/null | grep -q Z; }
# Running fuzz binaries on the machine (any invocation or worktree; stopped and zombie ones
# excluded), plus this invocation's launches whose binary hasn't started yet (still building).
running() {
  n=$(ps -A -o stat=,command= | awk '$1 !~ /^[TZ]/ && $2 ~ /(^|\/)fuzz\/target\/[^ ]*\/release\//' | wc -l)
  for p in $PIDS; do
    alive "$p" && ! pgrep -P "$p" -f 'fuzz/target/' > /dev/null && n=$((n + 1))
  done
  echo $((n + 0))
}

reap() {
  still=''
  for p in $PIDS; do
    if alive "$p"; then still="$still $p"; else
      wait "$p"; rc=$?
      t=$(grep -l "^pid $p\$" "$LOGS"/*.pid 2>/dev/null | head -n 1)
      t=$(basename "${t:-unknown.pid}" .pid)
      if [ "$rc" -eq 0 ]; then echo "done $t"; else echo "STOPPED $t (exit $rc): see $LOGS/$t.log"; fi
    fi
  done
  PIDS=$still
}

cmd_campaign() {
  [ "${NBM_FUZZ_CAMPAIGN_GO:-}" = yes ] ||
    die "the campaign is long and heavy: set NBM_FUZZ_CAMPAIGN_GO=yes to confirm"
  check_limits
  mkdir -p "$LOGS"
  for t in $(targets_or_all "$@"); do
    while n=$(running) && [ "$n" -ge "$SLOTS" ]; do sleep "$POLL"; reap; done
    while :; do
      l=$(load1) || exit 1
      awk -v l="$l" -v m="$MAX_LOAD" 'BEGIN { exit !(l <= m) }' && break
      echo "load $l > $MAX_LOAD; waiting to start $t"
      sleep "$POLL"
    done
    mkdir -p "fuzz/corpus/$t"
    if [ -z "$(ls -A "fuzz/corpus/$t")" ]; then cp "fuzz/seeds/$t"/* "fuzz/corpus/$t/" 2>/dev/null; fi
    secs=$(tier_seconds "$t")
    echo "start $t for ${secs}s at $(date -u +%FT%TZ)"
    # LAUNCHING covers the gap between the launch and recording its pid (cleanup).
    LAUNCHING=1
    # shellcheck disable=SC2046
    nice -n 19 cargo "+$TC" fuzz run -a "$t" "fuzz/corpus/$t" -- $(flags_for "$t" long) \
      -max_total_time="$secs" -print_final_stats=1 > "$LOGS/$t.log" 2>&1 &
    PIDS="$PIDS $!"
    LAUNCHING=''
    echo "pid $!" > "$LOGS/$t.pid"
  done
  # Wait for this invocation's own launches only, never other fuzzers on the machine.
  while [ -n "$(echo $PIDS)" ]; do sleep "$POLL"; reap; done
  echo "campaign finished at $(date -u +%FT%TZ)"
}

# The host triple's binary: another triple's (or an older ASan) build is never timed.
fuzz_bin() {
  host=$(rustc "+$TC" -vV | sed -n 's/^host: //p')
  b="fuzz/target/$host/release/$1"
  [ -x "$b" ] || die "no -s none build of $1 at $b"
  echo "$b"
}

cmd_timing() {
  status=0
  for t in $(targets_or_all "$@"); do
    mkdir -p "fuzz/artifacts/$t"
    cargo "+$TC" fuzz build -s none "$t" || { status=1; continue; }
    bin=$(fuzz_bin "$t")
    echo "== timing $t"
    # shellcheck disable=SC2046
    if NBM_FUZZ_BUDGET_MS=100 "$bin" $(flags_for "$t") -runs=0 \
      -artifact_prefix="fuzz/artifacts/$t/slow-" $(replay_dirs "$t" corpus) > "$LOGS/timing-$t.log" 2>&1; then
      echo "ok $t"; continue
    fi
    # Something failed: replay one input per process so every slow input is found.
    echo "SLOW $t: replaying one input at a time"; status=1
    for f in $(find $(replay_dirs "$t" corpus) -type f); do
      # shellcheck disable=SC2046
      NBM_FUZZ_BUDGET_MS=100 "$bin" $(flags_for "$t") -artifact_prefix="fuzz/artifacts/$t/slow-" \
        "$f" > /dev/null 2>&1 || echo "  slow: $f"
    done
  done
  return $status
}

cmd_tmin() {
  [ "$#" -eq 2 ] || die "usage: tmin <target> <file>"
  check_target "$1"
  # shellcheck disable=SC2046
  cargo "+$TC" fuzz tmin -a "$1" "$2" -- $(flags_for "$1")
}

cmd_cmin() {
  [ "$#" -eq 1 ] || die "usage: cmin <target>"
  check_target "$1"
  # shellcheck disable=SC2046
  cargo "+$TC" fuzz cmin -a "$1" "fuzz/corpus/$1" -- $(flags_for "$1")
}

# A failing input of a nightly run leaves the runner only sealed: the repository's logs and
# artifacts are public, so it is encrypted to a maintainer's age public key, never uploaded
# as is. Without a key the findings stay on the runner and go with it.
cmd_seal() {
  [ "$#" -ge 2 ] || die "usage: seal <out.age> <path>..."
  out=$1
  shift
  r=${NBM_FUZZ_RECIPIENT:-}
  [ -n "$r" ] || die "NBM_FUZZ_RECIPIENT is not set: the findings stay on this runner and are discarded with it (set the repository variable NBM_FUZZ_RECIPIENT to a maintainer's age public key)"
  printf '%s\n' "$r" | grep -Eqx 'age1[02-9ac-hj-np-z]{58}' || die "NBM_FUZZ_RECIPIENT is not an age public key (age1...)"
  command -v age >/dev/null 2>&1 || die "age is not installed"
  for p in "$@"; do [ -e "$p" ] || die "$p is missing"; done
  tar -cf "$out.tar" "$@" || { rm -f "$out.tar"; die "tar failed"; }
  age -r "$r" -o "$out" "$out.tar" || { rm -f "$out.tar" "$out"; die "age failed"; }
  rm -f "$out.tar"
  echo "run.sh: sealed $# path(s) into $out"
}

[ "$#" -ge 1 ] || die "usage: run.sh seeds|campaign|timing|tmin|cmin|flags|table|seal [args]"
sub=$1; shift
# Read-only subcommands: no scratch directory, no logs.
case $sub in
  table) printf '%s\n' "$TARGETS" | awk 'NF'; exit 0 ;;
  flags) [ "$#" -eq 1 ] || die "usage: flags <target>"; check_target "$1"; flags_for "$1" long; exit 0 ;;
  seal) cmd_seal "$@"; exit 0 ;;
esac
# The fuzz crate is its own workspace with its own target dir.
unset CARGO_TARGET_DIR
mkdir -p "$LOGS"
# Each fuzz process keeps one scratch directory for its life (nbm_fuzz::scratch); they all
# live under one directory per run.sh invocation, removed when it exits, unless a fuzz process
# it launched still runs (a runner killed mid-campaign): then it is left for that process.
TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/nbm-fuzz-run.XXXXXX") || die "cannot create a scratch directory"
export TMPDIR
PIDS=''
LAUNCHING=''
cleanup() {
  if [ -n "$LAUNCHING" ]; then
    echo "run.sh: leaving $TMPDIR to a fuzz process being launched" >&2
    return
  fi
  for p in $PIDS; do
    if alive "$p"; then
      echo "run.sh: leaving $TMPDIR to the fuzz processes still running" >&2
      return
    fi
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
case $sub in
  seeds) cmd_seeds "$@" ;;
  campaign) cmd_campaign "$@" ;;
  timing) cmd_timing "$@" ;;
  tmin) cmd_tmin "$@" ;;
  cmin) cmd_cmin "$@" ;;
  *) die "unknown subcommand '$sub'" ;;
esac
