#!/bin/sh
# Checks fuzz/run.sh campaign against a stub `cargo`, `ps` and `uptime`:
#   1. without NBM_FUZZ_CAMPAIGN_GO=yes it refuses and never calls cargo;
#   2. with it, at most 2 fuzz processes are alive at once, and every call carries the long-run
#      libFuzzer limits and its row's -max_len;
#   3. a runner killed mid-campaign leaves the scratch directory to its live fuzz processes;
#   4. NBM_FUZZ_SLOTS overrides the slot count;
#   5. a non-numeric limit or an unreadable load stops the runner before any launch;
#   6. the final wait covers the runner's own launches, not other fuzzers on the machine;
#   7. seal encrypts to NBM_FUZZ_RECIPIENT and refuses without a valid key.
set -u
cd "$(dirname "$0")/../.." || exit 2
status=0
fail() { echo "FAIL: $1"; status=1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/fuzz-runner-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/alive" "$work/repo/fuzz"
# The runner works on a copy of itself, so the stub corpus and logs stay out of the tree.
cp fuzz/run.sh "$work/repo/fuzz/run.sh"
run="$work/repo/fuzz/run.sh"
cat > "$work/bin/cargo" <<EOF
#!/bin/sh
echo "\$*" >> "$work/calls"
echo "\$TMPDIR" > "$work/tmpdir"
touch "$work/alive/\$\$"
ls "$work/alive" | wc -l | tr -d ' ' >> "$work/counts"
sleep \${STUB_SLEEP:-1}
rm -f "$work/alive/\$\$"
EOF
# Machine-wide accounting (ps -A): none, or one foreign fuzz binary with STUB_FOREIGN=1.
real_ps=$(command -v ps)
cat > "$work/bin/ps" <<EOF
#!/bin/sh
if [ "\$1" = -A ]; then
  [ "\${STUB_FOREIGN:-}" = 1 ] && echo "R /elsewhere/fuzz/target/x86_64-unknown-linux-gnu/release/other -runs=9"
  exit 0
fi
exec "$real_ps" "\$@"
EOF
cat > "$work/bin/uptime" <<EOF
#!/bin/sh
echo "10:00  up 1 day, 2 users, load averages: \${STUB_LOAD:-1.50} 1.20 1.00"
EOF
chmod +x "$work/bin/cargo" "$work/bin/ps" "$work/bin/uptime"

# Every case starts from a clean environment, so a developer's own settings can't leak in.
campaign() {
  env -u NBM_FUZZ_SLOTS -u NBM_FUZZ_MAX_LOAD -u NBM_FUZZ_POLL -u NBM_FUZZ_SECONDS \
    NBM_FUZZ_CAMPAIGN_GO=yes NBM_FUZZ_POLL=1 NBM_FUZZ_SECONDS=5 PATH="$work/bin:$PATH" "$@" \
    sh "$run" campaign $targets_under_test
}
reset() { : > "$work/calls"; : > "$work/counts"; }

# The table under test: 8 targets, so the slot limit is reached.
tbl=$(sh "$run" table)
first=$(printf '%s\n' "$tbl" | awk 'NR == 1 {print $1}')
set -- $(printf '%s\n' "$tbl" | awk '{print $1}')
while [ "$#" -lt 8 ]; do set -- "$@" "$@"; done
targets_under_test=$(echo "$@" | tr ' ' '\n' | head -n 8 | tr '\n' ' ')

# 1. No go: refuses, says why, never calls cargo.
out=$(env -u NBM_FUZZ_CAMPAIGN_GO PATH="$work/bin:$PATH" sh "$run" campaign $targets_under_test 2>&1)
rc=$?
[ "$rc" -ne 0 ] || fail "campaign without NBM_FUZZ_CAMPAIGN_GO=yes exited 0"
printf '%s' "$out" | grep -q "NBM_FUZZ_CAMPAIGN_GO" || fail "the refusal does not name NBM_FUZZ_CAMPAIGN_GO: $out"
[ ! -s "$work/calls" ] || fail "campaign called cargo without the go"

# 2. With the go: at most 2 alive at once; every call carries the long-run limits and max_len.
reset
campaign > "$work/out" 2>&1 || fail "campaign with the go failed: $(cat "$work/out")"
calls=$(wc -l < "$work/calls" | tr -d ' ')
[ "$calls" -eq 8 ] || fail "expected 8 cargo calls, got $calls"
max=$(sort -n "$work/counts" | tail -n 1)
[ "${max:-0}" -le 2 ] || fail "$max fuzz processes alive at once (limit 2)"
while read -r line; do
  t=$(echo "$line" | awk '{for (i = 1; i <= NF; i++) if ($i == "run") {j = i + 1; if ($j == "-a") j++; print $j; exit}}')
  ml=$(printf '%s\n' "$tbl" | awk -v t="$t" '$1 == t {print $3}')
  for flag in -timeout=1 -rss_limit_mb=2048 -malloc_limit_mb=64 "-max_len=$ml" -max_total_time=5; do
    case " $line " in *" $flag "*) ;; *) fail "call for $t lacks $flag: $line" ;; esac
  done
done < "$work/calls"

# 3. A runner that dies (INT, TERM, HUP) while its fuzzers run must not delete the scratch
#    directory they are using. It is left behind for them (removed here by hand).
reset
env -u NBM_FUZZ_SLOTS NBM_FUZZ_CAMPAIGN_GO=yes NBM_FUZZ_POLL=1 NBM_FUZZ_SECONDS=5 STUB_SLEEP=3 \
  PATH="$work/bin:$PATH" sh "$run" campaign "$first" > "$work/out3" 2>&1 &
runner=$!
i=0
while [ ! -s "$work/calls" ] && [ "$i" -lt 50 ]; do sleep 0.2; i=$((i + 1)); done
kill -TERM "$runner" 2>/dev/null
wait "$runner" 2>/dev/null
scratch=$(cat "$work/tmpdir" 2>/dev/null)
[ -n "$scratch" ] && [ -d "$scratch" ] ||
  fail "the runner deleted the scratch directory ($scratch) while a fuzz process still ran"
while [ -n "$(ls "$work/alive")" ]; do sleep 0.5; done
[ -z "$scratch" ] || rm -rf "$scratch"

# 4. NBM_FUZZ_SLOTS=3: up to 3 at once, and the limit is reached.
reset
campaign NBM_FUZZ_SLOTS=3 > "$work/out4" 2>&1 || fail "campaign with 3 slots failed: $(cat "$work/out4")"
max=$(sort -n "$work/counts" | tail -n 1)
[ "${max:-0}" -eq 3 ] || fail "NBM_FUZZ_SLOTS=3 ran $max at once"

# 5. Fail closed: a bad limit or an unreadable load stops the runner before any launch.
for bad in NBM_FUZZ_SLOTS=two NBM_FUZZ_MAX_LOAD=high NBM_FUZZ_SECONDS=5m STUB_LOAD=0,50 STUB_LOAD=n/a; do
  reset
  out=$(campaign "$bad" 2>&1)
  rc=$?
  [ "$rc" -ne 0 ] || fail "$bad: the runner did not stop"
  [ ! -s "$work/calls" ] || fail "$bad: the runner launched a fuzz process"
  printf '%s' "$out" | grep -Eq 'must be|cannot read the 1-minute load' || fail "$bad: no reason given: $out"
done

# 6. A foreign fuzz binary takes a slot but doesn't hold the runner's final wait.
reset
targets_under_test=$first
campaign STUB_FOREIGN=1 > "$work/out6" 2>&1 &
runner=$!
i=0
while kill -0 "$runner" 2>/dev/null && [ "$i" -lt 40 ]; do sleep 0.5; i=$((i + 1)); done
if kill -0 "$runner" 2>/dev/null; then
  kill -TERM "$runner"
  fail "the runner kept waiting for a fuzz process it didn't launch"
fi
grep -q 'campaign finished' "$work/out6" || fail "the runner didn't finish: $(cat "$work/out6")"

# 7. seal: findings leave the runner only encrypted to NBM_FUZZ_RECIPIENT; without a valid
#    key it fails and writes nothing. The stub age records its arguments.
cat > "$work/bin/age" <<EOF
#!/bin/sh
echo "\$*" > "$work/age-args"
while [ "\$#" -gt 1 ]; do [ "\$1" = -o ] && out=\$2; shift; done
printf 'sealed' > "\$out"
EOF
chmod +x "$work/bin/age"
mkdir -p "$work/finds/artifacts"
echo crash-input > "$work/finds/artifacts/crash-1"
echo log > "$work/finds/fuzz.log"
key=age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
seal() { env -u NBM_FUZZ_RECIPIENT PATH="$work/bin:$PATH" "$@" sh "$run" seal "$work/sealed.age" "$work/finds/fuzz.log" "$work/finds/artifacts"; }
rm -f "$work/sealed.age"
seal > "$work/out7" 2>&1 && fail "seal without NBM_FUZZ_RECIPIENT succeeded"
grep -q 'NBM_FUZZ_RECIPIENT is not set' "$work/out7" || fail "seal without a key does not say why: $(cat "$work/out7")"
seal NBM_FUZZ_RECIPIENT=not-a-key > "$work/out7" 2>&1 && fail "seal with a malformed key succeeded"
[ -e "$work/sealed.age" ] && fail "a refused seal wrote output"
seal NBM_FUZZ_RECIPIENT="$key" > "$work/out7" 2>&1 || fail "seal with a key failed: $(cat "$work/out7")"
grep -q -- "-r $key -o $work/sealed.age" "$work/age-args" 2>/dev/null || fail "seal did not encrypt to the key: $(cat "$work/age-args" 2>&1)"
[ "$(cat "$work/sealed.age" 2>/dev/null)" = sealed ] || fail "seal did not write the sealed file"
[ -e "$work/sealed.age.tar" ] && fail "seal left the plain tar behind"

[ "$status" -eq 0 ] && echo "fuzz runner ok"
exit $status
