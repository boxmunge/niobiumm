#!/bin/sh
# Keeps the fuzz targets, their seeds, the runner's table and the spec's list in step: every
# [[bin]] has a target file and a TARGETS row (and back); every required target exists, so
# deleting one fails; every parser spec §18.1 item 5 names is covered by a target; every target
# has seeds of at most 65,536 bytes; every `str` target has an empty seed and a 0xFF seed.
set -u
cd "$(dirname "$0")/.." || exit 2
status=0
fail() { echo "FAIL: $1"; status=1; }

# Spec §18.1 item 5, one id per parser it names.
PARSERS='authorize-query token-form jws cookie basic-auth txn-cookie form-token socket-line
realm-apply config journal-line staged-event intent-record store-open redirect-uri'
# The targets that cover them (journal_history and finalise_args cover the restore
# finalise inputs; journal_line_diff checks the fast journal line parser).
REQUIRED='authorize_query end_session_query token_form redirect_uri cookie_header txn_cookie
form_token jws socket_line realm_apply finalise_args config_file journal_line journal_line_diff journal_file
journal_history staged_event intent_record store_open'

bins=$(awk '/^\[\[bin\]\]/ {b = 1; next} b && /^name *=/ {gsub(/[" ]/, ""); sub(/^name=/, ""); print; b = 0}' fuzz/Cargo.toml | sort)
files=$(for f in fuzz/fuzz_targets/*.rs; do basename "$f" .rs; done | sort)
table=$(sh fuzz/run.sh table)
rows=$(printf '%s\n' "$table" | awk '{print $1}' | sort)

[ "$bins" = "$files" ] || fail "fuzz/Cargo.toml [[bin]] names and fuzz/fuzz_targets/*.rs differ:
bins: $(echo $bins)
files: $(echo $files)"
[ "$bins" = "$rows" ] || fail "fuzz/Cargo.toml [[bin]] names and the fuzz/run.sh TARGETS rows differ:
bins: $(echo $bins)
rows: $(echo $rows)"

for t in $bins; do
  d=fuzz/seeds/$t
  n=$(find "$d" -type f 2>/dev/null | wc -l | tr -d ' ')
  [ "$n" -gt 0 ] || { fail "target $t has no seeds in $d"; continue; }
  big=$(find "$d" fuzz/regressions/"$t" -type f -size +65536c 2>/dev/null)
  [ -z "$big" ] || fail "seeds over 65,536 bytes: $big"
  kind=$(printf '%s\n' "$table" | awk -v t="$t" '$1 == t {print $5}')
  if [ "$kind" = str ]; then
    empty=$(find "$d" -type f -size 0 | head -n 1)
    [ -n "$empty" ] || fail "str target $t has no empty seed"
    ff=0
    for f in "$d"/*; do
      [ "$(od -An -tx1 "$f" | tr -d ' \n')" = ff ] && ff=1
    done
    [ "$ff" -eq 1 ] || fail "str target $t has no seed holding the single byte 0xFF"
  fi
done

for t in $REQUIRED; do
  printf '%s\n' "$rows" | grep -qx "$t" || fail "required fuzz target $t is missing"
done
for c in $PARSERS; do
  printf '%s\n' "$table" | awk -v c="$c" '{n = split($4, a, ","); for (i = 1; i <= n; i++) if (a[i] == c) f = 1} END {exit !f}' ||
    fail "parser $c (spec §18.1 item 5) has no target"
done
printf '%s\n' "$table" | awk -v cs=" $(echo $PARSERS) " '{n = split($4, a, ","); for (i = 1; i <= n; i++) if (index(cs, " " a[i] " ") == 0) {print "FAIL: target " $1 " names unknown parser " a[i]; bad = 1}} END {exit bad}' || status=1

[ "$status" -eq 0 ] && echo "fuzz inventory ok"
exit $status
