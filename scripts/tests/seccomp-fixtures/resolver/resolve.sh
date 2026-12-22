#!/bin/sh
# Fixture stand-in for `scmp_sys_resolver -a <arch> <nr>`: looks the number up in <arch>.tbl.
set -eu
[ "$#" -eq 3 ] && [ "$1" = -a ] || exit 2
awk -v nr="$3" '$1 == nr { print $2; found = 1 } END { exit !found }' "$(dirname "$0")/$2.tbl"
