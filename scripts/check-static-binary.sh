#!/bin/sh
# Usage: check-static-binary.sh <binary> <x86_64|aarch64>
# Exit 0 when the binary is a static ELF for the given architecture; 1 naming
# each problem otherwise; 2 on bad usage or a missing readelf.
set -u

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <binary> <x86_64|aarch64>" >&2
  exit 2
fi
bin=$1
arch=$2
case "$arch" in
  x86_64) want="Advanced Micro Devices X86-64" ;;
  aarch64) want="AArch64" ;;
  *) echo "usage: $0 <binary> <x86_64|aarch64>" >&2; exit 2 ;;
esac
if ! command -v readelf >/dev/null 2>&1; then
  echo "readelf is required" >&2
  exit 2
fi
if [ ! -f "$bin" ]; then
  echo "$bin: no such file" >&2
  exit 1
fi

hdr=$(readelf -h "$bin" 2>&1) || { echo "$bin: not an ELF file: $hdr" >&2; exit 1; }
fail=0
case "$hdr" in
  *"Machine:"*"$want"*) ;;
  *) echo "$bin: wrong architecture, expected $arch ($want)" >&2; fail=1 ;;
esac
prog=$(readelf -l "$bin" 2>&1) || { echo "$bin: readelf -l failed: $prog" >&2; exit 1; }
case "$prog" in
  *INTERP*) echo "$bin: dynamically linked (INTERP program header)" >&2; fail=1 ;;
esac
dyn=$(readelf -d "$bin" 2>&1) || { echo "$bin: readelf -d failed: $dyn" >&2; exit 1; }
case "$dyn" in
  *"(NEEDED)"*) echo "$bin: dynamically linked (NEEDED entry)" >&2; fail=1 ;;
esac
[ "$fail" = 0 ] && echo "$bin: static $arch ELF"
exit "$fail"
