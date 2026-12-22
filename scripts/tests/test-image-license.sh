#!/bin/sh
# Asserts the image ships its LICENSE readable by any uid: the file is 0444, its directory
# 0555, and every ancestor directory is world-searchable. Reads the exported filesystem's
# tar headers, since the distroless image has no shell.
# Run: sh scripts/tests/test-image-license.sh <image-ref>
set -u
[ $# -eq 1 ] || { echo "usage: $0 <image-ref>" >&2; exit 2; }
dir=$(mktemp -d) || exit 2
cid=
trap '[ -n "$cid" ] && docker rm "$cid" >/dev/null; rm -rf "$dir"' EXIT
trap 'exit 130' INT TERM
cid=$(docker create "$1") || { echo "FAIL: cannot create a container from $1" >&2; exit 1; }
docker export "$cid" > "$dir/fs.tar" || { echo "FAIL: cannot export $1" >&2; exit 1; }
status=0
mode() {
  # Prints the permission string of one entry; GNU and BSD tar both list it first.
  tar -tvf "$dir/fs.tar" "$1" 2>/dev/null | awk 'NR == 1 { print $1 }'
}
expect() {
  got=$(mode "$2")
  if [ "$got" = "$1" ]; then
    echo "ok   - $2 is $got"
  else
    echo "FAIL: $2 is '$got', expected '$1'" >&2
    status=1
  fi
}
for d in usr/ usr/share/ usr/share/doc/; do
  got=$(mode "$d")
  case "$got" in
    d????????x) echo "ok   - $d is $got" ;;
    *) echo "FAIL: $d is '$got', not world-searchable" >&2; status=1 ;;
  esac
done
expect dr-xr-xr-x usr/share/doc/niobiumm/
expect -r--r--r-- usr/share/doc/niobiumm/LICENSE
exit $status
