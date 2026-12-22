#!/bin/sh
# Asserts an image's default user is a non-root numeric uid.
# Run: sh scripts/tests/test-image-default-user.sh <image-ref>
set -u
[ $# -eq 1 ] || { echo "usage: $0 <image-ref>" >&2; exit 2; }
user=$(docker image inspect --format '{{.Config.User}}' "$1") || { echo "FAIL: cannot inspect $1" >&2; exit 1; }
echo "image $1 default user: '$user'"
uid=${user%%:*}
case "$uid" in
  ''|*[!0-9]*) echo "FAIL: default user '$user' is empty or not a numeric uid" >&2; exit 1 ;;
esac
if [ "$uid" -eq 0 ]; then
  echo "FAIL: default user '$user' is root" >&2
  exit 1
fi
echo "ok   - default user uid $uid is not root"
