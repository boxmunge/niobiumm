#!/bin/sh
# Prepare the host mount tree for the niobiumm containers.
# Usage: prepare-mounts.sh <mount-root>   (run as root; root must be absent or an empty root-owned directory)
set -eu

[ "$#" -eq 1 ] || { echo "usage: $0 <mount-root>" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "prepare-mounts: must run as root" >&2; exit 1; }

root=${1%/}
die() { echo "prepare-mounts: $1" >&2; exit 1; }
case $root in
    /?*) ;;
    *) die "the mount root must be an absolute path below /" ;;
esac

# owned_by_root <dir> <sticky-ok>: root-owned, not a link, and not writable by group or others
# (a sticky directory may be, when sticky-ok is 1: /tmp style).
owned_by_root() {
    [ ! -L "$1" ] && [ -d "$1" ] || die "$1 is not a real directory"
    set -- "$1" "$2" "$(stat -c '%u %a' "$1")"
    [ "${3%% *}" = 0 ] || die "$1 is not owned by root"
    mode=${3#* }
    [ $((0$mode & 022)) -eq 0 ] && return 0
    [ "$2" = 1 ] && [ $((0$mode & 01000)) -ne 0 ] && return 0
    die "$1 is writable by group or others"
}

parent=$(dirname "$root")
[ -d "$parent" ] || mkdir -p "$parent"
# Every directory up to / is checked, not only the parent: a user who could rename any of
# them could swap the tree below between these checks and the writes that follow.
dir=$parent
while :; do
    owned_by_root "$dir" 1
    [ "$dir" = / ] && break
    dir=$(dirname "$dir")
done

if [ -e "$root" ] || [ -L "$root" ]; then
    owned_by_root "$root" 0
    [ -z "$(ls -A "$root")" ] || die "refusing non-empty mount root $root"
else
    mkdir -m 0755 "$root"
fi

mk() { # owner group mode relative-path
    install -d -o "$1" -g "$2" -m "$3" "$root/$4"
    echo "created $root/$4 ($1:$2 $3)"
}

# $root and the parents below are root:root 0755: the contract lists only the leaves.
chown 0:0 "$root"
chmod 0755 "$root"
echo "created $root"
# Parents are root-owned and traversable; the leaves carry the contract modes.
for p in var var/lib var/lib/niobiumm run run/niobiumm etc etc/niobiumm; do
    install -d -o 0 -g 0 -m 0755 "$root/$p"
done

mk 64103 64100 3770 var/lib/niobiumm/data
mk 64103 64100 2750 var/lib/niobiumm/config
mk 64103 64100 2750 var/lib/niobiumm/witness
mk 64103 64103 0700 var/lib/niobiumm/journal
mk 64103 64103 0700 var/lib/niobiumm/export
mk 64102 64102 0700 var/lib/niobiumm/keys
mk 64102 64100 0750 run/niobiumm/signer
mk 64103 64103 0700 run/niobiumm/admin

# Written to a fresh file in the root-owned directory, then moved into place.
token=$root/etc/niobiumm/proxy-token
tmp=$(mktemp "$root/etc/niobiumm/.proxy-token.XXXXXX")
(
    umask 077
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$tmp"
    echo >>"$tmp"
)
# A pipeline has no pipefail in POSIX sh, so verify the token rather than trust od.
[ "$(wc -c <"$tmp" | tr -d ' ')" -eq 65 ] \
    && [ "$(head -n 1 "$tmp" | tr -d '0-9a-f\n' | wc -c | tr -d ' ')" -eq 0 ] \
    && [ "$(head -n 1 "$tmp" | wc -c | tr -d ' ')" -eq 65 ] \
    || { rm -f "$tmp"; die "token generation failed; $token is not 64 hex characters plus newline"; }
chown 0:64100 "$tmp"
chmod 0440 "$tmp"
mv -T "$tmp" "$token"
echo "created $token (0:64100 0440)"
