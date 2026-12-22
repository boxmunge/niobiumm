#!/bin/sh
# Prepare the host mount tree for the niobiumm containers.
# Usage: prepare-mounts.sh <mount-root>   (run as root; root must be absent or empty)
set -eu

[ "$#" -eq 1 ] || { echo "usage: $0 <mount-root>" >&2; exit 2; }
[ "$(id -u)" -eq 0 ] || { echo "prepare-mounts: must run as root" >&2; exit 1; }

root=$1
if [ -e "$root" ]; then
    [ -d "$root" ] || { echo "prepare-mounts: $root exists and is not a directory" >&2; exit 1; }
    if [ -n "$(ls -A "$root")" ]; then
        echo "prepare-mounts: refusing non-empty mount root $root" >&2
        exit 1
    fi
fi

mk() { # owner group mode relative-path
    install -d -o "$1" -g "$2" -m "$3" "$root/$4"
    echo "created $root/$4 ($1:$2 $3)"
}

# $root and the parents below are root:root 0755: the contract lists only the leaves.
install -d -o 0 -g 0 -m 0755 "$root"
echo "created $root"
# Parents are root-owned and traversable; the leaves carry the contract modes.
for p in var var/lib var/lib/niobiumm run run/niobiumm etc etc/niobiumm; do
    install -d -o 0 -g 0 -m 0755 "$root/$p"
done

mk 64103 64100 2770 var/lib/niobiumm/data
mk 64103 64100 2750 var/lib/niobiumm/config
mk 64103 64100 2750 var/lib/niobiumm/witness
mk 64103 64103 0700 var/lib/niobiumm/journal
mk 64103 64103 0700 var/lib/niobiumm/export
mk 64102 64102 0700 var/lib/niobiumm/keys
mk 64102 64100 0750 run/niobiumm/signer
mk 64103 64103 0700 run/niobiumm/admin

token=$root/etc/niobiumm/proxy-token
(
    umask 077
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$token"
    echo >>"$token"
)
# A pipeline has no pipefail in POSIX sh, so verify the token rather than trust od.
[ "$(wc -c <"$token" | tr -d ' ')" -eq 65 ] \
    && [ "$(head -n 1 "$token" | tr -d '0-9a-f\n' | wc -c | tr -d ' ')" -eq 0 ] \
    && [ "$(head -n 1 "$token" | wc -c | tr -d ' ')" -eq 65 ] \
    || { echo "prepare-mounts: token generation failed; $token is not 64 hex characters plus newline" >&2; exit 1; }
chown 0:64100 "$token"
chmod 0440 "$token"
echo "created $token (0:64100 0440)"
