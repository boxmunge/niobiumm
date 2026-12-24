#!/bin/sh
# Prepare the host mount tree for the niobiumm containers.
# Usage: prepare-mounts.sh <mount-root> <admin-run-dir>   (run as root)
#        prepare-mounts.sh --run-dir <admin-run-dir>      (run as root, at every boot)
#   <mount-root> must be absent or an empty root-owned directory.
#   <admin-run-dir> is admin's run directory (contract §2.3): a directory below /run on the
#   host's tmpfs, absent or empty, bound into admin at /run/niobiumm/admin (compose.yaml's
#   NBM_ADMIN_RUN_DIR). Every directory above it must be root-owned and writable by no one
#   else (sticky or not); one already there must be owned by root or 64103, and is made afresh. Its contents outlive the admin container and go at a host reboot,
#   with the directory itself: admin can't start until it is made again.
#   --run-dir makes only the admin run directory, and is safe to run again: one already
#   there as 64103:64103 0700 is left as it is, contents included; any other must be empty. Run it at boot before the
#   containers start, or use deploy/tmpfiles.d/niobiumm.conf, which does the same.
set -eu

usage() { echo "usage: $0 <mount-root> <admin-run-dir> | $0 --run-dir <admin-run-dir>" >&2; exit 2; }
[ "$#" -eq 2 ] || usage
[ "$(id -u)" -eq 0 ] || { echo "prepare-mounts: must run as root" >&2; exit 1; }

if [ "$1" = --run-dir ]; then
    root=
else
    root=${1%/}
fi
run=${2%/}
die() { echo "prepare-mounts: $1" >&2; exit 1; }
case $root in
    '') [ "$1" = --run-dir ] || die "the mount root must be an absolute path below /" ;;
    /?*) ;;
    *) die "the mount root must be an absolute path below /" ;;
esac
case $run in
    /run/?*) ;;
    *) die "the admin run directory must be an absolute path below /run" ;;
esac
case $run in
    */../*|*/..|*/./*|*/.) die "the admin run directory must not contain . or .. components" ;;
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

# ancestors_owned_by_root <path> <sticky-ok>: makes the parent if need be, then checks every
# directory up to /, not only the parent: a user who could rename any of them could swap the
# tree below between these checks and the writes that follow.
ancestors_owned_by_root() {
    parent=$(dirname "$1")
    [ -d "$parent" ] || mkdir -p "$parent"
    dir=$parent
    while :; do
        owned_by_root "$dir" "$2"
        [ "$dir" = / ] && break
        dir=$(dirname "$dir")
    done
}

# make_run_dir: admin's run directory, on the host's tmpfs, outside the mount root. mkdir
# fails if anything is there; it is root's 0700 until handed over, then checked still empty.
make_run_dir() {
    mkdir -m 0700 "$run" || die "cannot make $run"
    chown 64103:64103 "$run"
    chmod 0700 "$run"
    [ -z "$(ls -A "$run")" ] || die "$run was not empty once made"
    [ "$(stat -f -c %T "$run")" = tmpfs ] || die "$run is not on a tmpfs"
    echo "created $run (64103:64103 0700)"
}

# No ancestor of the run directory may be writable by others, sticky or not: a user who could
# make entries beside it could make it first.
ancestors_owned_by_root "$run" 0
[ "$(stat -f -c %T "$(dirname "$run")")" = tmpfs ] \
    || die "$(dirname "$run") is not on a tmpfs: admin's run directory must be on the host's tmpfs"

# An existing run directory: kept as it is only as 64103:64103 0700 with --run-dir; otherwise
# it must be owned by root or 64103 and empty, and is removed and made afresh.
if [ -e "$run" ] || [ -L "$run" ]; then
    [ ! -L "$run" ] && [ -d "$run" ] || die "$run is not a real directory"
    if [ -z "$root" ] && [ "$(stat -c '%u:%g %a' "$run")" = '64103:64103 700' ]; then
        echo "kept $run (64103:64103 0700)"
        exit 0
    fi
    case $(stat -c %u "$run") in
        0 | 64103) ;;
        *) die "refusing admin run directory $run, owned by neither root nor 64103" ;;
    esac
    rmdir "$run" 2>/dev/null || die "refusing non-empty admin run directory $run"
fi
if [ -z "$root" ]; then
    make_run_dir
    exit 0
fi

ancestors_owned_by_root "$root" 1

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
make_run_dir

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
