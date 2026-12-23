#!/usr/bin/env bash
# Mounts WebDavServer (tests/Interop/WebDav --desktop, over TLS, serving local disk) with davfs2, as a black box, and works
# on files through the mount: create, save in place, save by renaming over, rename, delete, the locks davfs2 takes, uploads
# and downloads that a dropped network cuts, a refused login and a name that tries to leave the share. Every change is
# checked by reading the server's disk.
#
# The share is on local disk, or on the storage target that OFT_TARGET names (start a stand-in with ../target.sh, and set
# STORE_DLL to ../Store, built).
# Usage: tests/Interop/WebDav/davfs2.sh [work directory]
#   DAVFS2_ROOT        what tools/fetch-davfs2.sh printed
#   INTEROP_WEBDAV_DLL tests/Interop/WebDav, built
#   INTEROP_FTP_DLL    tests/Interop/Ftp, built (it relays the connections that are cut)
# A project not given is built into the work directory.
# Needs dotnet, unshare, curl, openssl, python3, /dev/fuse and unprivileged user namespaces.
#
# No root is needed: the mount is made by root of a user namespace of its own, in a mount namespace of its own, so nobody
# else sees it and it goes when the run ends. Only the system, the package and the work directory exist in there.
set -u
umask 077
MiB=1048576

if [ "${1:-}" != --inside ] && [ "${1:-}" != --enter ]; then
    work=${1:-${TMPDIR:-/tmp}/davfs2-interop}
    mkdir -p "$work"
    work=$(cd "$work" && pwd -P)
    root=$(cd "${DAVFS2_ROOT:?set it to what tools/fetch-davfs2.sh printed}" && pwd -P)
    script=$(realpath "$0")
    here=$(dirname "$script")
    for left in dav share mnt cache copies; do
        if P="$work/$left" awk '$5 == ENVIRON["P"] || index($5, ENVIRON["P"] "/") == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo; then
            echo "something is mounted under $work/$left: nothing was deleted" >&2
            exit 1
        fi
        rm -rf --one-file-system -- "$work/$left"
    done
    mkdir -p "$work"/{dav,share,mnt,cache,etc,local}
    # driver <variable's value> <project> <assembly>: the built assembly, building it into the work directory when none is given.
    driver() {
        if [ -n "$1" ]; then realpath "$1"; return; fi
        ONEFILETRANSFER_ARTIFACTS=$work/artifacts dotnet build "$here/../$2" -v quiet -clp:NoSummary >"$work/build.log" 2>&1 \
            || { cat "$work/build.log" >&2; return 1; }
        find "$work/artifacts" -name "$3" -path '*bin*' | head -n 1
    }
    pids=()
    cleanup() {
        for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
        wait 2>/dev/null
    }
    trap cleanup EXIT
    waitfor() {
        for _ in $(seq 150); do eval "$1" && return 0; sleep 0.2; done
        return 1
    }
    dav_dll=$(driver "${INTEROP_WEBDAV_DLL:-}" WebDav/OneFileTransfer.Interop.WebDav.csproj '*.Interop.WebDav.dll') || exit 1
    ftp_dll=$(driver "${INTEROP_FTP_DLL:-}" Ftp/OneFileTransfer.Interop.Ftp.csproj '*.Interop.Ftp.dll') || exit 1
    dotnet "$dav_dll" --desktop --work "$work/dav" --minutes 15 >"$work/dav.log" 2>&1 &
    pids+=($!)
    waitfor "grep -q '^password ' '$work/dav/share.txt' 2>/dev/null" || { echo "the WebDAV server did not start"; cat "$work/dav.log"; exit 1; }
    port=$(awk '$1 == "port" { print $2 }' "$work/dav/share.txt")
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
        -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log" || exit 1
    PEER_PASSWORD=unused dotnet "$ftp_dll" --share "$work/share" --cert "$work/cert.pem" --key "$work/key.pem" \
        --also-relay "$port" >"$work/relay.log" 2>&1 &
    pids+=($!)
    waitfor "[ -f '$work/share/server.env' ]" || { echo "the relay did not start"; cat "$work/relay.log"; exit 1; }
    . "$work/share/server.env"

    # What davfs2 looks for in /etc: its own user and group, here root's.
    printf 'root:x:0:0:root:/root:/bin/sh\n' >"$work/etc/passwd"
    printf 'root:x:0:\n' >"$work/etc/group"
    printf '127.0.0.1 localhost\n' >"$work/etc/hosts"
    mkdir -p "$work/newroot"
    unshare --user --map-root-user --mount --pid --fork --kill-child \
        bash "$script" --enter "$work" "$port" "$OTHER_RELAY_PORT" "$root" "$script"
    exit $?
fi

if [ "$1" = --enter ]; then
    # Root of the new namespaces: makes a file system that holds only the system, the package, this script and the work
    # directory, and goes into it.
    work=$2 root=$5 script=$6 new=$2/newroot
    set -e
    mount -t tmpfs -o mode=755 tmpfs "$new"
    mkdir -p "$new"/{usr,etc/davfs2/certs,proc,dev,tmp,run/mount.davfs,var/cache/davfs2,root} "$new$work" "$new$root" "$new$(dirname "$script")"
    ln -s usr/bin "$new/bin"
    ln -s usr/sbin "$new/sbin"
    ln -s usr/lib "$new/lib"
    ln -s usr/lib64 "$new/lib64"
    ln -s ../run "$new/var/run"
    ln -s /proc/self/mounts "$new/etc/mtab"
    cp "$work/etc/passwd" "$work/etc/group" "$work/etc/hosts" "$new/etc/"
    for name in alternatives ssl nsswitch.conf ld.so.cache; do
        [ -e "/etc/$name" ] || continue
        if [ -d "/etc/$name" ]; then mkdir "$new/etc/$name"; else : >"$new/etc/$name"; fi
        mount --rbind "/etc/$name" "$new/etc/$name"
    done
    mount --rbind /usr "$new/usr"
    mount --rbind /dev "$new/dev"
    mount -t proc proc "$new/proc"
    mount --rbind "$root" "$new$root"
    mount --bind "$work" "$new$work"
    : >"$new$script"
    mount --bind "$script" "$new$script"
    interop=$(dirname "$(dirname "$script")")
    : >"$new$interop/target.sh"
    mount --bind "$interop/target.sh" "$new$interop/target.sh"
    forward=() dotnet_path=
    if [ -n "${OFT_TARGET:-}" ] && [ "$OFT_TARGET" != local ]; then
        dotnet_root=$(dirname "$(readlink -f "$(command -v dotnet)")")
        for folder in "$dotnet_root" "$(dirname "$STORE_DLL")"; do
            mkdir -p "$new$folder"
            mount --rbind "$folder" "$new$folder"
        done
        dotnet_path=:$dotnet_root
        forward=(OFT_TARGET="$OFT_TARGET" OFT_TARGET_ENDPOINT="$OFT_TARGET_ENDPOINT" OFT_TARGET_BUCKET="$OFT_TARGET_BUCKET"
            STORE_DLL="$STORE_DLL" OFT_COPIES="$work/copies" DOTNET_ROOT="$dotnet_root" DOTNET_CLI_TELEMETRY_OPTOUT=1)
    fi
    exec env -i HOME=/root PATH=/usr/bin:/usr/sbin "${forward[@]}" DAVFS2_ROOT="$root" chroot "$new" /usr/bin/bash "$script" --inside "$work" "$3" "$4"
fi

work=$2 port=$3 relay_port=$4
root=$DAVFS2_ROOT
export LD_LIBRARY_PATH=$root/usr/lib/x86_64-linux-gnu PATH=$root/usr/sbin:/usr/bin:/usr/sbin${DOTNET_ROOT:+:$DOTNET_ROOT}
mnt=$work/mnt local_dir=$work/local log=$work/dav/requests.log
. "$(dirname "$0")/../target.sh"
# A file with what the share holds under a name now.
at() { served "$work/dav/data" alice "$1"; }
password=$(awk '$1 == "password" { print $2; exit }' "$work/dav/share.txt")
# The system configuration that davfs2 reads: only who its process runs as, which only that file may say. The rest is in
# the file named at the mount.
printf '%s\n' 'dav_user root' 'dav_group root' >/etc/davfs2/davfs2.conf

failures=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }
same() { cmp -s "$1" "$2"; }
new_file() { head -c "$2" /dev/urandom >"$1"; }
waitfor() {
    for _ in $(seq "${2:-150}"); do eval "$1" && return 0; sleep 0.2; done
    return 1
}
describe() {
    local size
    size=$(stat -c %s "$1" 2>/dev/null) || { echo "no file"; return; }
    if same "$1" "$3"; then echo "$size bytes, the new file"
    elif same "$1" "$2"; then echo "$size bytes, the old file, unchanged"
    elif cmp -s -n "$size" "$1" "$3"; then echo "$size bytes, the start of the new file"
    elif cmp -s -n "$size" "$1" "$2"; then echo "$size bytes, the start of the old file"
    else echo "$size bytes, NEITHER the old nor the new file nor the start of one (contents mixed)"
    fi
}
# requests <line number> <pattern>: the lines the server logged after that line that match.
requests() { tail -n +"$(($1 + 1))" "$log" | grep -E "$2"; }
lines() { wc -l <"$log"; }

# attach <port> <password>: mounts the share. Uploads go out as soon as a file is closed.
attach() {
    printf 'https://localhost:%s/ alice %s\n' "$1" "$2" >"$work/secrets"
    printf '%s\n' "secrets $work/secrets" "trust_server_cert $work/dav/test-certificate.pem" "ask_auth 0" "delay_upload 0" \
        "cache_dir $work/cache" >"$work/davfs2.conf"
    mount.davfs -o "conf=$work/davfs2.conf" "https://localhost:$1/" "$mnt" >"$work/mount.log" 2>&1 </dev/null
}
# Unmounting sends what is still cached; davfs2's helper waits for it.
detach() {
    umount.davfs "$mnt" >>"$work/umount.log" 2>&1 || umount "$mnt" >>"$work/umount.log" 2>&1
    waitfor "! pgrep -x mount.davfs >/dev/null" 300 || { pkill -x mount.davfs; sleep 1; }
}

mount.davfs --version 2>/dev/null | head -n 1
echo "== davfs2: WebDAV over TLS, password login, davfs2 as the client of our server, ${OFT_TARGET:-local} target"
if attach "$port" "$password"; then ok "mount (login)"; else fail "mount: $(tail -n 3 "$work/mount.log")"; echo "1 checks FAILED"; exit 1; fi

new_file "$local_dir/new.bin" $((12 * MiB))
mkdir "$mnt/dir"
check "create directory" "waitfor '[ -d \$(at dir) ]' 50"
cp "$local_dir/new.bin" "$mnt/dir/a.bin"
check "create a file: 12 MiB, bytes compared on the server's disk" "waitfor 'same $local_dir/new.bin \$(at dir/a.bin)'"
check "list" "ls -l '$mnt/dir' | grep -q ' $((12 * MiB)) .*a\.bin'"
check "read back through the mount" "same '$local_dir/new.bin' '$mnt/dir/a.bin'"

new_file "$local_dir/shorter.bin" $((2 * MiB))
cp "$local_dir/shorter.bin" "$mnt/dir/a.bin"
check "save in place, a shorter file over a longer one" "waitfor 'same $local_dir/shorter.bin \$(at dir/a.bin)'"
cp "$local_dir/shorter.bin" "$local_dir/patched.bin"
printf 'patched in the middle' | dd of="$local_dir/patched.bin" bs=1 seek=$MiB conv=notrunc status=none
printf 'patched in the middle' | dd of="$mnt/dir/a.bin" bs=1 seek=$MiB conv=notrunc status=none
check "save in place, a few bytes in the middle" "waitfor 'same $local_dir/patched.bin \$(at dir/a.bin)'"
new_file "$local_dir/saved.bin" $((3 * MiB))
cp "$local_dir/saved.bin" "$mnt/dir/.a.tmp" && mv "$mnt/dir/.a.tmp" "$mnt/dir/a.bin"
check "save by writing another file and renaming it over" "waitfor 'same $local_dir/saved.bin \$(at dir/a.bin) && [ ! -e \$(at dir/.a.tmp) ]'"
mv "$mnt/dir/a.bin" "$mnt/dir/b.bin"
check "rename" "waitfor '[ ! -e \$(at dir/a.bin) ] && same $local_dir/saved.bin \$(at dir/b.bin)' 50"
rm "$mnt/dir/b.bin"
check "delete" "waitfor '[ ! -e \$(at dir/b.bin) ]' 50"

# Locks: davfs2 locks a file it opens for writing, and nobody else can write it until it is closed.
printf 'first\n' >"$mnt/locked.txt"
waitfor "grep -q first \$(at locked.txt)" 50
from=$(lines)
# What curl needs to ask as another program would.
other() { curl -q -sS --cacert "$work/dav/test-certificate.pem" --user "alice:$password" -o /dev/null -w '%{http_code}' "$@" "https://localhost:$port/locked.txt"; }
exec 3<>"$mnt/locked.txt"
check "a file open for writing is locked: $(requests "$from" ' LOCK /locked.txt ' | head -n 1 | grep -o 'LOCK /locked.txt -> [0-9]*')" \
    "waitfor \"requests $from ' LOCK /locked.txt -> 200' >/dev/null\" 50"
status=$(other -X PUT --data-binary 'from someone else')
check "another client's write is refused while it is locked: $status" "[ '$status' = 423 ] && grep -q first \"\$(at locked.txt)\""
printf 'second\n' >&3
exec 3>&-
check "closing sends the change and unlocks" "waitfor \"requests $from ' UNLOCK /locked.txt -> 204' >/dev/null\" && grep -q second \"\$(at locked.txt)\""
status=$(other -X PUT --data-binary 'from someone else')
check "another client's write is taken once it is unlocked: $status" "[ '$status' = 204 ] || [ '$status' = 200 ] || [ '$status' = 201 ]"

# A name that would leave the share. ".." never reaches davfs2, the kernel resolving it; a backslash does.
printf 'out' >"$work/local/outside.bin"
store_put "$work/dav/data" "$work/local/outside.bin" other outside.bin
from=$(lines)
cp "$local_dir/shorter.bin" "$mnt/..\\other\\outside.bin" 2>"$work/escape.log"
status=$?
sleep 3
# The request log writes a refused path's line before the server has answered, so the audit record is what tells.
seen=$(requests "$from" 'audit ResolvePath Denied .*outside\.bin' | head -n 1 | sed 's/^ *//')
check "..\\ name refused by the server (cp exit $status): $seen" \
    "[ -n '$seen' ] && [ \"\$(cat \$(served '$work/dav/data' other outside.bin))\" = out ] && ! store_ls '$work/dav/data' alice | grep -qF outside"
detach

# Cuts: davfs2 sends whole files, so there is no resume to speak of; what must hold is that the server keeps the old file
# until it has all of the new one. Each transfer goes through the relay, over an existing longer file.
new_file "$local_dir/old.bin" $((16 * MiB))
new_file "$local_dir/replacement.bin" $((12 * MiB))
store_put "$work/dav/data" "$local_dir/old.bin" alice over.bin
if attach "$relay_port" "$password"; then ok "mount through the relay"; else fail "mount through the relay: $(tail -n 3 "$work/mount.log")"; fi
from=$(lines)
echo "up $((5 * MiB))" >"$work/share/cut"
cp "$local_dir/replacement.bin" "$mnt/over.bin"
waitfor "[ ! -e $work/share/cut ]" 150
check "the upload was cut" "[ ! -e '$work/share/cut' ]"
sleep 2
state=$(describe "$(at over.bin)" "$local_dir/old.bin" "$local_dir/replacement.bin")
check "after the cut the server's file is whole, old or new: $state" \
    "same \"\$(at over.bin)\" '$local_dir/old.bin' || same \"\$(at over.bin)\" '$local_dir/replacement.bin'"
waitfor "same $local_dir/replacement.bin \$(at over.bin)" 300
detach
state=$(describe "$(at over.bin)" "$local_dir/old.bin" "$local_dir/replacement.bin")
check "upload cut and sent again by davfs2, over an existing longer file: $state" "same \"\$(at over.bin)\" '$local_dir/replacement.bin'"

# A download cut part way, into a local file that was longer.
rm -rf --one-file-system -- "$work/cache"
mkdir -p "$work/cache"
attach "$relay_port" "$password" || fail "mount again: $(tail -n 3 "$work/mount.log")"
new_file "$local_dir/over.bin" $((16 * MiB))
cp "$local_dir/over.bin" "$local_dir/old-local.bin"
echo "down $((4 * MiB))" >"$work/share/cut"
cp "$mnt/over.bin" "$local_dir/over.bin" 2>"$work/download.log"
first=$?
check "the download was cut (cp exit $first)" "[ ! -e '$work/share/cut' ]"
if [ $first -ne 0 ]; then
    detach
    attach "$relay_port" "$password" || fail "mount again: $(tail -n 3 "$work/mount.log")"
    cp "$mnt/over.bin" "$local_dir/over.bin" 2>>"$work/download.log"
fi
check "download cut and read again, over an existing longer local file: $(describe "$local_dir/over.bin" "$local_dir/old-local.bin" "$local_dir/replacement.bin")" \
    "same '$local_dir/over.bin' '$local_dir/replacement.bin'"
detach

if attach "$port" not-the-password; then
    ls "$mnt" >/dev/null 2>&1
    fail "denied login (wrong password): the share was mounted"
    detach
else
    ok "denied login (wrong password): $(grep -m1 -iE '401|auth|password' "$work/mount.log" | cut -c1-160)"
fi

[ $failures -eq 0 ] && echo "all checks passed" || echo "$failures checks FAILED"
exit $((failures > 0))
