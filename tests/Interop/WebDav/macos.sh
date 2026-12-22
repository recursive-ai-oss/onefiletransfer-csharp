#!/bin/bash
# Drives the macOS WebDAV client (mount_webdav) against a share served by this project on loopback, with ordinary file
# operations on the mounted volume, and checks each result in the server's own directory. It opens no window and does not
# drive Finder.
#
#   tests/Interop/WebDav/macos.sh <share program> <new work directory>
#
# <share program> is the published executable of this project (see DesktopShare.cs). The share is plain HTTP asking for a
# password, because this client can only be told to trust a certificate through the keychain. The password is typed at
# mount_webdav's own prompt, and the script checks that nothing was put in the keychain.
#
# It is meant to be safe on a machine someone else uses: it starts only after ten minutes without keyboard or mouse input,
# mounts inside the work directory without showing the volume in Finder, and unmounts however it ends.
set -u

share_program=$1
work=$2
failures=0

check() { # check <what> <command...>
    local what=$1
    shift
    if "$@" >/dev/null 2>&1; then echo "ok   $what"; else echo "FAIL $what"; failures=$((failures + 1)); fi
}

idle() {
    local nanoseconds
    nanoseconds=$(ioreg -c IOHIDSystem | awk '/HIDIdleTime/ {print $NF; exit}')
    [ -n "$nanoseconds" ] && [ "$nanoseconds" -ge 600000000000 ]
}

if ! idle; then
    echo "someone used the machine in the last ten minutes: nothing was done"
    exit 3
fi

mkdir "$work" || exit 2
work=$(cd "$work" && pwd -P)
volume=$work/volume
local_files=$work/local
mkdir "$volume" "$local_files"
share=''
watchdog=''

mounted() { mount | grep -qF " on $volume ("; }

finish() {
    trap - EXIT INT TERM HUP
    if mounted; then umount "$volume" 2>/dev/null || diskutil unmount force "$volume"; fi
    if mounted; then echo "FAIL the volume is still mounted on $volume"; failures=$((failures + 1)); else echo "ok   nothing is mounted"; fi
    [ -n "$share" ] && kill "$share" 2>/dev/null
    [ -n "$watchdog" ] && { pkill -P "$watchdog"; kill "$watchdog"; } 2>/dev/null
    rm -f "$work/curl.config"
    echo "$failures failed"
}
trap finish EXIT
trap 'exit 1' INT TERM HUP

sw_vers
"$share_program" --desktop --work "$work/share" --http --minutes 10 >"$work/share.out" 2>&1 &
share=$!
for _ in $(seq 150); do grep -q '^carol ' "$work/share/share.txt" 2>/dev/null && break; sleep 0.2; done
port=$(sed -n 's/^port //p' "$work/share/share.txt")
password=$(sed -n 's/^password //p' "$work/share/share.txt")
[ -n "$port" ] || { echo "FAIL the share did not start"; failures=1; exit 1; }
url=http://localhost:$port/
data=$work/share/data/alice
(umask 077 && printf 'user = "alice:%s"\n' "$password" >"$work/curl.config")

in_keychain() { security find-internet-password -s localhost -P "$port"; }
check "no keychain item for the share beforehand" eval '! in_keychain'

# A client that hangs, or waits for an answer to something on screen, must not hold the volume.
(sleep 600 && kill -TERM $$) >/dev/null 2>&1 &
watchdog=$!

idle || { echo "someone is using the machine: stopping"; exit 3; }
# -i asks on the terminal and -S shows no dialog.
PASSWORD=$password /usr/bin/expect <<EOF
set timeout 60
log_user 0
spawn /sbin/mount_webdav -i -S -o nobrowse $url "$volume"
expect {
    -nocase "username:" { send "alice\r"; exp_continue }
    -nocase "password:" { send "\$env(PASSWORD)\r"; exp_continue }
    timeout { puts "mount_webdav did not finish"; exit 1 }
    eof
}
exit [lindex [wait] 3]
EOF
check "mount with the password typed at the prompt" mounted
mounted || exit 1

# The client uploads after the file is closed, so the server's copy is awaited.
arrives() { # arrives <server file> <local file>
    for _ in $(seq 100); do cmp -s "$1" "$2" && return 0; sleep 0.2; done
    return 1
}
goes() { for _ in $(seq 100); do [ ! -e "$1" ] && return 0; sleep 0.2; done; return 1; }

head -c 100000 /dev/urandom >"$local_files/random"
printf 'first line\n' >"$local_files/first"
printf 'first line\nsecond line\n' >"$local_files/second"

printf 'first line\n' >"$volume/note.txt"
check "create a file" arrives "$data/note.txt" "$local_files/first"
cp "$local_files/random" "$volume/random.bin"
check "copy a file in" arrives "$data/random.bin" "$local_files/random"
check "read it back" cmp "$volume/random.bin" "$local_files/random"
cp "$local_files/second" "$volume/note.txt"
check "overwrite in place" arrives "$data/note.txt" "$local_files/second"
check "read the new content" cmp "$volume/note.txt" "$local_files/second"

# The way many programs save: a temporary file renamed over the old one.
cp "$local_files/first" "$volume/.note.tmp" && mv "$volume/.note.tmp" "$volume/note.txt"
check "save by renaming over" arrives "$data/note.txt" "$local_files/first"
check "the temporary file is gone" goes "$data/.note.tmp"

for name in 'with space.txt' $'\xc3\x9cmlaut \xc3\xa9\xe4\xb8\xad.txt' 'hash#1.txt' '100% sure.txt' 'a+b.txt'; do
    cp "$local_files/first" "$volume/$name"
    check "create '$name'" arrives "$data/$name" "$local_files/first"
    mv "$volume/$name" "$volume/renamed $name"
    check "rename it" arrives "$data/renamed $name" "$local_files/first"
    rm "$volume/renamed $name"
    check "delete it" goes "$data/renamed $name"
done

mkdir "$volume/folder"
check "make a folder" test -d "$data/folder"
cp "$volume/random.bin" "$volume/folder/copy.bin"
check "copy within the volume" arrives "$data/folder/copy.bin" "$local_files/random"
mv "$volume/folder" "$volume/renamed folder"
check "rename a folder" arrives "$data/renamed folder/copy.bin" "$local_files/random"
rm -r "$volume/renamed folder"
check "delete a folder" goes "$data/renamed folder"

# Extended attributes have nowhere to go on a WebDAV volume, so the client keeps them in a ._ file beside the file.
xattr -w com.example.test value "$volume/note.txt"
check "set an extended attribute" eval '[ "$(xattr -p com.example.test "$volume/note.txt")" = value ]'
check "it arrives as a ._ file" eval 'for _ in $(seq 100); do [ -s "$data/._note.txt" ] && break; sleep 0.2; done; [ -s "$data/._note.txt" ]'
cp "$local_files/second" "$volume/note.txt"
check "save over a file with attributes" arrives "$data/note.txt" "$local_files/second"
rm "$volume/note.txt"
check "delete it and its ._ file" eval 'goes "$data/note.txt" && goes "$data/._note.txt"'
rm "$volume/random.bin"
check "delete the large file" goes "$data/random.bin"
sync
sleep 2

check "unmount" umount "$volume"

# Nothing may stay locked, and no temporary file may be left.
left=$(cd "$data" && find . -mindepth 1 | sort)
echo "     left on the server: ${left:-nothing}"
check "no file is left on the server" test -z "$left"
locks=$(curl -q -s -K "$work/curl.config" -X PROPFIND -H 'Depth: 1' "$url")
check "no lock is left" eval 'case "$locks" in *multistatus*) case "$locks" in *activelock*) false ;; esac ;; *) false ;; esac'
check "nothing was put in the keychain" eval '! in_keychain'
[ "$failures" -eq 0 ]
