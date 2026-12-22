#!/usr/bin/env bash
# Drives the FileZilla client, as a black box, against the release-story server (ReleaseStory.cs): it uploads, lists and
# downloads over FTPS as the user on local disk and as the user on S3. Its GUI is operated with xdotool on a private Xvfb.
#
# Usage: tests/Interop/Ftp/filezilla.sh <filezilla root> <driver dll> <minio> <work directory>
#   <filezilla root>  what tools/fetch-filezilla.sh printed
#   <driver dll>      the built tests/Interop/Ftp assembly
# Needs dotnet, curl, ffmpeg (for screenshots) and Xvfb. Screenshots and logs are left in the work directory.
# Every start of FileZilla gets a home and XDG folders of its own inside the work directory and no session bus, so that
# it cannot reach, or mount, anything of the person running this.
# The click positions are those of a first start on a 1280x900 screen with the default GTK theme.
set -u

umask 077
[ $# -eq 4 ] || { echo "usage: $0 <filezilla root> <driver dll> <minio> <work directory>" >&2; exit 64; }
root=$(cd "$1" && pwd)
driver=$2
minio=$3
mkdir -p "$4"
work=$(cd "$4" && pwd -P)

# Deletes what an earlier run left, and only when nothing is mounted under it: a desktop program's services can mount the
# user's files below its runtime folder, and deleting through such a mount would delete the files.
remove() {
    local path=$1 mount
    [ -e "$path" ] || return 0
    for mount in "$path"/*/xdg/doc "$path"/*/xdg/gvfs; do
        if mountpoint -q "$mount"; then fusermount -u "$mount"; fi
    done
    if P="$path" awk '{ p = $5; gsub(/\\040/, " ", p) } p == ENVIRON["P"] || index(p, ENVIRON["P"] "/") == 1 { print; found = 1 }
            END { exit !found }' /proc/self/mountinfo >&2; then
        echo "something is mounted under $path: nothing was deleted" >&2
        exit 1
    fi
    rm -rf --one-file-system -- "$path"
}
for left in story shots runs server.log; do remove "$work/$left"; done
mkdir -p "$work"/{shots,runs}

failures=0
server= xvfb= client=
cleanup() {
    [ -n "$client" ] && kill "$client" 2>/dev/null
    [ -n "$xvfb" ] && kill "$xvfb" 2>/dev/null
    [ -n "$server" ] && kill -TERM "$server" 2>/dev/null
    wait 2>/dev/null
}
trap cleanup EXIT

check() {
    if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}

dotnet "$driver" --story --serve --minio "$minio" --work "$work/story" >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 150); do [ -f "$work/story/server.env" ] && break; sleep 0.2; done
[ -f "$work/story/server.env" ] || { echo "the server did not start"; cat "$work/server.log"; exit 1; }
. "$work/story/server.env"

# A display of this run's own, unless the caller made one for it (set OWN_DISPLAY=1).
if [ "${OWN_DISPLAY:-}" != 1 ]; then
    Xvfb -displayfd 3 -screen 0 1280x900x24 -nolisten tcp 3>"$work/display" >"$work/xvfb.log" 2>&1 &
    xvfb=$!
    for _ in $(seq 50); do [ -s "$work/display" ] && break; sleep 0.1; done
    export DISPLAY=:$(cat "$work/display")
fi

# Nothing of anyone's own session or settings.
unset WAYLAND_DISPLAY SSH_AUTH_SOCK
export DBUS_SESSION_BUS_ADDRESS=disabled: GDK_BACKEND=x11 NO_AT_BRIDGE=1
export PATH="$root/usr/bin:$PATH" LD_LIBRARY_PATH="$root/usr/lib/x86_64-linux-gnu" FZ_DATADIR="$root/usr/share/filezilla"

click() { xdotool mousemove "$1" "$2" click 1; }
# filezilla_in <folder> <arguments>: FileZilla with every per-user folder below <folder>.
filezilla_in() {
    local here=$1
    shift
    mkdir -p "$here/home/.config" "$here/home/.cache" "$here/home/.local/share" "$here/xdg"
    chmod 700 "$here/xdg"
    HOME="$here/home" XDG_CONFIG_HOME="$here/home/.config" XDG_CACHE_HOME="$here/home/.cache" \
        XDG_DATA_HOME="$here/home/.local/share" XDG_RUNTIME_DIR="$here/xdg" exec filezilla "$@"
}
open() { xdotool mousemove "$1" "$2" click --repeat 2 --delay 100 1; }
shot() { ffmpeg -loglevel error -y -f x11grab -video_size 1280x900 -i "$DISPLAY" -frames:v 1 "$work/shots/$1.png"; }
waitfor() { for _ in $(seq 100); do eval "$1" && return 0; sleep 0.2; done; return 1; }
hash() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# run <label> <user> <scheme> <port>
run() {
    local label=$1 user=$2 scheme=$3 port=$4 here=$work/runs/$1
    mkdir -p "$here/local"
    # FileZilla's message log, kept as a record of the commands it sends and the replies it gets.
    mkdir -p "$here/home/.config/filezilla"
    cat >"$here/home/.config/filezilla/filezilla.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Settings>
<Setting name="Logging file" platform="unix">$here/messages.log</Setting>
</Settings></FileZilla3>
EOF
    head -c 3000000 /dev/urandom >"$here/local/$label.bin"
    local sent
    sent=$(hash "$here/local/$label.bin")

    filezilla_in "$here" "$scheme://$user:$PASSWORD@localhost:$port" --local="$here/local" >"$here/filezilla.log" 2>&1 &
    client=$!
    sleep 4
    click 773 610 # the welcome dialog's OK
    sleep 2
    shot "$label-1-certificate"
    click 895 788 # trust the certificate for this session
    sleep 3

    open 96 497 # the one local file: upload
    waitfor "grep -q 'Upload Succeeded user=$user path=/$label.bin bytes=3000000' '$work/server.log'"
    sleep 2
    shot "$label-2-uploaded"
    local stored=$here/stored
    if [ "$user" = lena ]; then
        cp "$FILES/lena/$label.bin" "$stored" 2>/dev/null
    else
        curl -q -sS --fail --aws-sigv4 aws:amz:us-east-1:s3 --user "$S3_USER" -o "$stored" "$S3_URL/sam/$label.bin"
    fi
    check "$label: upload as $user over $scheme, stored content matches" "[ \"$(hash "$stored")\" = $sent ]"

    # Download what the remote listing shows, into an emptied local directory.
    rm "$here/local/$label.bin"
    xdotool key F5
    sleep 2
    open 701 497 # the one remote file
    waitfor "[ \"\$(hash '$here/local/$label.bin')\" = $sent ]"
    sleep 1
    shot "$label-3-downloaded"
    check "$label: listed, then downloaded as $user, content matches" "[ \"$(hash "$here/local/$label.bin")\" = $sent ]"

    xdotool key ctrl+q
    waitfor "! kill -0 $client 2>/dev/null" || kill "$client"
    wait "$client" 2>/dev/null
    client=

    # Leave the user's directory empty, so that the next run's file is again the only one listed.
    if [ "$user" = lena ]; then
        rm -f "$FILES/lena/$label.bin"
    else
        curl -q -sS --fail --aws-sigv4 aws:amz:us-east-1:s3 --user "$S3_USER" -X DELETE "$S3_URL/sam/$label.bin"
    fi
}

(filezilla_in "$work/runs/version" --version 2>/dev/null) | grep -m1 "^FileZilla"
run sam-explicit sam ftpes "$EXPLICIT_PORT"
run lena-explicit lena ftpes "$EXPLICIT_PORT"
run sam-implicit sam ftps "$IMPLICIT_PORT"

check "no upload or download failed on the server" "! grep -E 'audit (Upload|Download) (Failed|Denied)' '$work/server.log'"
grep -E 'audit (Upload|Download)' "$work/server.log"
[ $failures -eq 0 ] && echo "all checks passed" || echo "$failures checks FAILED"
exit $((failures > 0))
