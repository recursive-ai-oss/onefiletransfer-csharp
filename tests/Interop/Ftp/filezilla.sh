#!/usr/bin/env bash
# Drives the FileZilla client, as a black box, against the release-story server (ReleaseStory.cs), over FTPS as the user
# on local disk and as the user on S3: upload, list and download; renaming, creating and deleting files and directories;
# resuming uploads and a download that a dropped network cut part way; keeping modification times. Its GUI is operated
# with xdotool on a private Xvfb.
#
# Usage: tests/Interop/Ftp/filezilla.sh <filezilla root> <driver dll> <minio> <work directory>
#   <filezilla root>  what tools/fetch-filezilla.sh printed
#   <driver dll>      the built tests/Interop/Ftp assembly
# Needs dotnet, curl, ffmpeg or scrot (for screenshots) and Xvfb. Screenshots and logs are left in the work directory.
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

# Helpers that a session started (services FileZilla's libraries bring up) can outlive it. They carry its runtime folder
# in their environment.
left_over() {
    local environ
    for environ in /proc/[0-9]*/environ; do
        if P="XDG_RUNTIME_DIR=$work/runs/" awk 'BEGIN { RS = "\0" } index($0, ENVIRON["P"]) == 1 { found = 1 }
                END { exit !found }' "$environ" 2>/dev/null; then
            environ=${environ%/environ}
            echo "${environ#/proc/}"
        fi
    done
}
for pid in $(left_over); do kill "$pid" 2>/dev/null; done
for _ in $(seq 25); do
    [ -z "$(left_over)" ] && break
    sleep 0.2
done
if [ -n "$(left_over)" ]; then
    echo "processes of an earlier run are still there, nothing was deleted: $(left_over)" >&2
    exit 1
fi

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
for _ in $(seq 450); do [ -f "$work/story/server.env" ] && break; sleep 0.2; done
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

click() { xdotool mousemove "$1" "$2" click "${3:-1}"; }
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
shot() {
    if command -v ffmpeg >/dev/null; then
        ffmpeg -loglevel error -y -f x11grab -video_size 1280x900 -i "$DISPLAY" -frames:v 1 "$work/shots/$1.png"
    else
        scrot -o "$work/shots/$1.png"
    fi
}
waitfor() { for _ in $(seq 100); do eval "$1" && return 0; sleep 0.2; done; return 1; }
hash() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# connect <label> <user> <scheme> <port>: starts FileZilla with a fresh home and accepts the server's certificate.
connect() {
    local label=$1 user=$2 scheme=$3 port=$4 here=$work/runs/$1
    mkdir -p "$here/local"
    # FileZilla's message log, kept as a record of the commands it sends and the replies it gets.
    mkdir -p "$here/home/.config/filezilla"
    cat >"$here/home/.config/filezilla/filezilla.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Settings>
<Setting name="Logging file" platform="unix">$here/messages.log</Setting>
<Setting name="Preserve timestamps">1</Setting>
</Settings></FileZilla3>
EOF
    filezilla_in "$here" "$scheme://$user:$PASSWORD@localhost:$port" --local="$here/local" >"$here/filezilla.log" 2>&1 &
    client=$!
    sleep 4
    click 773 610 # the welcome dialog's OK
    sleep 2
    shot "$label-1-certificate"
    click 895 788 # trust the certificate for this session
    sleep 3
}

disconnect() {
    xdotool key ctrl+q
    waitfor "! kill -0 $client 2>/dev/null" || kill "$client"
    wait "$client" 2>/dev/null
    client=
}

s3() { curl -q -sS --fail --aws-sigv4 aws:amz:us-east-1:s3 --user "$S3_USER" "$@"; }

# What the storage holds for a user, read and changed without going through FTP.
stored_hash() {
    if [ "$1" = lena ]; then cat "$FILES/lena/$2" 2>/dev/null; else s3 "$S3_URL/sam/$2" 2>/dev/null; fi | sha256sum | cut -d' ' -f1
}
exists() { if [ "$1" = lena ]; then [ -e "$FILES/lena/$2" ]; else s3 -o /dev/null "$S3_URL/sam/$2" 2>/dev/null; fi; }
seed() { if [ "$1" = lena ]; then cp "$3" "$FILES/lena/$2"; else s3 -T "$3" "$S3_URL/sam/$2"; fi; }
keys() { s3 "$S3_URL?list-type=2&prefix=sam/" | grep -o '<Key>[^<]*' | sed 's|<Key>sam/||' | grep . | sort; }
names() {
    if [ "$1" = lena ]; then
        find "$FILES/lena" -mindepth 1 \( -type d -printf '%P/\n' -o -printf '%P\n' \) | sort | tr '\n' ' '
    else
        keys | tr '\n' ' '
    fi
}
empty() {
    if [ "$1" = lena ]; then
        mkdir -p "$FILES/lena"
        find "$FILES/lena" -xdev -mindepth 1 -delete
    else
        local key
        for key in $(keys); do s3 -X DELETE "$S3_URL/sam/$key"; done
    fi
}
count() { grep -c "$1" "$work/server.log"; }

# drop <up|down> <bytes> <command>: runs the command, which starts a transfer, and waits until the network has been
# dropped under it and FileZilla has had time to connect again.
drop() {
    local before
    before=$(count 'relay: dropped')
    echo "$1 $2" >"$CUT_FILE"
    eval "$3"
    waitfor "[ \$(count 'relay: dropped') -gt $before ]"
    check "the network was dropped part way ($1)" "[ $(count 'relay: dropped') -gt $before ]"
    sleep 5
}

# The dialog FileZilla shows when the target of a transfer exists is as wide as the paths in it, so it is driven by
# keyboard: it opens with Overwrite selected, and Resume is four choices further down.
choose_resume() { xdotool key Down Down Down Down; sleep 1; xdotool key Return; }

# resume <user>: uploads of a new file and over an old one, and a download, each cut and then carried on.
resume() {
    local user=$1 label=resume-$1 here=$work/runs/resume-$1 sent old
    empty "$user"
    mkdir -p "$here/local"
    head -c 40000000 /dev/urandom >"$here/local/big.bin"
    touch -d '2020-03-04 05:06:07 UTC' "$here/local/big.bin"
    old=$(hash "$here/local/big.bin")
    connect "$label" "$user" ftpes "$RELAY_PORT"

    drop up 20000000 'open 96 497'
    shot "$label-2-cut-new-file"
    check "$label: nothing is stored after a cut upload of a new file" "! exists $user big.bin"
    choose_resume
    waitfor "[ \$(stored_hash $user big.bin) = $old ]"
    check "$label: resumed upload of a new file, stored content matches" "[ $(stored_hash "$user" big.bin) = $old ]"
    if [ "$user" = lena ]; then
        sleep 1
        check "$label: the file kept its modification time" "[ $(stat -c %Y "$FILES/lena/big.bin") = $(stat -c %Y "$here/local/big.bin") ]"
    fi

    head -c 50000000 /dev/urandom >"$here/local/big.bin"
    sent=$(hash "$here/local/big.bin")
    sleep 2
    xdotool key F5
    sleep 2
    drop up 30000000 'open 96 497; sleep 3; xdotool key Return' # the dialog's default is Overwrite
    shot "$label-3-cut-over-old-file"
    check "$label: the old file is untouched after a cut upload over it" "[ $(stored_hash "$user" big.bin) = $old ]"
    choose_resume
    waitfor "[ \$(stored_hash $user big.bin) = $sent ]"
    check "$label: resumed upload over an old file, stored content is the new file" "[ $(stored_hash "$user" big.bin) = $sent ]"

    sleep 2
    rm "$here/local/big.bin"
    xdotool key F5
    sleep 2
    drop down 20000000 'open 701 497'
    waitfor "[ \"\$(hash '$here/local/big.bin')\" = $sent ]"
    shot "$label-4-downloaded"
    check "$label: resumed download, content matches" "[ \"$(hash "$here/local/big.bin")\" = $sent ]"
    check "$label: all three were carried on from part way" "[ $(grep -c 'Command:.*REST [1-9]' "$here/messages.log") -ge 3 ]"
    disconnect
}

# manage <user>: rename and delete a file; create, rename and delete a directory that holds a file.
manage() {
    local user=$1 label=manage-$1 here=$work/runs/manage-$1
    empty "$user"
    mkdir -p "$here/local"
    head -c 100000 /dev/urandom >"$here/sample.bin"
    seed "$user" one.bin "$here/sample.bin"
    connect "$label" "$user" ftpes "$EXPLICIT_PORT"

    click 690 497
    xdotool key F2
    sleep 1
    xdotool type renamed.bin
    xdotool key Return
    sleep 3
    check "$label: renamed a file" "[ \"$(names "$user")\" = 'renamed.bin ' ] && [ $(stored_hash "$user" renamed.bin) = $(hash "$here/sample.bin") ]"

    click 900 600 3 # the context menu of the remote list, then "Create directory"
    sleep 1
    xdotool key c
    sleep 1
    xdotool type folder
    xdotool key Return
    sleep 3
    check "$label: created a directory" "names $user | grep -q 'folder/ '"

    seed "$user" folder/inside.bin "$here/sample.bin"
    xdotool key F5
    sleep 2
    click 690 497 # directories are listed first
    xdotool key F2
    sleep 1
    xdotool type moved
    xdotool key Return
    sleep 3
    shot "$label-2-renamed"
    check "$label: renamed a directory with its file" "names $user | grep -q 'moved/ moved/inside.bin ' && ! names $user | grep -q folder && [ $(stored_hash "$user" moved/inside.bin) = $(hash "$here/sample.bin") ]"

    click 690 497
    xdotool key Delete
    sleep 2
    click 772 489 # Yes
    sleep 4
    check "$label: deleted a directory" "[ \"$(names "$user")\" = 'renamed.bin ' ]"

    click 690 497
    xdotool key Delete
    sleep 2
    click 772 489
    sleep 3
    shot "$label-3-deleted"
    check "$label: deleted a file" "[ -z \"$(names "$user")\" ]"
    disconnect
}

# run <label> <user> <scheme> <port>
run() {
    local label=$1 user=$2 scheme=$3 port=$4 here=$work/runs/$1
    mkdir -p "$here/local"
    head -c 3000000 /dev/urandom >"$here/local/$label.bin"
    local sent
    sent=$(hash "$here/local/$label.bin")

    connect "$label" "$user" "$scheme" "$port"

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

    disconnect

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
for user in lena sam; do
    manage $user
    resume $user
done
grep -E 'audit (Upload|Download)' "$work/server.log"
[ $failures -eq 0 ] && echo "all checks passed" || echo "$failures checks FAILED"
exit $((failures > 0))
