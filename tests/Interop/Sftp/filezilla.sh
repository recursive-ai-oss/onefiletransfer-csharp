#!/usr/bin/env bash
# Drives the FileZilla client, as a black box, against SftpServer.Listen (tests/Interop/SftpHost/Listen.cs), with a user
# on local disk and a user on S3: host keys, password and key logins, transfers, a folder of many files, names with spaces
# and other than ASCII, renaming, creating and deleting, modification times, and resuming transfers that a dropped network
# cut part way. Its GUI is operated with xdotool on a private Xvfb.
#
# Usage: tests/Interop/Sftp/filezilla.sh <filezilla root> <SftpHost.dll> <minio> <work directory> [part...]
#   <filezilla root>  what tools/fetch-filezilla.sh printed
#   <SftpHost.dll>    tests/Interop/SftpHost built with IncludeSftp=true
#   part              trust, login, file-lena, file-sam, folder-lena, folder-sam, large-lena, large-sam, manage-lena, manage-sam, resume-lena, resume-sam; all by default
# Needs dotnet, curl, python3, ssh-keygen, bwrap, Xvfb and ffmpeg (for screenshots). Screenshots and logs are left in the work
# directory.
#
# FileZilla's SFTP program keeps host keys below the home directory of the account, whatever HOME says. So FileZilla runs
# under bwrap, with a directory inside the work directory in place of that home and no session bus: it can neither read
# nor write anything of the person running this.
# The click positions are those of FileZilla on a 1280x900 screen with the default GTK theme.
set -u

umask 077
[ $# -ge 4 ] || { echo "usage: $0 <filezilla root> <SftpHost.dll> <minio> <work directory> [part...]" >&2; exit 64; }
root=$(cd "$1" && pwd -P)
driver=$(realpath "$2")
minio=$(realpath "$3")
mkdir -p "$4"
work=$(cd "$4" && pwd -P)
shift 4
parts=${*:-trust login file-lena file-sam folder-lena folder-sam large-lena large-sam manage-lena manage-sam resume-lena resume-sam}
account_home=$(getent passwd "$(id -u)" | cut -d: -f6)
command -v bwrap >/dev/null || { echo "bwrap is needed to keep FileZilla away from your home directory" >&2; exit 1; }

# Deletes what an earlier run left, and only when nothing is mounted under it.
remove() {
    local path=$1
    [ -e "$path" ] || return 0
    if P="$path" awk '{ p = $5; gsub(/\\040/, " ", p) } p == ENVIRON["P"] || index(p, ENVIRON["P"] "/") == 1 { print; found = 1 }
            END { exit !found }' /proc/self/mountinfo >&2; then
        echo "something is mounted under $path: nothing was deleted" >&2
        exit 1
    fi
    rm -rf --one-file-system -- "$path"
}

# Helpers that a session started can outlive it. They carry its runtime folder in their environment.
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
sleep 1
if [ -n "$(left_over)" ]; then
    echo "processes of an earlier run are still there, nothing was deleted: $(left_over)" >&2
    exit 1
fi

for left in host minio shots runs; do remove "$work/$left"; done
mkdir -p "$work"/{host/keys,minio,shots,runs}
rm -f "$work"/host_key "$work"/other_key "$work"/client_key "$work"/client_key.pub "$work"/server*.log

failures=0
server= store= xvfb= client=
cleanup() {
    for pid in $client $xvfb $server $store; do kill "$pid" 2>/dev/null; done
    wait 2>/dev/null
    for pid in $(left_over); do kill "$pid" 2>/dev/null; done
}
trap cleanup EXIT

check() {
    if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi
}
waitfor() { for _ in $(seq "${2:-100}"); do eval "$1" && return 0; sleep 0.2; done; return 1; }
random_hex() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
hash() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }

# The S3 store behind the user sam.
S3_KEY=sftpinterop
S3_SECRET=$(random_hex)
S3_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
MINIO_ROOT_USER=$S3_KEY MINIO_ROOT_PASSWORD=$S3_SECRET MINIO_UPDATE=off \
    "$minio" server "$work/minio" --address "127.0.0.1:$S3_PORT" --console-address 127.0.0.1:0 >"$work/minio.log" 2>&1 &
store=$!
S3_URL=http://127.0.0.1:$S3_PORT/interop
s3() { curl -q -sS --fail --aws-sigv4 aws:amz:us-east-1:s3 --user "$S3_KEY:$S3_SECRET" "$@"; }
s3 --retry 30 --retry-delay 1 --retry-all-errors -X PUT "$S3_URL" 2>"$work/bucket.log" || { echo "MinIO did not start"; cat "$work/minio.log"; exit 1; }

PASSWORD=$(random_hex)
PORT=0
starts=0
# start_server <host key file>: keeps the port of the first start.
start_server() {
    starts=$((starts + 1))
    rm -f "$work/host/server.env"
    SFTPHOST_PASSWORD=$PASSWORD SFTPHOST_S3_KEY=$S3_KEY SFTPHOST_S3_SECRET=$S3_SECRET \
        dotnet "$driver" --listen --work "$work/host" --key "$work/$1" --port "$PORT" --s3 "http://127.0.0.1:$S3_PORT" \
        >"$work/server$starts.log" 2>&1 &
    server=$!
    waitfor "[ -f '$work/host/server.env' ]" 150 || { echo "the server did not start"; cat "$work/server$starts.log"; exit 1; }
    . "$work/host/server.env"
    log=$work/server$starts.log
}
stop_server() { kill "$server"; wait "$server" 2>/dev/null; }
start_server host_key
FILES=$work/host/files

# A display of this run's own.
Xvfb -displayfd 3 -screen 0 1280x900x24 -nolisten tcp 3>"$work/display" >"$work/xvfb.log" 2>&1 &
xvfb=$!
waitfor "[ -s '$work/display' ]" 50
export DISPLAY=:$(cat "$work/display")
unset WAYLAND_DISPLAY SSH_AUTH_SOCK
export DBUS_SESSION_BUS_ADDRESS=disabled: GDK_BACKEND=x11 NO_AT_BRIDGE=1
export PATH="$root/usr/bin:$PATH" LD_LIBRARY_PATH="$root/usr/lib/x86_64-linux-gnu" FZ_DATADIR="$root/usr/share/filezilla"

click() { xdotool mousemove "$1" "$2" click "${3:-1}"; }
open() { xdotool mousemove "$1" "$2" click --repeat 2 --delay 100 1; }
shot() { ffmpeg -loglevel error -y -f x11grab -video_size 1280x900 -i "$DISPLAY" -frames:v 1 "$work/shots/$1.png"; }
logged() { grep -q -- "$1" "$here/messages.log" 2>/dev/null; }

# start <label> <arguments>: FileZilla with the home of that label, which keeps what it stored in an earlier start.
start() {
    here=$work/runs/$1
    shift
    mkdir -p "$here/local" "$here/xdg" "$here/home/.config/filezilla" "$here/home/.cache" "$here/home/.local/share"
    local first=
    if [ ! -f "$here/home/.config/filezilla/filezilla.xml" ]; then
        first=yes
        # The message log is kept as a record of what FileZilla was told and did.
        cat >"$here/home/.config/filezilla/filezilla.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Settings>
<Setting name="Logging file" platform="unix">$here/messages.log</Setting>
<Setting name="Logging Debug Level">4</Setting>
<Setting name="Preserve timestamps">1</Setting>
</Settings></FileZilla3>
EOF
    fi
    : >"$here/messages.log"
    HOME="$account_home" XDG_CONFIG_HOME="$account_home/.config" XDG_CACHE_HOME="$account_home/.cache" \
        XDG_DATA_HOME="$account_home/.local/share" XDG_RUNTIME_DIR="$here/xdg" \
        bwrap --die-with-parent --dev-bind / / --bind "$here/home" "$account_home" --bind "$work" "$work" \
        --ro-bind "$root" "$root" "$root/usr/bin/filezilla" "$@" --local="$here/local" >>"$here/filezilla.log" 2>&1 &
    client=$!
    # On a busy machine the window takes a while: wait until the login has begun, and then for its dialog.
    waitfor "logged 'Command:.*open '" 250
    sleep 3
    if [ -n "$first" ]; then
        click 773 610 # the welcome dialog's OK
        sleep 3
    fi
}

# The host key dialogs are as wide as the fingerprint in them, so these positions lie inside every width.
trust_always() { click 500 521; sleep 0.5; click 870 556; sleep 3; }

# Waits until the login has got as far as the first listing.
listed() { waitfor "logged 'Directory listing of \"/\" successful'"; }

# connect <label> <user> [port]: a fresh FileZilla, logged in with the password, the host key accepted.
connect() {
    start "$1" "sftp://$2:$PASSWORD@localhost:${3:-$PORT}"
    trust_always
    listed
}

disconnect() {
    xdotool key ctrl+q
    waitfor "! kill -0 $client 2>/dev/null" || kill "$client"
    wait "$client" 2>/dev/null
    client=
}

# What the storage holds for a user, read and changed without going through SFTP.
stored_hash() {
    if [ "$1" = lena ]; then cat "$FILES/lena/$2" 2>/dev/null; else s3 "$S3_URL/sam/$2" 2>/dev/null; fi | sha256sum | cut -d' ' -f1
}
exists() { if [ "$1" = lena ]; then [ -e "$FILES/lena/$2" ]; else s3 -o /dev/null "$S3_URL/sam/$2" 2>/dev/null; fi; }
seed() { if [ "$1" = lena ]; then cp "$3" "$FILES/lena/$2"; else s3 -T "$3" "$S3_URL/sam/$2"; fi; }
keys() {
    local token= page
    while :; do
        page=$(s3 "$S3_URL?list-type=2&prefix=sam/${token:+&continuation-token=$token}" | sed 's/></>\n</g')
        printf '%s\n' "$page" | sed -n 's|^<Key>sam/\([^<]*\)</Key>$|\1|p'
        token=$(printf '%s\n' "$page" | sed -n 's|^<NextContinuationToken>\([^<]*\)<.*|\1|p' | sed 's/+/%2B/g; s|/|%2F|g; s/=/%3D/g')
        [ -n "$token" ] || break
    done | sed 's/&amp;/\&/g; s/&#39;/'\''/g; s/&apos;/'\''/g' | grep .
}
# The names below the user's root, directories with a slash, on one line.
names() {
    if [ "$1" = lena ]; then
        find "$FILES/lena" -mindepth 1 \( -type d -printf '%P/\n' -o -printf '%P\n' \) | LC_ALL=C sort | tr '\n' ' '
    else
        keys | LC_ALL=C sort | tr '\n' ' '
    fi
}
empty() {
    if [ "$1" = lena ]; then
        mkdir -p "$FILES/lena"
        find "$FILES/lena" -xdev -mindepth 1 -delete
    else
        keys | while IFS= read -r key; do
            s3 -X DELETE "$S3_URL/sam/$(P="$key" python3 -c 'import os,urllib.parse;print(urllib.parse.quote(os.environ["P"]))')"
        done
    fi
}
# The files below a local directory with their content, for comparing two trees.
tree() { (cd "$1" 2>/dev/null && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum); }

part_trust() {
    empty lena
    start refuse "sftp://lena:$PASSWORD@localhost:$PORT"
    shot trust-1-unknown
    click 770 556 # Cancel
    sleep 2
    check "trust: an unknown host key is shown, and refusing it ends the login" "logged 'Trust new Hostkey: No' && ! logged 'Connected to'"
    disconnect

    connect trust lena
    check "trust: accepting the key logs in with the password" "logged 'Trust new Hostkey: Yes' && logged 'Directory listing of \"/\" successful'"
    disconnect

    stop_server
    start_server other_key
    start trust "sftp://lena:$PASSWORD@localhost:$PORT"
    shot trust-2-changed
    click 770 591 # Cancel
    sleep 2
    check "trust: a changed host key is shown as such, and refusing it ends the login" "logged 'Trust changed Hostkey: No' && ! logged 'Connected to'"
    disconnect

    stop_server
    start_server host_key
    start trust "sftp://lena:$PASSWORD@localhost:$PORT"
    listed
    check "trust: the stored key is accepted without asking" "! logged 'Hostkey' && logged 'Directory listing of \"/\" successful'"
    disconnect
}

part_login() {
    empty lena
    start wrong "sftp://lena:not-the-password@localhost:$PORT"
    trust_always
    sleep 3
    shot login-wrong-password
    check "login: a wrong password is refused" "grep -qiE 'access denied|authentication failed|password' '$here/messages.log' && ! logged 'Connected to'"
    xdotool key Escape
    sleep 1
    disconnect

    ssh-keygen -q -t ed25519 -N '' -C interop -f "$work/client_key"
    cp "$work/client_key.pub" "$work/host/keys/lena"
    mkdir -p "$work/runs/key/home/.config/filezilla"
    cat >"$work/runs/key/home/.config/filezilla/sitemanager.xml" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3><Servers><Server><Host>localhost</Host><Port>$PORT</Port><Protocol>1</Protocol><Type>0</Type><User>lena</User><Logontype>5</Logontype><Keyfile>$work/client_key</Keyfile><Name>key</Name></Server></Servers></FileZilla3>
EOF
    start key -c 0/key
    trust_always
    listed
    check "login: logs in with an OpenSSH Ed25519 key file" "logged 'keyfile' && logged 'Directory listing of \"/\" successful' && ! logged 'Pass:'"
    disconnect
}

# file <user>: one file up, down and over itself.
part_file() {
    local user=$1 label=file-$1 sent
    here=$work/runs/$label
    mkdir -p "$here/local"
    empty "$user"
    head -c 3000000 /dev/urandom >"$here/local/one.bin"
    touch -d '2020-03-04 05:06:07 UTC' "$here/local/one.bin"
    sent=$(hash "$here/local/one.bin")
    connect "$label" "$user"

    open 96 497
    waitfor "[ \$(stored_hash $user one.bin) = $sent ]"
    check "$label: upload, stored content matches" "[ $(stored_hash "$user" one.bin) = $sent ]"
    if [ "$user" = lena ]; then
        sleep 1
        check "$label: the stored file has the local modification time" "[ $(stat -c %Y "$FILES/lena/one.bin") = $(stat -c %Y "$here/local/one.bin") ]"
    fi

    rm "$here/local/one.bin"
    xdotool key F5
    sleep 2
    open 701 497
    waitfor "[ \"\$(hash '$here/local/one.bin')\" = $sent ]"
    check "$label: listed, then downloaded, content matches" "[ \"$(hash "$here/local/one.bin")\" = $sent ]"
    sleep 1
    check "$label: the downloaded file has the stored modification time" "[ $(stat -c %Y "$here/local/one.bin") = $(date -d '2020-03-04 05:06:07 UTC' +%s) -o $user = sam ]"

    head -c 2000000 /dev/urandom >"$here/local/one.bin"
    sent=$(hash "$here/local/one.bin")
    xdotool key F5
    sleep 2
    open 96 497
    sleep 3
    xdotool key Return # "Target file already exists": Overwrite is selected
    waitfor "[ \$(stored_hash $user one.bin) = $sent ]"
    check "$label: overwrite, stored content is the new file" "[ $(stored_hash "$user" one.bin) = $sent ]"
    disconnect
}

# folder <user>: a folder of many small files, with names that need care, up and down. FileZilla reads the local folder
# when it starts, so everything to send is put there first.
part_folder() {
    local user=$1 label=folder-$1 i name
    here=$work/runs/$label
    local folder="$here/local/dir with space é"
    empty "$user"
    mkdir -p "$folder/sub"
    for name in 'two words.txt' 'café файл.bin' "it's a+b & c;d [1].txt" '日本.dat' '100% #2.bin'; do
        head -c $((RANDOM + 1)) /dev/urandom >"$folder/$name"
    done
    for i in $(seq 300); do head -c $((RANDOM % 3000)) /dev/urandom >"$folder/sub/f$i.bin"; done
    cp -a "$folder" "$here/sent"
    connect "$label" "$user"
    click 96 497 3 # the context menu of the folder: Upload is its first entry
    sleep 1
    xdotool key Down Return
    waitfor "[ \$(grep -c 'File transfer successful' '$here/messages.log') -ge 305 ]" 400
    sleep 3
    shot "$label-folder-up"
    if [ "$user" = lena ]; then
        check "$label: folder of 305 files up, names and content match" "[ \"\$(tree \"$FILES/lena/dir with space é\")\" = \"\$(tree '$here/sent')\" ]"
    else
        check "$label: folder of 305 files up, names match" "[ $(keys | wc -l) -ge 305 ] && keys | grep -q '^dir with space é/café файл.bin$' && keys | grep -q '^dir with space é/100% #2.bin$'"
    fi

    remove "$folder"
    xdotool key F5
    sleep 2
    click 701 497 3 # the context menu of the remote folder: Download is its first entry
    sleep 1
    xdotool key Down Return
    waitfor "[ \"\$(tree \"$folder\")\" = \"\$(tree '$here/sent')\" ]" 400
    shot "$label-folder-down"
    check "$label: folder of 305 files down, names and content match" "[ \"\$(tree \"$folder\")\" = \"\$(tree '$here/sent')\" ]"
    disconnect
    empty "$user"
}

# large <user>: a large file up and down.
part_large() {
    local user=$1 label=large-$1 sent
    here=$work/runs/$label
    mkdir -p "$here/local"
    empty "$user"
    head -c 300000000 /dev/urandom >"$here/local/large.bin"
    sent=$(hash "$here/local/large.bin")
    connect "$label" "$user"
    open 96 497
    waitfor "grep -q 'path=/large.bin bytes=300000000' '$log' || [ $user = sam ]" 400
    waitfor "[ \$(stored_hash $user large.bin) = $sent ]" 100
    check "$label: 300 MB up, stored content matches" "[ $(stored_hash "$user" large.bin) = $sent ]"
    rm "$here/local/large.bin"
    xdotool key F5
    sleep 2
    open 701 497
    waitfor "[ \$(stat -c %s '$here/local/large.bin' 2>/dev/null || echo 0) = 300000000 ]" 400
    sleep 1
    check "$label: 300 MB down, content matches" "[ \"$(hash "$here/local/large.bin")\" = $sent ]"
    disconnect
    rm -f "$here/local/large.bin"
    empty "$user"
}

# manage <user>: rename and delete a file; create, rename and delete a directory that holds a file.
part_manage() {
    local user=$1 label=manage-$1
    here=$work/runs/$label
    mkdir -p "$here/local"
    empty "$user"
    head -c 100000 /dev/urandom >"$here/sample.bin"
    seed "$user" one.bin "$here/sample.bin"
    connect "$label" "$user"

    click 690 497
    xdotool key F2
    sleep 1
    xdotool type --delay 250 'renamed é 日.bin' # slowly: xdotool adds keys for these as it goes
    xdotool key Return
    sleep 3
    check "$label: renamed a file" "[ \"$(names "$user")\" = 'renamed é 日.bin ' ]"

    click 900 600 3 # the context menu of the remote list, then "Create directory"
    sleep 1
    xdotool key c
    sleep 1
    xdotool type 'new folder'
    xdotool key Return
    sleep 3
    check "$label: created a directory" "names $user | grep -q 'new folder/ '"

    if [ "$user" = lena ]; then seed lena 'new folder/inside.bin' "$here/sample.bin"; else seed sam 'new%20folder/inside.bin' "$here/sample.bin"; fi
    xdotool key F5
    sleep 2
    click 690 497 # directories are listed first
    xdotool key F2
    sleep 1
    xdotool type 'moved folder'
    xdotool key Return
    sleep 3
    shot "$label-renamed"
    check "$label: renamed a directory with its file" "names $user | grep -q 'moved folder/ moved folder/inside.bin ' && ! names $user | grep -q 'new folder' && [ \"\$(stored_hash $user \"$([ "$user" = lena ] && echo 'moved folder' || echo 'moved%20folder')/inside.bin\")\" = $(hash "$here/sample.bin") ]"

    click 690 497
    xdotool key Delete
    sleep 2
    click 772 489 # Yes
    sleep 4
    check "$label: deleted a directory with its file" "[ \"$(names "$user")\" = 'renamed é 日.bin ' ]"

    click 690 497
    xdotool key Delete
    sleep 2
    click 772 489
    sleep 3
    shot "$label-deleted"
    check "$label: deleted a file" "[ -z \"$(names "$user")\" ]"
    disconnect
}

count() { grep -c "$1" "$log"; }
# drop <up|down> <bytes> <command>: runs the command, which starts a transfer, and waits until the network has been
# dropped under it and FileZilla has had time to connect again.
drop() {
    local before
    before=$(count 'relay: dropped')
    echo "$1 $2" >"$work/host/cut"
    eval "$3"
    waitfor "[ \$(count 'relay: dropped') -gt $before ]"
    check "the network was dropped part way ($1)" "[ $(count 'relay: dropped') -gt $before ]"
    sleep 7
}
# "Target file already exists" opens with Overwrite selected, and Resume is four choices further down.
choose_resume() { xdotool key Down Down Down Down; sleep 1; xdotool key Return; }

# resume <user>: transfers cut part way. FileZilla tries again by itself. A new file it sends from the start, because a
# listing does not show a partial upload; a replaced file and a download it carries on.
part_resume() {
    local user=$1 label=resume-$1 sent old from
    here=$work/runs/$label
    mkdir -p "$here/local"
    empty "$user"
    head -c 40000000 /dev/urandom >"$here/local/big.bin"
    touch -d '2020-03-04 05:06:07 UTC' "$here/local/big.bin"
    old=$(hash "$here/local/big.bin")
    connect "$label" "$user" "$RELAY_PORT"

    drop up 20000000 'open 96 497'
    waitfor "[ \$(stored_hash $user big.bin) = $old ]"
    check "$label: a new file cut part way is sent again, stored content matches" "[ $(stored_hash "$user" big.bin) = $old ]"
    if [ "$user" = lena ]; then
        sleep 1
        check "$label: the file kept its modification time" "[ $(stat -c %Y "$FILES/lena/big.bin") = $(stat -c %Y "$here/local/big.bin") ]"
    fi
    disconnect

    head -c 50000000 /dev/urandom >"$here/local/big.bin"
    sent=$(hash "$here/local/big.bin")
    start "$label" "sftp://$user:$PASSWORD@localhost:$RELAY_PORT"
    listed
    drop up 30000000 'open 96 497; sleep 3; xdotool key Return' # the dialog's default is Overwrite
    # It may carry on without asking; if it asks, the answer is Resume.
    waitfor "[ \$(stored_hash $user big.bin) = $sent ]" 40 || choose_resume
    waitfor "[ \$(stored_hash $user big.bin) = $sent ]"
    shot "$label-1-resumed-over-old-file"
    check "$label: resumed upload over an old file, stored content is the new file" "[ $(stored_hash "$user" big.bin) = $sent ]"
    from=$(sed -n 's/.*reput: restarting at file position \([0-9]*\).*/\1/p' "$here/messages.log" | tail -1)
    check "$label: it was carried on from where the cut upload stopped (${from:-nowhere})" "[ ${from:-0} -gt 0 ] && [ ${from:-0} -lt 30000000 ]"
    disconnect

    rm "$here/local/big.bin"
    start "$label" "sftp://$user:$PASSWORD@localhost:$RELAY_PORT"
    listed
    drop down 20000000 'open 701 497'
    waitfor "[ \"\$(hash '$here/local/big.bin')\" = $sent ]"
    shot "$label-2-downloaded"
    check "$label: a download cut part way is finished, content matches" "[ \"$(hash "$here/local/big.bin")\" = $sent ]"
    check "$label: the download was carried on from part way" "logged 'Command: reget'"
    disconnect
}

mkdir -p "$work/runs/version"
bwrap --dev-bind / / --bind "$work/runs/version" "$account_home" --bind "$work" "$work" --ro-bind "$root" "$root" \
    "$root/usr/bin/filezilla" --version 2>/dev/null | grep -m1 '^FileZilla'
for part in $parts; do
    case $part in
        trust) part_trust ;;
        login) part_login ;;
        file-*) part_file "${part#file-}" ;;
        folder-*) part_folder "${part#folder-}" ;;
        large-*) part_large "${part#large-}" ;;
        manage-*) part_manage "${part#manage-}" ;;
        resume-*) part_resume "${part#resume-}" ;;
        *) echo "unknown part $part" >&2; exit 64 ;;
    esac
done
[ $failures -eq 0 ] && echo "all checks passed" || echo "$failures checks FAILED"
exit $((failures > 0))
