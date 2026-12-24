#!/usr/bin/env bash
# Cyberduck's command line tool, duck, as a client of S3Server over HTTP on loopback, onto local disk or the storage target
# that OFT_TARGET names (start a stand-in with ../target.sh, and set STORE_DLL to ../Store, built). Every transfer is
# compared with the bytes the server holds.
#
# Paths come from the environment:
#   DUCK_ROOT  what tools/fetch-duck.sh printed
#   S3_DLL     tests/Interop/S3, built
#   WORK       a directory for this run; what an earlier run left there is deleted
# Needs dotnet, python3 and bwrap. duck (GPL) is only ever run.
#
# Everything runs in a network and process namespace of its own, with the account's home replaced by a directory under $WORK:
# the Java runtime duck brings takes the home from the account, not from HOME.
set -euo pipefail
: "${DUCK_ROOT:?}" "${S3_DLL:?}" "${WORK:?}"
here=$(cd "$(dirname "$0")" && pwd -P)
. "$here/../target.sh"

if [ -z "${DUCK_INSIDE:-}" ]; then
    command -v bwrap >/dev/null || { echo "bwrap is needed to keep duck away from your home directory" >&2; exit 1; }
    umask 077
    mkdir -p "$WORK"
    WORK=$(cd "$WORK" && pwd -P)
    if P="$WORK/" awk 'index($5, ENVIRON["P"]) == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo; then
        echo "something is mounted under $WORK: nothing was deleted" >&2
        exit 1
    fi
    find "$WORK" -mindepth 1 -maxdepth 1 -exec rm -rf --one-file-system -- {} +
    mkdir -p "$WORK/home" "$WORK/xdg" "$WORK/local"
    account_home=$(getent passwd "$(id -u)" | cut -d: -f6)
    dotnet_root=$(dirname "$(readlink -f "$(command -v dotnet)")")
    repo=$(realpath "$here/../../..")
    oft_bridge_out "$WORK"
    status=0
    # Whatever of this run lies below the home directory is mounted again, read-only, over the directory that replaces it.
    keep=()
    for dir in "$(realpath "$DUCK_ROOT")" "$(dirname "$(realpath "$S3_DLL")")" ${STORE_DLL:+"$(dirname "$(realpath "$STORE_DLL")")"}; do
        keep+=(--ro-bind "$dir" "$dir")
    done
    env -i ${OFT_TARGET:+OFT_TARGET="$OFT_TARGET" OFT_TARGET_ENDPOINT="${OFT_TARGET_ENDPOINT:-}" OFT_TARGET_BUCKET="${OFT_TARGET_BUCKET:-}" STORE_DLL="${STORE_DLL:-}" OFT_COPIES="$WORK/copies"} PATH="$dotnet_root:/usr/bin:/bin" HOME="$account_home" LANG=C.UTF-8 XDG_RUNTIME_DIR="$WORK/xdg" DUCK_INSIDE=1 \
        DUCK_ROOT="$(realpath "$DUCK_ROOT")" S3_DLL="$(realpath "$S3_DLL")" WORK="$WORK" \
        DOTNET_ROOT="$dotnet_root" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
        bwrap --die-with-parent --unshare-net --unshare-pid --dev-bind / / --proc /proc --tmpfs /tmp \
        --bind "$WORK/home" "$account_home" --ro-bind "$dotnet_root" "$dotnet_root" \
        --ro-bind "$repo" "$repo" "${keep[@]}" --bind "$WORK" "$WORK" "$here/duck.sh" || status=$?
    [ -z "${oft_bridge_pid:-}" ] || kill "$oft_bridge_pid" 2>/dev/null
    exit $status
fi

oft_bridge_in "$WORK"
cd "$WORK"
server_pid= relay_pid=
stop() { kill $server_pid $relay_pid 2>/dev/null || true; }
trap stop EXIT

"$DOTNET_ROOT/dotnet" "$S3_DLL" --serve --work "$WORK/server" > server.log 2>&1 &
server_pid=$!
for _ in $(seq 300); do
    grep -q '^s3cmd: ' server.log && break
    sleep 0.2
done
endpoint=$(sed -n 's/^endpoint //p' server.log)
port=${endpoint##*:}
read -r _ key secret < <(grep '^aws: ' server.log)

# The plain-HTTP connection profile, in the published profile format.
cat > http.cyberduckprofile <<'PROFILE'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Protocol</key><string>s3</string>
  <key>Vendor</key><string>s3-http</string>
  <key>Scheme</key><string>http</string>
  <key>Description</key><string>S3 (HTTP)</string>
  <key>Default Port</key><string>80</string>
  <key>Hostname Configurable</key><true/>
  <key>Port Configurable</key><true/>
  <key>Username Configurable</key><true/>
</dict></plist>
PROFILE

duck_bin="$DUCK_ROOT/opt/duck/bin/duck"
url="s3-http://127.0.0.1:$port"
bucket=duck-bucket
# duck_as <secret> <arguments...>. Path-style requests, and multipart from 10 MiB in parts of 8 MiB.
# The launcher in duck's package sometimes dies with a segmentation fault before it has started anything, whatever it is
# asked to do; a run that exits 139 without a line of output is made again.
duck_as() {
    local with=$1 attempt status out
    shift
    out=$(mktemp)
    for attempt in $(seq 20); do
        status=0
        env s3.bucket.virtualhost.disable=true s3.upload.multipart.threshold=10485760 s3.upload.multipart.size=8388608 \
            timeout 180 "$duck_bin" --nokeychain --assumeyes --verbose --profile "$WORK/http.cyberduckprofile" \
            --username "$key" --password "$with" "$@" < /dev/null > "$out" 2>&1 || status=$?
        [ $status = 139 ] && [ ! -s "$out" ] || break
        echo crash >> "$WORK/launcher-crashes"
    done
    cat "$out"
    rm "$out"
    return $status
}
d() { duck_as "$secret" "$@"; }

failures=0
check() { # <what> <command...>
    local what=$1
    shift
    if "$@"; then echo "ok   $what"; else echo "FAIL $what"; failures=$((failures + 1)); fi
}
# disk <key>: a file with what the server holds for an object; seed <file> <key> puts an object there behind its back.
disk() { served "$WORK/server/storage" aws "$bucket/$1"; }
seed() { store_put "$WORK/server/storage" "$1" aws "$bucket/$2"; }
same() { cmp -s "$1" "$2"; }
logged() { grep -q -- "$2" "$1"; }
random() { head -c "$2" /dev/urandom > "$1"; }

for _ in $(seq 20); do
    version=$("$duck_bin" --version 2>/dev/null | head -n 1) && [ -n "$version" ] && break
done 2>/dev/null
echo "$version"
echo "path-style, SigV4 header authentication, HTTP, ${OFT_TARGET:-local} target"

# duck's command line does not make buckets: asked to, it first reads the bucket's location and gives up when there is no such
# bucket. So the bucket is made on the server's disk.
store_mkdir "$WORK/server/storage" aws "$bucket"

mkdir -p "local/names/sub dir"
names=(plain.txt "sub dir/ünï cødé ☃.txt" 'a b+c%20d.txt' 'r&s=t$u@v!w~x'\''y(z),;.txt')
for name in "${names[@]}"; do random "local/names/$name" 3000; done
: > local/names/empty
d --upload "$url/$bucket/names/" "$WORK/local/names/" --existing overwrite > upload.log 2>&1 || true
# duck may or may not repeat the folder's own name below the target.
uploaded=$(disk names)
[ -d "$uploaded/names" ] && remote=names/names || remote=names
check "upload a folder with awkward names" diff -r "$WORK/local/names" "$(disk $remote)"

mkdir down
d --download "$url/$bucket/$remote/" "$WORK/down/" --existing overwrite > download.log 2>&1 || true
got=down
[ -d down/names ] && got=down/names
check "download the folder" diff -r local/names "$got"

# More keys than one page of a listing holds, written straight to the server's disk.
mkdir many
for i in $(seq -w 0 1099); do echo "number $i" > "many/file-$i.txt"; done
seed many many
d --list "$url/$bucket/many/" > list.log 2>&1 || true
check "list 1100 keys over several pages" test "$(grep -o 'file-[0-9]*\.txt' list.log | sort -u | wc -l)" = 1100
check "the listing took a second request from a marker" logged list.log '&marker='

d --copy "$url/$bucket/$remote/plain.txt" "$url/$bucket/copied.txt" > copy.log 2>&1 || true
check "copy" same local/names/plain.txt "$(disk copied.txt)"
d --move "$url/$bucket/copied.txt" "$url/$bucket/moved.txt" > move.log 2>&1 || true
check "move" sh -c '[ ! -e "$1" ] && cmp -s "$2" "$3"' - "$(disk copied.txt)" local/names/plain.txt "$(disk moved.txt)"
d --delete "$url/$bucket/moved.txt" > delete.log 2>&1 || true
check "delete" test ! -e "$(disk moved.txt)"

random local/large.bin $((40 << 20))
d --upload "$url/$bucket/large.bin" "$WORK/local/large.bin" --existing overwrite > multipart.log 2>&1 || true
check "multipart upload of 40 MiB" same local/large.bin "$(disk large.bin)"
check "it went in parts" logged multipart.log 'partNumber='
d --download "$url/$bucket/large.bin" "$WORK/down/large.bin" --existing overwrite > large-down.log 2>&1 || true
check "download 40 MiB" same local/large.bin down/large.bin
head -c $((13 << 20)) local/large.bin > down/resumed.bin
seed "$(disk large.bin)" resumed.bin
d --download "$url/$bucket/resumed.bin" "$WORK/down/resumed.bin" --existing resume > resume.log 2>&1 || true
check "resume a download from 13 MiB" same local/large.bin down/resumed.bin
check "the resume asked for a range" logged resume.log 'Range: bytes='

# break_off <key>: a multipart upload of the 40 MiB file whose connections are all lost after 14 MiB. duck may exit 0 after
# such a failure, so what it prints is read.
break_off() {
    python3 "$here/relay.py" $((port + 1)) "$port" cut $((14 << 20)) > "cut-$1.log" 2>&1 &
    relay_pid=$!
    sleep 1
    status=0
    d --upload "s3-http://127.0.0.1:$((port + 1))/$bucket/$1" "$WORK/local/large.bin" --existing overwrite > "broken-$1.log" 2>&1 || status=$?
    sleep 1
    kill $relay_pid 2>/dev/null || true
    wait $relay_pid 2>/dev/null || true
    relay_pid=
    check "$1: multipart upload broken off midway (duck exit $status)" sh -c \
        'grep -q "^cut after" "cut-$1.log" && grep -q "partNumber=" "broken-$1.log" && grep -q "Transfer incomplete" "broken-$1.log"' - "$1"
}

# A multipart upload over a longer object, with the connection lost midway.
random local/old.bin $((48 << 20))
seed local/old.bin keep.bin
break_off keep.bin
check "the old, longer object is whole" same local/old.bin "$(disk keep.bin)"
d --download "$url/$bucket/keep.bin" "$WORK/down/keep.bin" --existing overwrite > keep.log 2>&1 || true
check "and is what a client reads" same local/old.bin down/keep.bin

# Asked to resume over the longer object, duck may send nothing. Whatever it does, the object is to be one of the two, whole.
d --upload "$url/$bucket/keep.bin" "$WORK/local/large.bin" --existing resume > again-keep.log 2>&1 || true
if same local/old.bin "$(disk keep.bin)"; then
    check "after asking to resume it: still the old object, whole" true
else
    check "after asking to resume it: the new file, whole" same local/large.bin "$(disk keep.bin)"
fi

# keep.bin's upload is still pending. An upload of another key next to it has to arrive: duck reads the list of pending
# uploads first, and has been seen to send nothing and exit 0 when an entry of that list gives no time of initiation.
d --upload "$url/$bucket/beside.txt" "$WORK/local/names/plain.txt" --existing overwrite > beside.log 2>&1 || true
check "upload beside another key's pending upload" same local/names/plain.txt "$(disk beside.txt)"

# Where nothing was there before, duck takes the broken upload up again and the parts kept have to end up as the file.
# A bucket of its own, with no other upload pending in it.
bucket=duck-resume
store_mkdir "$WORK/server/storage" aws "$bucket"
break_off fresh.bin
check "no object before the upload is complete" test ! -e "$(disk fresh.bin)"
d --upload "$url/$bucket/fresh.bin" "$WORK/local/large.bin" --existing resume > again-fresh.log 2>&1 || true
check "resumed upload gives the file, byte for byte" same local/large.bin "$(disk fresh.bin)"
check "it asked which parts were there" logged again-fresh.log "> GET /$bucket/fresh.bin?.*uploadId="
bucket=duck-bucket

seed local/old.bin keep.bin
if duck_as 0000000000000000000000000000000000000000 --upload "$url/$bucket/keep.bin" "$WORK/local/names/plain.txt" --existing overwrite > wrong-key.log 2>&1; then refused=0; else refused=$?; fi
check "wrong secret key refused (exit $refused)" sh -c '[ "$1" != 0 ] && grep -q "403 Forbidden" wrong-key.log' - "$refused"
check "the object is unchanged" same local/old.bin "$(disk keep.bin)"

python3 "$here/relay.py" $((port + 2)) "$port" alter /keep.bin /keeq.bin > alter.log 2>&1 &
relay_pid=$!
sleep 1
if d --upload "s3-http://127.0.0.1:$((port + 2))/$bucket/keep.bin" "$WORK/local/names/plain.txt" --existing overwrite > altered.log 2>&1; then refused=0; else refused=$?; fi
kill $relay_pid 2>/dev/null || true
relay_pid=
check "request changed on the way refused (exit $refused)" sh -c '[ "$1" != 0 ] && grep -q "^altered:" alter.log && grep -q "403 Forbidden" altered.log' - "$refused"
check "neither key was written" sh -c 'cmp -s "$1" "$2" && [ ! -e "$3" ]' - local/old.bin "$(disk keep.bin)" "$(disk keeq.bin)"

echo "launcher crashes before starting, each run again: $(cat launcher-crashes 2>/dev/null | wc -l)"
if [ $failures = 0 ]; then echo "all passed"; else echo "$failures failed"; exit 1; fi
