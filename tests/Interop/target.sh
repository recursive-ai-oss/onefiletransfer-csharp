#!/usr/bin/env bash
# The storage target a check runs on. See README.md.
#
# Run a command with a stand-in for a target, which is started for it and removed afterwards:
#   target.sh run <local|minio|seaweedfs|azure|gcs> <work directory> -- <command> [arguments]
# The command finds OFT_TARGET, OFT_TARGET_ENDPOINT and OFT_TARGET_BUCKET in its environment. minio and seaweedfs need
# OFT_S3_PEERS, the directory tools/fetch-s3-peers.sh filled; azure and gcs need Docker (tools/run-cloud-peer.sh).
# Exit status 77: the stand-in cannot run on this machine, and the reason is printed.
#
# Or source it from a check script, for the functions below, which look at and change what a user has on the target. Their
# first argument is the directory that holds the users' directories when the target is local disk. For another target they
# need STORE_DLL, tests/Interop/Store built.

oft_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

store() { dotnet "${STORE_DLL:?set it to tests/Interop/Store, built}" "$@"; }
oft_local() { [ "${OFT_TARGET:-local}" = local ]; }

# served <root> <user> <path>: the path of a file or directory that has what the user's path holds now; nothing is there
# when the path holds nothing. For local disk it is the file itself, otherwise a copy made now: write with store_put.
served() {
    if oft_local; then
        echo "$1/$2/$3"
    else
        local copy=${OFT_COPIES:?}/$2/${3:-.root}
        # A copy that could not be made must not look like a file that is not there: the whole check ends.
        store get "$2" "$3" "$copy" >&2 || { echo "FAILED: could not read $2/$3 from the target" >&2; kill $$; }
        echo "$copy"
    fi
}
# store_put <root> <file or directory> <user> <path>
store_put() {
    if oft_local; then mkdir -p "$(dirname "$1/$3/$4")" && cp -rT "$2" "$1/$3/$4"; else store put "$2" "$3" "$4"; fi
}
# store_mkdir <root> <user> <path>
store_mkdir() {
    if oft_local; then mkdir -p "$1/$2/$3"; else store mkdir "$2" "$3"; fi
}
# store_rm <root> <user> <path>: a file, or a directory with its contents.
store_rm() {
    if oft_local; then rm -rf --one-file-system -- "${1:?}/${2:?}/${3:?}"; else store rm "$2" "$3"; fi
}
# store_ls <root> <user> [path]: everything below, one name a line in byte order, directories ending in "/".
store_ls() {
    if oft_local; then
        [ ! -d "$1/$2/${3:-}" ] || find "$1/$2/${3:-}" -mindepth 1 \( -type d -printf '%P/\n' -o -printf '%P\n' \) | LC_ALL=C sort
    else
        store ls "$2" "${3:-}"
    fi
}
# store_clear <root> <user>: leaves the user with an empty root.
store_clear() {
    if oft_local; then
        mkdir -p "$1/$2" && find "${1:?}/${2:?}" -xdev -mindepth 1 -delete
    else
        store rm "$2" ""
    fi
}

# For a check that runs in a network namespace of its own: oft_bridge_out <work> before entering it, oft_bridge_in <work>
# inside, make the stand-in's address mean the same in both.
oft_bridge_out() {
    oft_local && return 0
    rm -f "$1/target.sock"
    python3 "$oft_here/unix_relay.py" out "$1/target.sock" "${OFT_TARGET_ENDPOINT##*:}" >"$1/bridge.log" 2>&1 &
    oft_bridge_pid=$!
}
oft_bridge_in() {
    oft_local && return 0
    python3 "$oft_here/unix_relay.py" in "${OFT_TARGET_ENDPOINT##*:}" "$1/target.sock" >"$1/bridge-inside.log" 2>&1 &
}

if ! oft_local && [ -z "${OFT_COPIES:-}" ]; then
    export OFT_COPIES=${TMPDIR:-/tmp}/oft-copies-$$
fi

[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

set -euo pipefail
usage() { echo "usage: $0 run <local|minio|seaweedfs|azure|gcs> <work directory> -- <command> [arguments]" >&2; exit 64; }
[ $# -ge 5 ] && [ "$1" = run ] && [ "$4" = -- ] || usage
target=$2
mkdir -p "$3"
work=$(cd "$3" && pwd -P)
shift 4
skip() { echo "SKIP: $*"; exit 77; }

export OFT_TARGET=$target OFT_COPIES=$work/copies
if [ "$target" = local ]; then
    unset OFT_TARGET_ENDPOINT OFT_TARGET_BUCKET
    exec "$@"
fi

tools=$(cd "$oft_here/../../tools" && pwd -P)
bucket=oft-interop
# <count> free ports in a row on the loopback interface; the first is printed.
free_ports() {
    python3 -c '
import random, socket, sys
while True:
    first = random.randrange(20000, 30000)
    held = []
    try:
        for port in range(first, first + int(sys.argv[1])):
            held.append(socket.socket())
            held[-1].bind(("127.0.0.1", port))
        print(first)
        break
    except OSError:
        pass' "$1"
}
server= container=
stop() {
    [ -z "$server" ] || { kill "$server" 2>/dev/null && wait "$server" 2>/dev/null; } || true
    [ -z "$container" ] || docker rm -f "$container" >/dev/null 2>&1 || true
}
trap stop EXIT
trap 'exit 130' INT TERM
answering() {
    for _ in $(seq 150); do
        [ "$(curl -q -s -o /dev/null -w '%{http_code}' "$1")" != 000 ] && return
        sleep 0.2
    done
    echo "the $target stand-in did not start; see $work/stand-in.log" >&2
    exit 1
}
rm -rf --one-file-system -- "$work/data" "$work/copies"
mkdir -p "$work/data"

case $target in
    minio | seaweedfs)
        program=minio/bin/minio
        [ "$target" = minio ] || program=seaweedfs/bin/weed
        [ -n "${OFT_S3_PEERS:-}" ] && [ -x "$OFT_S3_PEERS/$program" ] \
            || skip "no $target: set OFT_S3_PEERS to what tools/fetch-s3-peers.sh filled"
        port=$(free_ports 4)
        "$tools/run-s3-peer.sh" "$target" "$OFT_S3_PEERS" "$work/data" "$port" >"$work/stand-in.log" 2>&1 &
        server=$!
        answering "http://127.0.0.1:$port/"
        # Both listen before they are ready.
        curl -q -sS -f -o /dev/null --retry 60 --retry-delay 1 --retry-all-errors --aws-sigv4 aws:amz:us-east-1:s3 \
            --user test-access-key:test-secret-key-not-a-real-one -X PUT "http://127.0.0.1:$port/$bucket" 2>>"$work/stand-in.log"
        ;;
    azure | gcs)
        command -v docker >/dev/null && docker info >/dev/null 2>&1 || skip "Docker is not usable"
        peer=azurite
        [ "$target" = azure ] || peer=fake-gcs
        port=$(free_ports 1)
        container=oft-interop-$target-$$
        "$tools/run-cloud-peer.sh" "$peer" "$container" "$work/data" "$port" 2g >"$work/stand-in.log" 2>&1 \
            || { cat "$work/stand-in.log" >&2; exit 1; }
        answering "http://127.0.0.1:$port/"
        if [ "$target" = gcs ]; then
            curl -q -sS -f -o /dev/null --retry 20 --retry-delay 1 --retry-all-errors -H 'Content-Type: application/json' \
                -d "{\"name\":\"$bucket\"}" "http://127.0.0.1:$port/storage/v1/b?project=interop"
        else
            # Signed with the key of the development account Azurite documents, which the library holds.
            key=$(sed -n 's/.*DevelopmentKey = "\([^"]*\)".*/\1/p' "$tools/../src/OneFileTransfer/Storage/Azure/AzureBlobClient.cs")
            KEY=$key PORT=$port CONTAINER=$bucket python3 -c '
import base64, email.utils, hashlib, hmac, os, urllib.request
account, name, version = "devstoreaccount1", os.environ["CONTAINER"], "2021-12-02"
date = email.utils.formatdate(usegmt=True)
text = "PUT" + "\n" * 12 + f"x-ms-date:{date}\nx-ms-version:{version}\n/{account}/{account}/{name}\nrestype:container"
signature = base64.b64encode(hmac.new(base64.b64decode(os.environ["KEY"]), text.encode(), hashlib.sha256).digest()).decode()
urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:" + os.environ["PORT"] + f"/{account}/{name}?restype=container", method="PUT", data=b"",
    headers={"x-ms-date": date, "x-ms-version": version, "Content-Type": "", "Authorization": f"SharedKey {account}:{signature}"}))'
        fi
        ;;
    *)
        usage
        ;;
esac

export OFT_TARGET_ENDPOINT=http://127.0.0.1:$port OFT_TARGET_BUCKET=$bucket
status=0
"$@" || status=$?
exit $status
