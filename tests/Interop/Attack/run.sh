#!/usr/bin/env bash
# Runs the attacks, starting the storage servers the chosen targets need. See README.md.
# Usage: tests/Interop/Attack/run.sh escape|flood [options of the program]
#   WORK    a directory for everything the run writes (required)
#   PEERS   for the s3 target: the directory tools/fetch-s3-peers.sh filled
#   PORT    the first of three ports for the storage servers, 14610 by default
#   DLL     the built program; built here when not set
set -euo pipefail

[ $# -ge 1 ] && { [ "$1" = escape ] || [ "$1" = flood ]; } || { echo "usage: $0 escape|flood [options]" >&2; exit 64; }
: "${WORK:?set WORK to a directory for the run}"
here=$(cd "$(dirname "$0")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
mode=$1
shift

mkdir -p "$WORK"
WORK=$(cd "$WORK" && pwd -P)
if [ -z "${DLL:-}" ]; then
    IncludeSftp=${IncludeSftp:-true} dotnet build "$here" -c Release --artifacts-path "$WORK/build" >"$WORK/build.log" 2>&1 ||
        { grep -E 'error' "$WORK/build.log" | sort -u | head -20 >&2; exit 1; }
    DLL=$(find "$WORK/build/bin" -name '*.Interop.Attack.dll' | head -1)
fi

# No proxy, and nothing of the caller's cloud settings, comes near the run.
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
for name in $(compgen -e); do [[ $name == AWS_* || $name == AZURE_* || $name == GOOGLE_* ]] && unset "$name"; done

targets=local,memory
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    [ "${args[i]}" = --targets ] && targets=${args[i + 1]}
done

port=${PORT:-14610}
s3_pid=
containers=()
stop() {
    [ -z "$s3_pid" ] || kill "$s3_pid" 2>/dev/null || true
    for c in "${containers[@]:-}"; do [ -z "$c" ] || docker rm -f "$c" >/dev/null 2>&1 || true; done
    wait 2>/dev/null || true
}
trap stop EXIT

wait_for() {
    for _ in $(seq 150); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' "$1")" != 000 ] && return
        sleep 0.2
    done
    echo "no answer from $1" >&2
    exit 1
}

extra=()
if [ "$mode" = escape ]; then
    case ",$targets," in *,s3,*)
        "$root/tools/run-s3-peer.sh" minio "${PEERS:?set PEERS for the s3 target}" "$WORK/minio" "$port" >"$WORK/minio.log" 2>&1 &
        s3_pid=$!
        wait_for "http://127.0.0.1:$port/minio/health/live"
        sleep 1
        extra+=(--s3 "http://127.0.0.1:$port")
        ;;
    esac
    case ",$targets," in *,azure,*)
        containers+=("attack-azurite-$$")
        "$root/tools/run-cloud-peer.sh" azurite "attack-azurite-$$" "$WORK/azurite" $((port + 1))
        wait_for "http://127.0.0.1:$((port + 1))/"
        extra+=(--azure "http://127.0.0.1:$((port + 1))")
        ;;
    esac
    case ",$targets," in *,gcs,*)
        containers+=("attack-gcs-$$")
        "$root/tools/run-cloud-peer.sh" fake-gcs "attack-gcs-$$" "$WORK/gcs" $((port + 2))
        wait_for "http://127.0.0.1:$((port + 2))/storage/v1/b"
        extra+=(--gcs "http://127.0.0.1:$((port + 2))")
        ;;
    esac
fi

status=0
dotnet "$DLL" "$mode" --work "$WORK/run" "${extra[@]}" "$@" || status=$?
exit $status
