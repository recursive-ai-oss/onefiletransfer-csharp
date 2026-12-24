#!/usr/bin/env bash
# Fetches and runs one test server for the Azure Blob or Google Cloud Storage target, in a container published on the loopback
# interface only, with throwaway test credentials. Images are pinned by digest. Needs Docker.
#   azurite        Azurite 3.38.0 (MIT), mcr.microsoft.com/azure-storage/azurite, with its documented development account
#   azurite-oauth  the same over https, accepting Microsoft Entra style tokens; needs openssl for a throwaway certificate
#   fake-gcs       fake-gcs-server 1.56.1 (BSD-2-Clause), fsouza/fake-gcs-server, keeping objects in memory
#   fake-gcs-files the same keeping objects as files, for large ones; it cannot keep names that end in a slash
# Usage: tools/run-cloud-peer.sh azurite|azurite-oauth|fake-gcs|fake-gcs-files <container name> <data directory> <port> [memory limit]
# Stop it with: docker rm -f <container name>
set -euo pipefail

[ $# -ge 4 ] || { echo "usage: $0 azurite|azurite-oauth|fake-gcs|fake-gcs-files <container name> <data directory> <port> [memory limit]" >&2; exit 64; }
peer=$1
name=$2
mkdir -p "$3"
data=$(cd "$3" && pwd)
port=$4
azurite=mcr.microsoft.com/azure-storage/azurite@sha256:c26024d62bf4a5b88a40968afd217234c00e1fc9a4790dc6105d1ca7979f6eec
fake_gcs=fsouza/fake-gcs-server@sha256:797ce226d62f947c009dc40246b30cfb456b8473d8241407f9d6f2c04e4d69ef

run() {
    local memory=$1 inside=$2 image=$3
    shift 3
    docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image"
    docker run --detach --rm --name "$name" --cpus 2 --memory "$memory" --memory-swap "$memory" --user "$(id -u):$(id -g)" \
        --publish "127.0.0.1:$port:$inside" --volume "$data:/data" "$image" "$@" >/dev/null
}

blob=(azurite-blob --blobHost 0.0.0.0 --blobPort 10000 --location /data --disableProductStyleUrl --disableTelemetry --silent)

case $peer in
    azurite)
        run "${5:-2g}" 10000 "$azurite" "${blob[@]}"
        ;;
    azurite-oauth)
        openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 \
            -keyout "$data/test-key.pem" -out "$data/test-cert.pem" 2>/dev/null
        run "${5:-1g}" 10000 "$azurite" "${blob[@]}" --oauth basic --cert /data/test-cert.pem --key /data/test-key.pem
        ;;
    fake-gcs | fake-gcs-files)
        backend=(-backend memory)
        [ "$peer" = fake-gcs ] || backend=(-backend filesystem -filesystem-root /data)
        run "${5:-2g}" 4443 "$fake_gcs" -scheme http -host 0.0.0.0 -port 4443 "${backend[@]}" \
            -public-host "127.0.0.1:$port" -external-url "http://127.0.0.1:$port"
        ;;
    *)
        echo "unknown peer: $peer" >&2
        exit 64
        ;;
esac
