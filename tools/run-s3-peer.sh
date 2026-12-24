#!/usr/bin/env bash
# Runs one test S3 server on the loopback interface, in the foreground, with throwaway test keys.
# Usage: tools/run-s3-peer.sh minio|seaweedfs <peers directory> <data directory> <port>
# MinIO also answers virtual-host requests for bucket.localhost. SeaweedFS takes <port> to <port>+3, and each of them plus 10000.
set -euo pipefail

[ $# -eq 4 ] || { echo "usage: $0 minio|seaweedfs <peers directory> <data directory> <port>" >&2; exit 64; }
peer=$1
peers=$(cd "$2" && pwd)
mkdir -p "$3"
data=$(cd "$3" && pwd)
port=$4
access=test-access-key
secret=test-secret-key-not-a-real-one

mkdir -p "$data/tmp" "$data/files" "$data/config"
export TMPDIR="$data/tmp" HOME="$data/config"

case $peer in
    minio)
        export MINIO_ROOT_USER=$access MINIO_ROOT_PASSWORD=$secret MINIO_SITE_REGION=us-east-1 MINIO_DOMAIN=localhost
        export MINIO_BROWSER=off MINIO_UPDATE=off
        exec "$peers/minio/bin/minio" server --quiet --address "127.0.0.1:$port" --certs-dir "$data/config/certs" "$data/files"
        ;;
    seaweedfs)
        # Each of the four also listens for gRPC 10000 above, and a port already taken stops it some way into starting.
        [ "$port" -le 55532 ] || { echo "SeaweedFS needs a port of 55532 or less" >&2; exit 64; }
        for taken in $(seq "$port" $((port + 3))) $(seq $((port + 10000)) $((port + 10003))); do
            ! (exec 3<>"/dev/tcp/127.0.0.1/$taken") 2>/dev/null || { echo "port $taken is in use" >&2; exit 1; }
        done
        cat >"$data/config/s3.json" <<EOF
{"identities":[{"name":"test","credentials":[{"accessKey":"$access","secretKey":"$secret"}],"actions":["Admin","Read","Write","List","Tagging"]}]}
EOF
        exec "$peers/seaweedfs/bin/weed" server -dir="$data/files" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
            -master.port=$((port + 1)) -volume.port=$((port + 2)) -filer.port=$((port + 3)) -volume.max=2000 \
            -master.volumeSizeLimitMB=128 \
            -s3 -s3.port="$port" -s3.config="$data/config/s3.json" -s3.region=us-east-1 -s3.localSocket="$data/s3.sock" \
            -s3.port.iceberg=0 -s3.port.lance=0 -s3.autoCreateBucket=false -s3.iam=false
        ;;
    *)
        echo "unknown peer: $peer" >&2
        exit 64
        ;;
esac
