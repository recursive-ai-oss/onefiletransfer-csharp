#!/usr/bin/env bash
# The Azure Blob and Google Cloud Storage SDKs against our clients: starts Azurite and fake-gcs-server in containers on
# loopback (tools/run-cloud-peer.sh, images pinned by digest), runs the check and removes the containers.
#
# Paths come from the environment:
#   CLOUD_SDK_DLL  tests/Interop/CloudSdk, built
#   WORK           a directory for the emulators' data and the log
# Needs dotnet and Docker. Ports 14100 and 14101 on loopback, or set BASE_PORT.
set -euo pipefail
: "${CLOUD_SDK_DLL:?}" "${WORK:?}"
tools=$(cd "$(dirname "$0")/../../../tools" && pwd -P)
mkdir -p "$WORK/azurite" "$WORK/fake-gcs"
azurite_port=${BASE_PORT:-14100}
gcs_port=$((azurite_port + 1))
azurite=oft-azurite-$$
fake_gcs=oft-fake-gcs-$$
stop() { docker rm -f "$azurite" "$fake_gcs" >/dev/null 2>&1 || true; }
trap stop EXIT

"$tools/run-cloud-peer.sh" azurite "$azurite" "$WORK/azurite" "$azurite_port" 1g
"$tools/run-cloud-peer.sh" fake-gcs "$fake_gcs" "$WORK/fake-gcs" "$gcs_port" 1g
for port in $azurite_port $gcs_port; do
    for _ in $(seq 100); do
        [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/")" != 000 ] && break
        sleep 0.2
    done
done

# The emulators' versions as they give them.
docker exec "$azurite" azurite --version 2>/dev/null | sed 's/^/Azurite /' || true
docker exec "$fake_gcs" /bin/fake-gcs-server -version 2>/dev/null || true

# The development account's key is the one Azurite publishes; the library holds it for UseDevelopmentStorage=true.
key=$(sed -n 's/.*DevelopmentKey = "\([^"]*\)".*/\1/p' "$tools/../src/OneFileTransfer/Storage/Azure/AzureBlobClient.cs")
AZURITE_ENDPOINT="http://127.0.0.1:$azurite_port" FAKE_GCS_ENDPOINT="http://127.0.0.1:$gcs_port" AZURITE_ACCOUNT_KEY="$key" \
    dotnet "$CLOUD_SDK_DLL" 2>&1 | tee "$WORK/cloud-sdk.log"
