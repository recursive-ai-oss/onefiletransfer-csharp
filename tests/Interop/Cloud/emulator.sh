#!/usr/bin/env bash
# Runs one service's script against its emulator on loopback, with a stand-in for the management APIs: a whole run, a run
# interrupted with Ctrl+C, and a run that is killed and then cleaned up. One emulator at a time.
# Usage: emulator.sh aws|r2|azure|gcs
#   OFT_GATE_DLL   tests/Interop/Cloud, built
#   OFT_GATE_CAP   optional, a lower transfer cap, to see a run stop at it and delete everything
#   WORK           a directory for the emulator's data and the logs
#   PEERS          for aws and r2: the directory tools/fetch-s3-peers.sh filled (MinIO)
# azure and gcs need Docker (tools/run-cloud-peer.sh); azure also openssl. Ports BASE_PORT (14500) and BASE_PORT+1.
set -euo pipefail
umask 077
: "${OFT_GATE_DLL:?}" "${WORK:?}"
service=$1
here=$(cd "$(dirname "$0")" && pwd -P)
tools=$(cd "$here/../../../tools" && pwd -P)
port=${BASE_PORT:-14500}
admin_port=$((port + 1))
rm -rf "$WORK/$service"
mkdir -p "$WORK/$service/data"
log=$WORK/$service
container=oft-gate-emulator-$$
emulator_pid= admin_pid=
stop() {
    [ -z "$admin_pid" ] || kill "$admin_pid" 2>/dev/null || true
    [ -z "$emulator_pid" ] || kill "$emulator_pid" 2>/dev/null || true
    case $service in azure | gcs) docker rm -f "$container" >/dev/null 2>&1 || true ;; esac
    wait 2>/dev/null || true
}
trap stop EXIT

for name in $(compgen -e); do [[ $name == OFT_GATE_* && $name != OFT_GATE_DLL && $name != OFT_GATE_CAP ]] && unset "$name"; done
export OFT_GATE_WORK=$log OFT_GATE_EMULATOR=http://127.0.0.1:$port OFT_GATE_FAKE_ADMIN=http://127.0.0.1:$admin_port
export EMULATOR_ACCESS_KEY=oft-test-access-key EMULATOR_SECRET_KEY=oft-test-secret-key-not-a-real-one
case $service in
    aws | r2)
        : "${PEERS:?}"
        if [ "$service" = r2 ]; then
            export EMULATOR_TOKEN_VALUE=emulated-token-value
            EMULATOR_SECRET_KEY=$(printf %s "$EMULATOR_TOKEN_VALUE" | sha256sum | cut -d' ' -f1)
            region=()
        else
            region=(MINIO_SITE_REGION=us-east-1)
        fi
        (
            export MINIO_ROOT_USER=$EMULATOR_ACCESS_KEY MINIO_ROOT_PASSWORD=$EMULATOR_SECRET_KEY MINIO_BROWSER=off MINIO_UPDATE=off
            export HOME=$log/data "${region[@]}"
            exec "$PEERS/minio/bin/minio" server --quiet --address "127.0.0.1:$port" --certs-dir "$log/data/certs" "$log/data/files"
        ) >"$log/emulator.log" 2>&1 &
        emulator_pid=$!
        # The administrator's requests to the S3 endpoint itself are verified by MinIO, so they use its key.
        export OFT_GATE_AWS_ACCESS_KEY_ID=$EMULATOR_ACCESS_KEY OFT_GATE_AWS_SECRET_ACCESS_KEY=$EMULATOR_SECRET_KEY
        export OFT_GATE_R2_ACCOUNT_ID=emulatoraccount OFT_GATE_R2_API_TOKEN=emulator-admin-token
        ;;
    azure)
        "$tools/run-cloud-peer.sh" azurite-oauth "$container" "$log/data" "$port" 1g
        export OFT_GATE_EMULATOR=https://127.0.0.1:$port OFT_GATE_EMULATOR_CERTIFICATE=$log/data/test-cert.pem
        # Azurite's documented development account key.
        export EMULATOR_SECRET_KEY='Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=='
        export OFT_GATE_AZURE_TENANT_ID=emulator-tenant OFT_GATE_AZURE_CLIENT_ID=emulator-admin
        export OFT_GATE_AZURE_CLIENT_SECRET=emulator-admin-secret OFT_GATE_AZURE_SUBSCRIPTION_ID=emulator-subscription
        export OFT_GATE_AZURE_RESOURCE_GROUP=emulator-group
        ;;
    gcs)
        "$tools/run-cloud-peer.sh" fake-gcs "$container" "$log/data" "$port" 1g
        openssl genrsa -out "$log/admin-key.pem" 2048 2>/dev/null
        { printf '{"type":"service_account","project_id":"emulator","client_email":"admin@emulator.iam.gserviceaccount.com","private_key":"'
          awk '{printf "%s\\n", $0}' "$log/admin-key.pem"
          printf '"}'; } >"$log/admin-key.json"
        export OFT_GATE_GCS_KEY_FILE=$log/admin-key.json
        ;;
    *)
        echo "unknown service: $service" >&2
        exit 64
        ;;
esac

dotnet "$OFT_GATE_DLL" fake-admin "$admin_port" >"$log/admin.log" 2>&1 &
admin_pid=$!
for p in $port $admin_port; do
    for _ in $(seq 150); do
        [ "$(curl -sk -o /dev/null -w '%{http_code}' "${OFT_GATE_EMULATOR%:*}:$p/")" != 000 ] && break
        [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$p/")" != 000 ] && break
        sleep 0.2
    done
done

status=0
echo "== $service: whole run"
bash "$here/$service.sh" run 2>&1 | tee "$log/run.log" || status=1

# Starts a run that stops half way, with objects and an unfinished upload there, and sends it a signal.
half_way() {
    local out=$log/$1.log
    set -m
    bash "$here/gate.sh" "$service" run --hold >"$out" 2>&1 &
    local pid=$!
    set +m
    for _ in $(seq 600); do
        grep -qx holding "$out" && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
    grep -qx holding "$out" || { echo "the run did not get half way"; tail -20 "$out"; return 1; }
    kill "-$2" "$pid"
    wait "$pid" 2>/dev/null || true
}

echo "== $service: interrupted with Ctrl+C (SIGINT)"
half_way interrupted INT || status=1
sed -n '/^holding/,$p' "$log/interrupted.log"
echo "== $service: killed (SIGKILL), then cleanup"
half_way killed KILL || status=1
tail -2 "$log/killed.log"
bash "$here/$service.sh" cleanup 2>&1 | tee "$log/cleanup.log" || status=1
echo "== $service: cleanup again"
bash "$here/$service.sh" cleanup || status=1
echo "== $service: exit $status"
exit $status
