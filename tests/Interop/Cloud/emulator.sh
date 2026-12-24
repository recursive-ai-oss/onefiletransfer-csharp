#!/usr/bin/env bash
# Runs one service's script against its emulator on loopback. First with a bucket or container it is given, made here with
# the limited key as a person would for the real service: refuses one that is not empty; a whole run; runs interrupted with
# Ctrl+C; a killed run followed by cleanup. An object outside the run's prefix, and the bucket, must survive all of it.
# Then, where the emulator can make buckets, with none given: the run makes its own and must remove it after a whole run,
# failed checks, Ctrl+C, SIGTERM and a closed terminal, and leave it when it holds something else. One emulator at a time.
# Usage: emulator.sh aws|r2|azure|gcs
#   OFT_GATE_DLL       tests/Interop/Cloud, built
#   WORK               a directory for the emulator's data and the logs
#   PEERS              aws and r2: the directory tools/fetch-s3-peers.sh filled (MinIO). Needs curl 8 or newer.
#   OFT_GATE_CAP       optional, a lower transfer cap
#   EMULATOR_POLICY    aws: a session policy to use instead of the one in README.md
#   EMULATOR_SAS       azure: container permissions to use instead of README.md's rwdl
#   EMULATOR_RUN_ONLY  optional, stop after the first whole run
#   EMULATOR_ONLY      optional, given or own: only that half
#   EMULATOR_OWN_POLICY  aws: a session policy for the run that makes its own bucket
# azure and gcs need Docker (tools/run-cloud-peer.sh); azure also openssl and python3. Ports BASE_PORT (14500) and +1.
#   EMULATOR_OWN_SAS   azure: account permissions for the run that makes its own container, instead of rwdl
set -euo pipefail
umask 077
: "${OFT_GATE_DLL:?}" "${WORK:?}"
service=$1
here=$(cd "$(dirname "$0")" && pwd -P)
tools=$(cd "$here/../../../tools" && pwd -P)
port=${BASE_PORT:-14500}
endpoint=http://127.0.0.1:$port
bucket=oft-gate-target
rm -rf "$WORK/$service"
mkdir -p "$WORK/$service/data"
log=$WORK/$service
container=oft-gate-emulator-$$
emulator_pid=
stop() {
    [ -z "$emulator_pid" ] || kill "$emulator_pid" 2>/dev/null || true
    case $service in azure | gcs) docker rm -f "$container" >/dev/null 2>&1 || true ;; esac
    wait 2>/dev/null || true
}
trap stop EXIT

wait_for() {
    for _ in $(seq 150); do
        [ "$(curl -sk -o /dev/null -w '%{http_code}' "$1")" != 000 ] && return
        sleep 0.2
    done
    echo "the emulator did not start" >&2
    exit 1
}

for name in $(compgen -e); do [[ $name == OFT_GATE_* && $name != OFT_GATE_DLL && $name != OFT_GATE_CAP ]] && unset "$name"; done
export OFT_GATE_WORK=$log OFT_GATE_EMULATOR=$endpoint

# Each service defines: outside_put, outside_there (prints the HTTP status), outside_delete, and, where an unfinished
# upload can be listed, pending_put and pending_delete. They work on an object no run made.
pending_put= 
own=
case $service in
    aws | r2)
        : "${PEERS:?}"
        # Throwaway keys of the emulator. curl reads them from a file, not from its command line.
        root_id=oft-test-access-key root_secret=oft-test-secret-key-not-a-real-one
        printf 'user = "%s:%s"\n' "$root_id" "$root_secret" >"$log/root.curl"
        (
            export MINIO_ROOT_USER=$root_id MINIO_ROOT_PASSWORD=$root_secret
            [ "$service" = r2 ] || export MINIO_SITE_REGION=us-east-1
            export MINIO_BROWSER=off MINIO_UPDATE=off HOME=$log/data
            exec "$PEERS/minio/bin/minio" server --quiet --address "127.0.0.1:$port" --certs-dir "$log/data/certs" "$log/data/files"
        ) >"$log/emulator.log" 2>&1 &
        emulator_pid=$!
        wait_for "$endpoint/minio/health/live"
        sleep 1
        s3() { curl -sS --aws-sigv4 aws:amz:us-east-1:s3 -K "$log/root.curl" "$@"; }
        s3 -f -X PUT "$endpoint/$bucket"
        target=$bucket
        object() { echo "$endpoint/$target/someone-elses.txt"; }
        outside_put() { s3 -f -X PUT --data-binary 'not from a run' "$(object)"; }
        outside_there() { s3 -o /dev/null -w '%{http_code}' "$(object)"; }
        outside_delete() { s3 -f -X DELETE "$(object)"; }
        pending_put() { pending=$(s3 -f -X POST "$(object)?uploads=" | tr -d '\n' | sed 's/.*<UploadId>\([^<]*\).*/\1/'); }
        pending_delete() { s3 -f -X DELETE "$(object)?uploadId=$pending"; }
        target_status() { s3 -o /dev/null -w '%{http_code}' -I "$endpoint/$1"; }
        target_drop() { s3 -f -X DELETE "$endpoint/$1"; }
        # A bucket of someone else in the same account.
        other=someone-elses-bucket
        s3 -f -X PUT "$endpoint/$other"
        s3 -f -X PUT --data-binary 'someone else' "$endpoint/$other/theirs.txt"
        others_untouched() { s3 -f "$endpoint/$other/theirs.txt" | grep -qx 'someone else'; }
        if [ "$service" = aws ]; then
            # A key limited by a policy README.md gives, as an STS session policy.
            # readme_policy <heading of the README's section>
            readme_policy() { awk -v h="#### $1" 'index($0, h) == 1 { s = 1 } s && /^```$/ { if (b) exit; next } s && b { print } s && /^```json/ { b = 1 }' "$here/README.md"; }
            sts_key() {
                printf '%s' "$1" >"$log/policy.json"
                answer=$(curl -sS -f --aws-sigv4 aws:amz:us-east-1:sts -K "$log/root.curl" "$endpoint/" \
                    --data 'Action=AssumeRole&Version=2011-06-15&DurationSeconds=3600' --data-urlencode "Policy@$log/policy.json")
                element() { sed "s/.*<$1>\([^<]*\).*/\1/" <<<"${answer//$'\n'/}"; }
                export OFT_GATE_AWS_ACCESS_KEY_ID=$(element AccessKeyId)
                export OFT_GATE_AWS_SECRET_ACCESS_KEY=$(element SecretAccessKey) OFT_GATE_AWS_SESSION_TOKEN=$(element SessionToken)
            }
            # The missing bucket's name is added, for the optional check of it.
            policy=${EMULATOR_POLICY:-$(readme_policy 'With a bucket you give it')}
            policy=${policy//BUCKET/$bucket}
            policy=${policy//\"arn:aws:s3:::$bucket\"/\"arn:aws:s3:::$bucket\", \"arn:aws:s3:::oft-absent-bucket\"}
            sts_key "$policy"
            export OFT_GATE_AWS_BUCKET=$bucket OFT_GATE_AWS_ABSENT_BUCKET=oft-absent-bucket OFT_GATE_AWS_OTHER_REGION=eu-west-1
            own() {
                unset OFT_GATE_AWS_BUCKET
                sts_key "${EMULATOR_OWN_POLICY:-$(readme_policy 'With no bucket')}"
            }
        else
            export OFT_GATE_R2_ACCOUNT_ID=emulatoraccount OFT_GATE_R2_BUCKET=$bucket
            export OFT_GATE_R2_ACCESS_KEY_ID=$root_id OFT_GATE_R2_SECRET_ACCESS_KEY=$root_secret
            own() { unset OFT_GATE_R2_BUCKET; }
        fi
        own=own
        ;;
    azure)
        "$tools/run-cloud-peer.sh" azurite-oauth "$container" "$log/data" "$port" 1g
        endpoint=https://127.0.0.1:$port
        export OFT_GATE_EMULATOR=$endpoint OFT_GATE_EMULATOR_CERTIFICATE=$log/data/test-cert.pem
        wait_for "$endpoint/"
        # Makes the container and a signature for it, with Azurite's documented development account key.
        account_key='Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=='
        sas=$(ACCOUNT_KEY=$account_key ENDPOINT=$endpoint CA=$log/data/test-cert.pem CONTAINER=$bucket \
            PERMISSIONS=${EMULATOR_SAS:-rwdl} python3 - <<'PY'
import base64, datetime, email.utils, hashlib, hmac, os, ssl, urllib.parse, urllib.request
key = base64.b64decode(os.environ['ACCOUNT_KEY'])
name, account = os.environ['CONTAINER'], 'devstoreaccount1'
sign = lambda text: base64.b64encode(hmac.new(key, text.encode(), hashlib.sha256).digest()).decode()
date, version = email.utils.formatdate(usegmt=True), '2021-12-02'
toSign = 'PUT' + '\n' * 12 + f'x-ms-date:{date}\nx-ms-version:{version}\n/{account}/{account}/{name}\nrestype:container'
urllib.request.urlopen(urllib.request.Request(
    f"{os.environ['ENDPOINT']}/{account}/{name}?restype=container", method='PUT', data=b'',
    headers={'x-ms-date': date, 'x-ms-version': version, 'Content-Type': '', 'Authorization': f'SharedKey {account}:{sign(toSign)}'}),
    context=ssl.create_default_context(cafile=os.environ['CA']))
expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
permissions = os.environ['PERMISSIONS']
fields = [permissions, '', expiry, f'/blob/{account}/{name}', '', '', '', version, 'c'] + [''] * 7
print(urllib.parse.urlencode({'sv': version, 'se': expiry, 'sr': 'c', 'sp': permissions, 'sig': sign('\n'.join(fields))}))
PY
        )
        export OFT_GATE_AZURE_CONTAINER=$bucket OFT_GATE_AZURE_SAS=$sas
        # Signatures for the whole account: one for the run that makes its own container (EMULATOR_OWN_SAS to try fewer
        # permissions), one for the setting up and looking here.
        account_sas() {
            ACCOUNT_KEY=$account_key PERMISSIONS=$1 python3 - <<'PY'
import base64, datetime, hashlib, hmac, os, urllib.parse
key = base64.b64decode(os.environ['ACCOUNT_KEY'])
expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).strftime('%Y-%m-%dT%H:%M:%SZ')
fields = {'sv': '2021-12-02', 'ss': 'b', 'srt': 'co', 'sp': os.environ['PERMISSIONS'], 'se': expiry}
text = '\n'.join(['devstoreaccount1', fields['sp'], 'b', 'co', '', expiry, '', '', fields['sv'], '']) + '\n'
fields['sig'] = base64.b64encode(hmac.new(key, text.encode(), hashlib.sha256).digest()).decode()
print(urllib.parse.urlencode(fields))
PY
        }
        check_sas=$(account_sas rwdlc)
        target=$bucket
        az() { curl -sS --cacert "$log/data/test-cert.pem" -H 'x-ms-version: 2021-12-02' "$@"; }
        # The address, with its signature, in a file curl reads: not on its command line.
        address() { printf 'url = "%s/devstoreaccount1/%s&%s"\n' "$endpoint" "$1" "$check_sas" >"$log/address.curl"; }
        object() { address "$target/someone-elses.txt?x=1"; }
        outside_put() { object; az -f -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary 'not from a run' -K "$log/address.curl"; }
        outside_there() { object; az -o /dev/null -w '%{http_code}' -K "$log/address.curl"; }
        outside_delete() { object; az -f -X DELETE -K "$log/address.curl"; }
        pending_put() { address "$target/someone-elses.txt?comp=block&blockid=MDAwMQ%3D%3D"; az -f -X PUT --data-binary 'a block' -K "$log/address.curl"; }
        pending_delete() { outside_put && outside_delete; }
        target_status() { address "$1?restype=container"; az -o /dev/null -w '%{http_code}' -K "$log/address.curl"; }
        other=someone-elses-container
        address "$other?restype=container"; az -f -X PUT --data-binary '' -K "$log/address.curl"
        address "$other/theirs.txt?x=1"; az -f -X PUT -H 'x-ms-blob-type: BlockBlob' --data-binary 'someone else' -K "$log/address.curl"
        others_untouched() { address "$other/theirs.txt?x=1"; az -f -K "$log/address.curl" | grep -qx 'someone else'; }
        own() {
            unset OFT_GATE_AZURE_CONTAINER
            export OFT_GATE_AZURE_SAS=$(account_sas "${EMULATOR_OWN_SAS:-rwdl}")
        }
        own=own
        ;;
    gcs)
        "$tools/run-cloud-peer.sh" fake-gcs "$container" "$log/data" "$port" 1g
        wait_for "$endpoint/"
        curl -sS -f -o /dev/null -H 'Content-Type: application/json' -d "{\"name\":\"$bucket\"}" "$endpoint/storage/v1/b?project=emulator"
        openssl genrsa -out "$log/key.pem" 2048 2>/dev/null
        { printf '{"type":"service_account","project_id":"emulator","client_email":"limited@emulator.iam.gserviceaccount.com","private_key":"'
          awk '{printf "%s\\n", $0}' "$log/key.pem"
          printf '"}'; } >"$log/key.json"
        export OFT_GATE_GCS_BUCKET=$bucket OFT_GATE_GCS_KEY_FILE=$log/key.json
        target=$bucket
        object() { echo "$endpoint/storage/v1/b/$target/o/someone-elses.txt"; }
        outside_put() { curl -sS -f -o /dev/null --data-binary 'not from a run' "$endpoint/upload/storage/v1/b/$target/o?uploadType=media&name=someone-elses.txt"; }
        outside_there() { curl -sS -o /dev/null -w '%{http_code}' "$(object)"; }
        outside_delete() { curl -sS -f -X DELETE "$(object)"; }
        target_status() { curl -sS -o /dev/null -w '%{http_code}' "$endpoint/storage/v1/b/$1"; }
        other=someone-elses-bucket
        curl -sS -f -o /dev/null -H 'Content-Type: application/json' -d "{\"name\":\"$other\"}" "$endpoint/storage/v1/b?project=emulator"
        curl -sS -f -o /dev/null --data-binary 'someone else' "$endpoint/upload/storage/v1/b/$other/o?uploadType=media&name=theirs.txt"
        others_untouched() { curl -sS -f "$endpoint/storage/v1/b/$other/o/theirs.txt?alt=media" | grep -qx 'someone else'; }
        own() { unset OFT_GATE_GCS_BUCKET; }
        own=own
        ;;
    *)
        echo "unknown service: $service" >&2
        exit 64
        ;;
esac

status=0
gate() { bash "$here/$service.sh" "$@"; }
# expect <what> <text that must be in the file> <file>
expect() {
    if grep -qF -- "$2" "$3"; then echo "ok: $1"; else echo "NOT SHOWN: $1"; status=1; fi
}
survived() {
    if [ "$(outside_there)" = 200 ]; then echo "ok: the object outside the prefix is still there"; else echo "NOT SHOWN: the outside object is gone"; status=1; fi
}
refused() {
    if gate run >"$log/refused.log" 2>&1; then echo "NOT SHOWN: it started"; status=1; fi
    expect "$1" 'Refusing to start' "$log/refused.log"
    grep -F 'Refusing' "$log/refused.log" || true
}

if [ -z "${EMULATOR_RUN_ONLY:-}" ] && [ "${EMULATOR_ONLY:-}" != own ]; then
    echo "== $service: not empty"
    outside_put
    refused "$service: refuses a target that holds an object"
    survived
    outside_delete
    if [ -n "$(type -t pending_put)" ]; then
        pending_put
        refused "refuses one that holds only an unfinished upload"
        expect "and says it is an upload" '0 objects and 1 unfinished uploads' "$log/refused.log"
        pending_delete
    fi
fi

# Starts a run that stops half way, with objects and an unfinished upload there.
half_way() {
    out=$log/$1.log
    set -m
    bash "$here/gate.sh" "$service" run --hold >"$out" 2>&1 &
    pid=$!
    set +m
    for _ in $(seq 600); do
        grep -qx holding "$out" && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
    grep -qx holding "$out" || { echo "the run did not get half way"; tail -20 "$out"; exit 1; }
    prefix=$(sed -n 's/^Run prefix: //p' "$out")
}
signal() {
    kill "-$1" "$pid"
    wait "$pid" 2>/dev/null || true
}

if [ "${EMULATOR_ONLY:-}" != own ]; then

echo "== $service: whole run"
gate run 2>&1 | tee "$log/run.log" || status=1
[ -z "${EMULATOR_RUN_ONLY:-}" ] || exit $status

if [ "$service" = azure ]; then
    echo "== $service: whole run with an account key and client credentials as well"
    OFT_GATE_AZURE_ACCOUNT_KEY=$account_key OFT_GATE_AZURE_TENANT_ID=emulator-tenant OFT_GATE_AZURE_CLIENT_ID=emulator-app \
        OFT_GATE_AZURE_CLIENT_SECRET=emulator-client-secret gate run 2>&1 | tee "$log/optional.log" || status=1
fi

echo "== $service: Ctrl+C"
half_way interrupted
signal INT
sed -n '/^holding/,$p' "$out"
expect "empty again after Ctrl+C" 'is empty again' "$out"

echo "== $service: Ctrl+C while something else appears in the bucket"
half_way beside
outside_put
signal INT
sed -n '/^holding/,$p' "$out"
expect "says what it did not touch" "outside this run's prefix, not touched" "$out"
survived
outside_delete

echo "== $service: killed, then cleanup"
half_way killed
outside_put
signal KILL
gate cleanup >"$log/list.log" 2>&1 || status=1
gate cleanup >"$log/list-again.log" 2>&1 || status=1
cat "$log/list.log"
expect "cleanup without a prefix lists the run" "Left by a run: $prefix" "$log/list.log"
cmp -s "$log/list.log" "$log/list-again.log" && echo "ok: and deletes nothing" || { echo "NOT SHOWN: the listing changed"; status=1; }
gate cleanup "$prefix" >"$log/cleanup.log" 2>&1 && { echo "NOT SHOWN: success although the bucket is not empty"; status=1; }
cat "$log/cleanup.log"
expect "cleanup removes the prefix only" "Nothing of $prefix is left" "$log/cleanup.log"
survived
outside_delete
gate cleanup "$prefix" >"$log/cleanup-again.log" 2>&1 || status=1
expect "empty again after cleanup" 'is empty again' "$log/cleanup-again.log"
gate cleanup >"$log/list-empty.log" 2>&1 || status=1
expect "nothing left to list" 'Nothing matches' "$log/list-empty.log"
for bad in '' oft-gate- 'oft-gate-0123456789abcdef/data' someone-elses.txt; do
    gate cleanup "$bad" >"$log/bad.log" 2>&1 && { echo "NOT SHOWN: cleanup took '$bad'"; status=1; }
    grep -qF 'Nothing was deleted' "$log/bad.log" || { echo "NOT SHOWN: cleanup '$bad'"; status=1; }
done
if [ -n "$(type -t target_status)" ]; then
    if [ "$(target_status "$bucket")" = 200 ]; then echo "ok: the given $service bucket is still there"; else echo "NOT SHOWN: the given bucket is gone"; status=1; fi
fi

fi

if [ -n "$own" ] && [ "${EMULATOR_ONLY:-}" != given ]; then
    own
    # gone <what> <log of the run>
    gone() {
        local name
        name=$(sed -n 's/^Run prefix: //p' "$2")
        if [ -n "$name" ] && grep -q '^Removed the ' "$2" && [ "$(target_status "$name")" = 404 ]; then
            echo "ok: $1: $name is removed"
        else
            echo "NOT SHOWN: $1"
            tail -20 "$2"
            status=1
        fi
    }

    echo "== $service, none given: whole run"
    gate run 2>&1 | tee "$log/own.log" || status=1
    gone "after a whole run" "$log/own.log"

    echo "== $service, none given: checks that fail"
    OFT_GATE_CAP=1000000 gate run >"$log/own-failed.log" 2>&1 && { echo "NOT SHOWN: the run passed"; status=1; }
    expect "checks failed" 'FAIL ' "$log/own-failed.log"
    gone "after failed checks" "$log/own-failed.log"

    for name in INT TERM HUP; do
        echo "== $service, none given: SIG$name"
        half_way "own-$name"
        signal $name
        gone "after SIG$name" "$out"
    done

    echo "== $service, none given: something else appears in it, then SIGINT"
    half_way own-beside
    target=$prefix
    outside_put
    signal INT
    sed -n '/^holding/,$p' "$out"
    expect "leaves it and says so" "LEFT BEHIND" "$out"
    survived
    outside_delete
    gate cleanup "$prefix" >"$log/own-cleanup.log" 2>&1 || status=1
    gone_name=$prefix
    if [ "$(target_status "$gone_name")" = 404 ]; then echo "ok: cleanup removes it once empty"; else echo "NOT SHOWN: still there"; status=1; fi

    echo "== $service, none given: killed, then cleanup"
    half_way own-killed
    signal KILL
    [ "$(target_status "$prefix")" = 200 ] && echo "ok: it is left by the kill" || { echo "NOT SHOWN: nothing was left"; status=1; }
    gate cleanup >"$log/own-list.log" 2>&1 && { echo "NOT SHOWN: cleanup without a name succeeded"; status=1; }
    expect "cleanup without a name looks at nothing" 'are not listed' "$log/own-list.log"
    gate cleanup "$prefix" >"$log/own-cleanup.log" 2>&1 || status=1
    cat "$log/own-cleanup.log"
    [ "$(target_status "$prefix")" = 404 ] && echo "ok: cleanup removed $prefix" || { echo "NOT SHOWN: still there"; status=1; }
    gate cleanup "$prefix" >"$log/own-cleanup-again.log" 2>&1 || status=1
    expect "a second cleanup finds nothing" 'nothing to delete' "$log/own-cleanup-again.log"
    for bad in oft-gate- 'oft-gate-0123456789abcdef/data' "${other:-someone-elses}" "$bucket"; do
        gate cleanup "$bad" >"$log/bad.log" 2>&1 && { echo "NOT SHOWN: cleanup took '$bad'"; status=1; }
        grep -qF 'Nothing was deleted' "$log/bad.log" || { echo "NOT SHOWN: cleanup '$bad'"; status=1; }
    done

    if [ -n "${other:-}" ]; then
        others_untouched && echo "ok: someone else's bucket is untouched" || { echo "NOT SHOWN: the other bucket changed"; status=1; }
    fi
    if [ "$service" = azure ]; then
        echo "== $service, none given: a signature for one container may not make one"
        OFT_GATE_AZURE_SAS=$sas
        gate run >"$log/own-denied.log" 2>&1 && { echo "NOT SHOWN: it passed"; status=1; }
        cat "$log/own-denied.log"
        expect "stops with a clear message" 'may not make a container' "$log/own-denied.log"

        echo "== $service, none given: a signature that may not delete"
        OFT_GATE_AZURE_SAS=$(account_sas rwl)
        gate run >"$log/own-kept.log" 2>&1 && { echo "NOT SHOWN: it passed"; status=1; }
        expect "says something is left" 'LEFT BEHIND' "$log/own-kept.log"
    fi
    if [ "$service" = aws ]; then
        # With the key the README's policy makes: nothing of another bucket, and no list of buckets.
        printf 'user = "%s:%s"\nheader = "x-amz-security-token: %s"\n' "$OFT_GATE_AWS_ACCESS_KEY_ID" "$OFT_GATE_AWS_SECRET_ACCESS_KEY" \
            "$OFT_GATE_AWS_SESSION_TOKEN" >"$log/limited.curl"
        for request in "GET /$other?list-type=2" "GET /$other/theirs.txt" "DELETE /$other/theirs.txt" "DELETE /$other"; do
            answer=$(curl -sS -o /dev/null -w '%{http_code}' --aws-sigv4 aws:amz:us-east-1:s3 -K "$log/limited.curl" -X "${request%% *}" "$endpoint${request#* }")
            [ "$answer" = 403 ] && echo "ok: the limited key is refused $request" || { echo "NOT SHOWN: $request answered $answer"; status=1; }
        done

        # MinIO answers ListBuckets with the buckets the key may list, where AWS refuses it outright.
        if curl -sS --aws-sigv4 aws:amz:us-east-1:s3 -K "$log/limited.curl" "$endpoint/" | grep -q "$other"; then
            echo "NOT SHOWN: the limited key sees the other bucket"; status=1
        else
            echo "ok: the limited key does not see the other bucket in a list"
        fi

        echo "== $service, none given: a key that may not make a bucket"
        sts_key "$(readme_policy 'With a bucket you give it' | sed "s/BUCKET/$bucket/g")"
        gate run >"$log/own-denied.log" 2>&1 && { echo "NOT SHOWN: it passed"; status=1; }
        cat "$log/own-denied.log"
        expect "stops with a clear message" 'may not make a bucket' "$log/own-denied.log"
        expect "before doing anything else" 'Nothing was made, written or deleted' "$log/own-denied.log"

        echo "== $service, none given: a key that may not remove it"
        sts_key "$(readme_policy 'With no bucket' | sed 's/"s3:DeleteBucket", *//')"
        gate run >"$log/own-kept.log" 2>&1 && { echo "NOT SHOWN: it passed"; status=1; }
        expect "says the bucket is left" 'LEFT BEHIND' "$log/own-kept.log"
        target_drop "$(sed -n 's/^Run prefix: //p' "$log/own-kept.log")"
    fi
fi
echo "== $service: exit $status"
exit $status
