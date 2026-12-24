#!/usr/bin/env bash
# Runs one service's script against a fake on loopback that answers as told, and reads which requests arrived: what a run
# does when it is not clear that the bucket or container is its own. No emulator, account or other service's variables.
# Usage: refusals.sh aws|r2|azure|gcs
#   OFT_GATE_DLL  tests/Interop/Cloud, built
#   WORK          a directory for the logs
# Needs python3. Port BASE_PORT (14500) + 2.
set -euo pipefail
umask 077
: "${OFT_GATE_DLL:?}" "${WORK:?}"
service=$1
here=$(cd "$(dirname "$0")" && pwd -P)
port=$((${BASE_PORT:-14500} + 2))
log=$WORK/refusals-$service
rm -rf "$log"
mkdir -p "$log"
for name in $(compgen -e); do [[ $name == OFT_GATE_* && $name != OFT_GATE_DLL ]] && unset "$name"; done
export OFT_GATE_WORK=$log OFT_GATE_EMULATOR=http://127.0.0.1:$port
case $service in
    aws) export OFT_GATE_AWS_REGION=eu-west-1 OFT_GATE_AWS_ACCESS_KEY_ID=test-key-id OFT_GATE_AWS_SECRET_ACCESS_KEY=test-secret-not-a-real-one ;;
    r2) export OFT_GATE_R2_ACCOUNT_ID=fakeaccount OFT_GATE_R2_ACCESS_KEY_ID=test-key-id OFT_GATE_R2_SECRET_ACCESS_KEY=test-secret-not-a-real-one ;;
    gcs)
        openssl genrsa -out "$log/key.pem" 2048 2>/dev/null
        { printf '{"type":"service_account","project_id":"fake","client_email":"test@fake.iam.gserviceaccount.com","private_key":"'
          awk '{printf "%s\\n", $0}' "$log/key.pem"
          printf '"}'; } >"$log/key.json"
        export OFT_GATE_GCS_KEY_FILE=$log/key.json ;;
    azure) export OFT_GATE_AZURE_SAS='sv=2021-12-02&ss=b&srt=co&sp=rwdl&sig=not-a-real-signature' ;;
    *) echo "unknown service: $service" >&2; exit 64 ;;
esac

# The fake: a request that makes a bucket or container is answered as $1 says, after $2 seconds; listings are empty and
# deletions succeed. Each request's method and address is a line of requests.log.
cat >"$log/fake.py" <<'PY'
import http.server, sys, time
port, log, create, wait = int(sys.argv[1]), sys.argv[2], sys.argv[3], float(sys.argv[4])
class Fake(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *args): pass
    def answer(self, status, body=b''):
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
    def handle_one(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        # What a request to make one says is part of its line: a region or a Google bucket's name and settings in the body,
        # and Azure's public access in a header.
        named = ' ' + body.decode() if self.command in ('PUT', 'POST') else ''
        named += ' PUBLIC' if self.headers.get('x-ms-blob-public-access') else ''
        with open(log, 'a') as out:
            out.write(f'{self.command} {self.path}{named}\n')
        path, _, query = self.path.partition('?')
        parts = [p for p in path.split('/') if p]
        making = (self.command == 'PUT' and len(parts) == 1 and 'restype' not in query
                  or self.command == 'PUT' and query.startswith('restype=container')
                  or self.command == 'POST' and path == '/storage/v1/b')
        if making:
            time.sleep(wait)
            if create == 'drop':
                self.close_connection = True
                return
            self.answer(int(create), b'' if create.startswith('2') else b'<Error><Code>FakeRefusal</Code></Error>')
        elif self.command == 'DELETE':
            self.answer(202 if 'restype' in query else 204)
        elif 'uploads' in query:
            self.answer(200, b'<ListMultipartUploadsResult><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>')
        elif 'restype' in query:
            self.answer(200, b'<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>')
        elif path.startswith('/storage/'):
            self.answer(200, b'{}')
        else:
            self.answer(200, b'<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>')
    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = handle_one
http.server.ThreadingHTTPServer(('127.0.0.1', port), Fake).serve_forever()
PY

fake_pid=
stop() {
    [ -z "$fake_pid" ] || { kill "$fake_pid" 2>/dev/null; wait "$fake_pid" 2>/dev/null; } || true
    fake_pid=
}
trap stop EXIT
# start <answer to the create: a status or drop> [seconds before it]
start() {
    stop
    : >"$log/requests.log"
    python3 "$log/fake.py" "$port" "$log/requests.log" "$1" "${2:-0}" &
    fake_pid=$!
    for _ in $(seq 100); do
        (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && return
        sleep 0.1
    done
    echo "the fake did not start" >&2
    exit 1
}

status=0
expect() {
    if grep -qF -- "$2" "$3"; then echo "ok: $1"; else echo "NOT SHOWN: $1"; status=1; fi
}
# only <what>: the request to make it is all the fake saw. The HTTP client sends it again when the connection breaks.
only() {
    if [ "$(sort -u "$log/requests.log" | wc -l)" = 1 ] && grep -qE '^(PUT|POST) ' "$log/requests.log"; then
        echo "ok: $1: nothing but the request to make it was sent"
    else
        echo "NOT SHOWN: $1"; cat "$log/requests.log"; status=1
    fi
}

for answer in 403:'may not make a' 409:'not taken for this run' 500:'It may exist: run cleanup' drop:'It may exist: run cleanup'; do
    echo "== $service: making it is answered ${answer%%:*}"
    start "${answer%%:*}"
    out=$log/${answer%%:*}.log
    bash "$here/$service.sh" run >"$out" 2>&1 && { echo "NOT SHOWN: the run passed"; status=1; }
    grep '^Stopped' "$out" || true
    expect "says so" "${answer#*:}" "$out"
    only "after ${answer%%:*}"
done

case $service in
    aws) expect "made in the region asked for" '<LocationConstraint>eu-west-1</LocationConstraint>' "$log/requests.log" ;;
    gcs)
        expect "private: uniform access" '"uniformBucketLevelAccess":{"enabled":true}' "$log/requests.log"
        expect "private: public access prevented" '"publicAccessPrevention":"enforced"' "$log/requests.log"
        expect "no versions" '"versioning":{"enabled":false}' "$log/requests.log"
        expect "no soft delete" '"softDeletePolicy":{"retentionDurationSeconds":"0"}' "$log/requests.log" ;;
    azure) grep -q PUBLIC "$log/requests.log" && { echo "NOT SHOWN: public access asked for"; status=1; } || echo "ok: no public access asked for" ;;
esac

echo "== $service: Ctrl+C while it is being made"
case $service in azure) made=201 ;; *) made=200 ;; esac
start "$made" 3
out=$log/early.log
set -m
bash "$here/gate.sh" "$service" run >"$out" 2>&1 &
pid=$!
set +m
for _ in $(seq 300); do
    [ -s "$log/requests.log" ] && break
    sleep 0.1
done
kill -INT "$pid"
wait "$pid" 2>/dev/null || true
expect "waits for the answer, then removes it" 'Removed the ' "$out"
if grep -qE '^DELETE /[^?]*oft-gate-[0-9a-f]{16}' "$log/requests.log" && ! grep -qE '^(PUT|POST) .*oft-gate-[0-9a-f]{16}/' "$log/requests.log"; then
    echo "ok: the deletion was sent and nothing was written"
else
    echo "NOT SHOWN"; cat "$log/requests.log"; status=1
fi
# Every request of all of this named the run's own.
if grep -vqE 'oft-gate-[0-9a-f]{16}' "$log/requests.log"; then echo "NOT SHOWN: a request about something else"; status=1; else echo "ok: every request names the run's own"; fi
echo "== $service: exit $status"
exit $status
