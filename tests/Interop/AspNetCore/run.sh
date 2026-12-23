#!/usr/bin/env bash
# Runs the ASP.NET Core sample on loopback and drives it with real clients: the AWS CLI, rclone, s3cmd, curl and cadaver,
# reading back over one protocol what another wrote. Then sends and fetches a large body through S3 and WebDAV and reports
# the server's peak memory.
#
# Usage: tests/Interop/AspNetCore/run.sh <sample dll> <S3 clients directory> <WebDAV clients directory> [large MiB]
# The directories are the ones tools/fetch-s3-clients.sh and tools/fetch-webdav-clients.sh were given. Needs the AWS CLI,
# curl with FTPS and HTTP/2, python3 and about twice the large size free under TMPDIR.
set -euo pipefail
[ $# -ge 3 ] || { echo "usage: $0 <sample dll> <s3 clients> <webdav clients> [large MiB]" >&2; exit 64; }
dll=$(realpath "$1"); s3tools=$(realpath "$2"); davtools=$(realpath "$3"); large=${4:-3072}
sample=$(cd "$(dirname "$0")/../../../samples/AspNetCoreHost" && pwd)
work=$(mktemp -d); host=$work/host; client=$work/client
mkdir -p "$host" "$client"; cp "$sample/appsettings.json" "$host/"
pid=
cleanup() { [ -z "$pid" ] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }; rm -rf "$work"; }
trap cleanup EXIT

port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
https=$(port); ftp=$(port); plain=$(port); url=https://127.0.0.1:$https
# The sample's storage is local disk; OFT_TARGET (see ../target.sh) replaces it.
storage=()
set_storage() { storage+=("--FileTransfer:storage:default:$1"); }
case ${OFT_TARGET:-local} in
    local) ;;
    minio | seaweedfs)
        for setting in type=s3 "bucket=$OFT_TARGET_BUCKET" "endpoint=$OFT_TARGET_ENDPOINT" region=us-east-1 allowInsecureHttp=true \
            accessKeyId=test-access-key secretAccessKey=test-secret-key-not-a-real-one; do set_storage "$setting"; done
        ;;
    azure)
        for setting in type=azureBlob "container=$OFT_TARGET_BUCKET" connectionString=UseDevelopmentStorage=true \
            "endpoint=$OFT_TARGET_ENDPOINT/devstoreaccount1" allowInsecureHttp=true; do set_storage "$setting"; done
        ;;
    *)
        echo "SKIP: the sample's configuration cannot name ${OFT_TARGET} with test credentials"
        exit 77
        ;;
esac
# The local directory is a setting no other storage type takes.
[ "${OFT_TARGET:-local}" = local ] || sed -i 's/, "directory": "data\/files\/{user}"//' "$host/appsettings.json"
# A sample built with SFTP reads a second settings file and needs a host key.
sftp=()
if compgen -G "$(dirname "$dll")/*OneFileTransfer.Sftp.dll" >/dev/null; then
    cp "$sample/appsettings.Sftp.json" "$host/"
    mkdir -p "$host/data"
    ssh-keygen -q -t ed25519 -N "" -f "$host/data/ssh_host_ed25519_key"
    sftp=("--FileTransfer:sftp:port=$(port)")
fi
serve() {
    dotnet "$dll" --contentRoot "$host" ${storage[@]+"${storage[@]}"} "--Kestrel:Endpoints:Https:Url=$url" --FileTransfer:ftp:port="$ftp" ${sftp[@]+"${sftp[@]}"} "$@" >>"$work/host.log" 2>&1 &
    pid=$!
    for _ in $(seq 100); do (exec 3<>/dev/tcp/127.0.0.1/"$https") 2>/dev/null && return; sleep 0.1; done
    echo "the server did not start"; cat "$work/host.log"; exit 1
}
serve

ca=$host/data/certificates/server.pem
password=sample-password-change-me; key=SAMPLEACCESSKEY; secret=sample-secret-key-change-me
export HOME=$client AWS_CONFIG_FILE=$client/aws-config AWS_SHARED_CREDENTIALS_FILE=$client/aws-credentials
export AWS_ACCESS_KEY_ID=$key AWS_SECRET_ACCESS_KEY=$secret AWS_DEFAULT_REGION=us-east-1 AWS_EC2_METADATA_DISABLED=true
unset AWS_PROFILE AWS_SESSION_TOKEN http_proxy https_proxy HTTP_PROXY HTTPS_PROXY

check() { if "$@" >"$work/out" 2>&1; then echo "ok    $label"; else echo "FAIL  $label"; tail -5 "$work/out"; failed=1; fi; }
refused() { if "$@" >"$work/out" 2>&1; then echo "FAIL  $label (not refused)"; failed=1; else echo "ok    $label"; fi; }
failed=0
curlv() { curl --silent --show-error --fail --cacert "$ca" "$@"; }
dav() { curlv -u "alice:$password" "$@"; }
ftps() { curlv --ssl-reqd -u "alice:$password" "$@"; }
s3() { aws --endpoint-url "$url/s3" --ca-bundle "$ca" "$@"; }

cd "$client"
head -c 100000 /dev/urandom >small; head -c 20000000 /dev/urandom >medium

label="FTPS upload (curl), making the directory that S3 sees as a bucket"; check ftps --ftp-create-dirs -T small "ftp://127.0.0.1:$ftp/shared/from-ftps"
label="S3 download of the FTPS upload (aws)"; check s3 s3 cp s3://shared/from-ftps got
label="  same bytes"; check cmp small got
label="S3 upload, one request (aws)"; check s3 s3 cp small s3://shared/from-aws
label="S3 upload, aws-chunked with a trailing checksum (aws)"; check bash -c "aws --debug --endpoint-url $url/s3 --ca-bundle $ca s3api put-object --bucket shared --key chunked --body small --checksum-algorithm CRC32 2>debug.log && grep -q STREAMING-UNSIGNED-PAYLOAD-TRAILER debug.log"
label="S3 multipart upload (aws)"; check s3 s3 cp medium s3://shared/multipart
label="WebDAV download of the multipart upload (curl)"; check dav -o got "$url/dav/shared/multipart"
label="  same bytes"; check cmp medium got
label="S3 ranged get (aws)"; check s3 s3api get-object --bucket shared --key multipart --range bytes=5-14 part
label="  same bytes"; check cmp part <(tail -c +6 medium | head -c 10)
label="S3 list and delete (aws)"; check bash -c "aws --endpoint-url $url/s3 --ca-bundle $ca s3 ls s3://shared/ | grep -q multipart && aws --endpoint-url $url/s3 --ca-bundle $ca s3 rm s3://shared/from-aws"

printf 'user-metadata caf\303\251' >meta
label="S3 presigned download (curl)"; presigned=$(s3 s3 presign s3://shared/from-ftps --expires-in 60); check curlv -o got "$presigned"
label="  same bytes"; check cmp small got
label="S3 over HTTP/2 (curl --aws-sigv4)"; check bash -c "test \"\$(curl --silent --fail --cacert $ca --http2 --aws-sigv4 aws:amz:us-east-1:s3 --user $key:$secret -T small -o /dev/null -w '%{http_version} %{http_code}' $url/s3/shared/over-h2)\" = '2 200'"

rclone=$s3tools/rclone-v1.76.1-linux-amd64/rclone
export RCLONE_CONFIG=$client/rclone.conf
"$rclone" config create s3 s3 provider=Other access_key_id=$key secret_access_key=$secret endpoint="$url/s3" force_path_style=true >/dev/null
"$rclone" config create dav webdav url="$url/dav" vendor=other user=alice pass=$password >/dev/null
label="S3 upload and check (rclone)"; check "$rclone" --ca-cert "$ca" copyto medium s3:shared/from-rclone-s3
label="WebDAV download of it (rclone)"; check "$rclone" --ca-cert "$ca" copyto dav:shared/from-rclone-s3 got-rclone
label="  same bytes"; check cmp medium got-rclone
label="WebDAV upload (rclone), then S3 download"; check "$rclone" --ca-cert "$ca" copyto medium dav:shared/from-rclone-dav
label="  download"; check s3 s3 cp s3://shared/from-rclone-dav got
label="  same bytes"; check cmp medium got

printf 'machine 127.0.0.1\nlogin alice\npassword %s\n' "$password" >"$client/.netrc"; chmod 600 "$client/.netrc"
# cadaver cannot be told to trust a certificate without a terminal, so it uses a plaintext port, where Basic
# authentication has to be allowed by name.
kill "$pid"; wait "$pid" || true
serve "--Kestrel:Endpoints:Http:Url=http://127.0.0.1:$plain" --FileTransfer:webDav:allowBasicOverPlaintext=true
printf 'mkcol made\nput small made/file\nmove made/file made/moved\nlock made/moved\nput small made/moved\nunlock made/moved\nget made/moved got-cadaver\nls made\nquit\n' >script
label="WebDAV session with locks (cadaver)"; check bash -c "$davtools/cadaver http://127.0.0.1:$plain/dav/shared/ <script >cadaver.log 2>&1; cmp small got-cadaver && ! grep -E 'failed|rejected|error' cadaver.log || { cat cadaver.log; false; }"
label="FTPS download of the cadaver upload (curl)"; check ftps -o got "ftp://127.0.0.1:$ftp/shared/made/moved"
label="  same bytes"; check cmp small got

# s3cmd cannot put a path in its endpoint, so it gets a second server with S3 mapped at the root.
kill "$pid"; wait "$pid" || true
serve --S3Path=/
cat >s3cfg <<CFG
[default]
access_key = $key
secret_key = $secret
host_base = 127.0.0.1:$https
host_bucket = 127.0.0.1:$https
use_https = True
ca_certs_file = $ca
CFG
s3cmd() { "$s3tools/s3cmd/bin/python" "$s3tools/s3cmd/bin/s3cmd" -c "$client/s3cfg" --max-retries=1 "$@"; }
label="S3 at the root: upload (s3cmd)"; check s3cmd put small s3://shared/from-s3cmd
label="  download"; check s3cmd get --force s3://shared/from-s3cmd got
label="  same bytes"; check cmp small got
label="S3 at the root: list and download (aws)"; check aws --endpoint-url "$url" --ca-bundle "$ca" s3 cp s3://shared/from-s3cmd got
label="  same bytes"; check cmp small got
kill "$pid"; wait "$pid" || true
serve

rm -f got got-rclone got-cadaver medium
memory() { awk '/VmHWM|VmRSS/ { printf "%s %d MiB  ", $1, $2 / 1024 }' /proc/"$pid"/status; echo; }
echo "server memory before the large bodies: $(memory)"
truncate -s "${large}M" big
bytes=$((large * 1048576))
label="WebDAV upload of $large MiB, one chunked request (curl)"; check bash -c "curl --silent --fail --cacert $ca -u alice:$password -T - $url/dav/shared/big <big"
label="  S3 sees the size"; check bash -c "aws --endpoint-url $url/s3 --ca-bundle $ca s3api head-object --bucket shared --key big | grep -q '\"ContentLength\": $bytes'"
label="WebDAV download of $large MiB (curl, HTTP/1.1)"; check bash -c "test \$(curl --silent --fail --cacert $ca -u alice:$password --http1.1 $url/dav/shared/big | wc -c) = $bytes"
label="S3 download of $large MiB (curl, HTTP/2)"; check bash -c "test \$(curl --silent --fail --cacert $ca --http2 --aws-sigv4 aws:amz:us-east-1:s3 --user $key:$secret -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' $url/s3/shared/big | wc -c) = $bytes"
rm -f "$host/data/files/alice/shared/big"
label="S3 upload of $large MiB, one request (curl, HTTP/1.1, 100-continue)"; check curlv --http1.1 --aws-sigv4 aws:amz:us-east-1:s3 --user $key:$secret -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' -T big "$url/s3/shared/big"
rm -f "$host/data/files/alice/shared/big"
label="S3 upload of $large MiB, one request (curl, HTTP/2)"; check curlv --http2 --aws-sigv4 aws:amz:us-east-1:s3 --user $key:$secret -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' -T big "$url/s3/shared/big"
rm -f "$host/data/files/alice/shared/big"
label="S3 upload of $large MiB, multipart (aws)"; check s3 s3 cp big s3://shared/big
rm -f "$host/data/files/alice/shared/big"
echo "server memory after the large bodies: $(memory)"

# Refusals come last: they count towards back-off for the loopback address every check comes from.
label="S3 presigned URL, tampered with"; refused curlv -o got "${presigned/from-ftps/chunked}"
label="S3 wrong secret"; refused env AWS_SECRET_ACCESS_KEY=wrong aws --endpoint-url "$url/s3" --ca-bundle "$ca" s3 ls s3://shared/
label="WebDAV traversal"; refused dav --path-as-is -o got "$url/dav/shared/%2e%2e/%2e%2e/appsettings.json"
label="WebDAV without a password"; refused curlv -o got "$url/dav/shared/small"

kill "$pid"; wait "$pid" || true; pid=
label="the server's log holds no password, secret or signature"
refused grep -E "$password|$secret|X-Amz-Signature|Signature=" "$work/host.log"
grep -E '^(fail|crit):' -A4 "$work/host.log" | head -20 || true
exit $failed
