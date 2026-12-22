#!/usr/bin/env bash
# pyas2lib and our server and client, both directions, on loopback: signed and encrypted messages with synchronous receipts.
# Usage: pyas2.sh <As2Host.dll> <peers-directory> <work-directory>
# <peers-directory> is what tools/fetch-as2-peers.sh filled. The work directory is emptied first.
# Ports 14090 and 14091 on loopback, or set BASE_PORT.
set -euo pipefail
host=$(realpath "$1")
peers=$(realpath "$2")
work=$(mkdir -p "$3" && realpath "$3")
here=$(realpath "$(dirname "$0")")
rm -rf "${work:?}"/*
ours=${BASE_PORT:-14090}
theirs=$((ours + 1))
# Without warnings or tracebacks, which would quote the library's own code.
python=("$peers/pyas2/bin/python" -W ignore "$here/pyas2_peer.py")

for name in ofx pyas2; do "$here/../../../tools/make-as2-test-certificate.sh" $name "$work/certs" 2>/dev/null; done
mkdir -p "$work/theirs" "$work/outgoing"

"${python[@]}" serve "$work/certs" $theirs "$work/theirs" > "$work/pyas2.log" 2>&1 &
peer=$!
host_pid=
trap 'kill $peer ${host_pid:-} 2>/dev/null || true' EXIT
for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/$theirs) 2>/dev/null && break
    sleep 0.1
done

dotnet "$host" pyas2 "$work" $ours "http://127.0.0.1:$theirs/" > "$work/host.log" 2>&1 &
host_pid=$!
for _ in $(seq 300); do
    [ -e "$work/ready" ] && break
    kill -0 $host_pid 2>/dev/null || break
    sleep 0.2
done

# Text with CRLF line ends only: pyas2lib rewrites a bare CR or LF while building, then fails its own integrity check.
for i in $(seq 5000); do printf 'N1*ST*%s*%s~\r\n' "$i" "$RANDOM"; done > "$work/outgoing/pyas2"
sent=0
"${python[@]}" send "$work/certs" "http://127.0.0.1:$ours/as2" "$work/outgoing/pyas2" > "$work/pyas2-send.log" 2>&1 || sent=$?

status=0
wait $host_pid || status=$?
host_pid=
cat "$work/host.log"
echo '--- pyas2 receiving'; cat "$work/pyas2.log"
echo '--- pyas2 sending'; cat "$work/pyas2-send.log"
# What arrived there is what we sent, byte for byte.
for file in "$work"/sent-ofx-*.edi; do
    [ -e "$work/theirs/$(sha256sum "$file" | cut -d' ' -f1)" ] || { echo "FAIL pyas2 did not store $(basename "$file") unchanged"; exit 1; }
done
[ $sent -eq 0 ] || { echo "FAIL pyas2 did not accept our receipt"; exit 1; }
exit $status
