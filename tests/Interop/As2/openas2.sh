#!/usr/bin/env bash
# OpenAS2 and our server and client, both directions, on loopback: signed and encrypted messages with synchronous and
# delayed receipts, compressed both ways round and with a delayed receipt; then a message sent again because its answer was lost and our server restarted.
# Usage: openas2.sh <As2Host.dll> <peers-directory> <work-directory>
# <peers-directory> is what tools/fetch-as2-peers.sh filled. The work directory is emptied first.
# What arrives and what we send is on local disk, or on the target OFT_TARGET names (start a stand-in with ../target.sh, and
# set STORE_DLL to ../Store, built).
# Ports 14080 to 14083 on loopback, or set BASE_PORT. Needs python3.
set -euo pipefail
host=$(realpath "$1")
peers=$(realpath "$2")
work=$(mkdir -p "$3" && realpath "$3")
tools=$(realpath "$(dirname "$0")/../../../tools")
rm -rf "${work:?}"/*
ours=${BASE_PORT:-14080}
theirs=$((ours + 1))
theirs_receipts=$((ours + 2))
behind=$((ours + 3))
dotnet=$(command -v dotnet)
. "$(dirname "$0")/../target.sh"
export JAVA_HOME="$peers/jre"
# So that its log shows the integrity check it makes of our receipts.
export OPENAS2_LOG_LEVEL=debug

for name in ofx openas2; do "$tools/make-as2-test-certificate.sh" $name "$work/certs" 2>/dev/null; done

# A fresh copy of the server with its own keystore and partnerships; the rest of its configuration is as published,
# changed only through the properties file its documentation describes.
cp -r "$peers/openas2" "$work/openas2"
store="$work/openas2/config/as2_certs.p12"
rm "$store"
openssl pkcs12 -export -name openas2 -inkey "$work/certs/openas2.key" -in "$work/certs/openas2.pem" -out "$store" -passout pass:testas2
"$JAVA_HOME/bin/keytool" -importcert -noprompt -alias ofx -file "$work/certs/ofx.pem" -keystore "$store" -storetype PKCS12 -storepass testas2 2>/dev/null

cat > "$work/openas2.properties" <<PROPERTIES
storageBaseDir=$work/data
module.AS2ReceiverModule.http.port=$theirs
module.AS2MDNReceiverModule.http.port=$theirs_receipts
msg_tracking.tcp_server_start=false
module.DirectoryResenderModule.resenddelay=5
PROPERTIES

# partnership <our name for the peer> <extra attributes>
partnership() {
    local name=$1
    mkdir -p "$work/data/outbox/$name"
    cat <<XML
    <partnership name="$name-to-ofx">
        <sender name="$name"/><receiver name="ofx"/>
        <pollerConfig enabled="true" outboxdir="$work/data/outbox/$name" errordir="$work/data/error" interval="1"/>
        <attribute name="protocol" value="as2"/>
        <attribute name="content_transfer_encoding" value="binary"/>
        <attribute name="subject" value="interop"/>
        <attribute name="as2_url" value="http://127.0.0.1:$ours/as2"/>
        <attribute name="as2_mdn_to" value="as2@example.invalid"/>
        <attribute name="encrypt" value="aes256"/>
        <attribute name="sign" value="sha256"/>
        <attribute name="as2_mdn_options" value="signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, \$attribute.sign\$"/>
        <attribute name="resend_max_retries" value="1"/>
        $2
    </partnership>
XML
}

{
    echo '<partnerships>'
    for name in ofx openas2 openas2-async openas2-zip openas2-zipafter openas2-async-zip; do
        alias=openas2
        [ $name = ofx ] && alias=ofx
        echo "    <partner name=\"$name\" as2_id=\"$name\" x509_alias=\"$alias\" email=\"as2@example.invalid\"/>"
    done
    partnership openas2 ''
    partnership openas2-async "<attribute name=\"as2_receipt_option\" value=\"http://127.0.0.1:$theirs_receipts\"/>"
    partnership openas2-zip '<attribute name="compression_type" value="ZLIB"/>'
    partnership openas2-zipafter '<attribute name="compression_type" value="ZLIB"/><attribute name="compression_mode" value="compress-after-signing"/>'
    partnership openas2-async-zip "<attribute name=\"as2_receipt_option\" value=\"http://127.0.0.1:$theirs_receipts\"/><attribute name=\"compression_type\" value=\"ZLIB\"/>"
    cat <<XML
    <partnership name="ofx-to-openas2">
        <sender name="ofx"/><receiver name="openas2"/>
    </partnership>
</partnerships>
XML
} > "$work/openas2/config/partnerships.xml"

# By default OpenAS2 gives a message it sends again after a failure a new Message-ID. RFC 4130 §5.5 keeps the ID, which
# OpenAS2 does when its ID format holds nothing that changes: here, the file's name.
sed -i '/<partnership name="openas2-to-ofx">/a\        <attribute name="as2_message_id_format" value="\&lt;$msg.attributes.filename$@openas2.test\&gt;"/>' \
    "$work/openas2/config/partnerships.xml"

# Its console reads standard input, so it gets one that stays open and says nothing.
mkfifo "$work/console"
exec 3<>"$work/console"
OPENAS2_PROPERTIES_FILE="$work/openas2.properties" setsid "$work/openas2/bin/start-openas2.sh" <&3 > "$work/openas2.log" 2>&1 3<&- &
peer=$!
host_pid=
relay_pid=
stop() {
    # The server's own process group, which the start script leads.
    kill -- -"$peer" 2>/dev/null || true
    [ -z "$host_pid" ] || kill "$host_pid" 2>/dev/null || true
    [ -z "$relay_pid" ] || kill "$relay_pid" 2>/dev/null || true
}
trap stop EXIT

for _ in $(seq 100); do
    (exec 3<>/dev/tcp/127.0.0.1/$theirs) 2>/dev/null && break
    sleep 0.2
done

"$dotnet" "$host" openas2 "$work" $ours "http://127.0.0.1:$theirs" "http://127.0.0.1:$theirs_receipts" > "$work/host.log" 2>&1 &
host_pid=$!
for _ in $(seq 600); do
    [ -e "$work/ready" ] && break
    kill -0 $host_pid 2>/dev/null || break
    sleep 0.2
done

# Drop one file in each outbox; written beside it first, so a half-written file is never picked up.
mkdir -p "$work/outgoing"
for name in openas2 openas2-async openas2-zip openas2-zipafter openas2-async-zip; do
    { printf 'ISA*00*~\r\nGS*PO~\n'; head -c 200000 /dev/urandom; } > "$work/outgoing/$name"
    cp "$work/outgoing/$name" "$work/data/$name.edi"
    mv "$work/data/$name.edi" "$work/data/outbox/$name/$name.edi"
done

status=0
wait $host_pid || status=$?
host_pid=
sleep 2
cat "$work/host.log"
# What it made of our receipts for its five messages: it compares the integrity check and logs a mismatch.
confirmed=$(grep -c 'Message sent and MDN received successfully' "$work/openas2.log" || true)
if [ "$confirmed" -lt 5 ] || grep -q 'MIC not matched' "$work/openas2.log"; then
    echo "FAIL OpenAS2 confirmed $confirmed of 5 receipts"
    exit 1
fi
echo "ok   OpenAS2 confirmed our receipts for its messages"
[ $status = 0 ] || exit $status

# A lost answer, then a restart: the server is killed after it has stored the file, OpenAS2 sends the message again, and
# the new process has to answer with the receipt the old one gave and store nothing.
python3 "$(dirname "$0")/lose_first.py" $ours $behind "$work" > "$work/relay.log" 2>&1 &
relay_pid=$!
serve() {
    AS2HOST_SERVE_ONLY=1 "$dotnet" "$host" openas2 "$work" $behind "http://127.0.0.1:$theirs" "http://127.0.0.1:$theirs_receipts" \
        > "$work/$1.log" 2>&1 &
    host_pid=$!
    for _ in $(seq 100); do
        grep -q '^serving on' "$work/$1.log" 2>/dev/null && return
        sleep 0.2
    done
    echo "FAIL the server did not start"; cat "$work/$1.log"; exit 1
}
await_file() {
    for _ in $(seq 900); do
        [ -s "$1" ] && return
        sleep 0.2
    done
    echo "FAIL $2"; tail -30 "$work/openas2.log"; exit 1
}
serve before-restart
{ printf 'ISA*00*~\r\nGS*PO~\n'; head -c 200000 /dev/urandom; } > "$work/data/resend.edi"
cp "$work/data/resend.edi" "$work/outgoing/resend"
mv "$work/data/resend.edi" "$work/data/outbox/openas2/resend.edi"
await_file "$work/id-1" "OpenAS2 sent nothing"
kill -9 $host_pid
wait $host_pid 2>/dev/null || true
serve after-restart
touch "$work/restarted"
await_file "$work/id-2" "OpenAS2 did not send the message again"
sleep 2

if cmp -s "$work/id-1" "$work/id-2"; then echo "ok   sent again under the same Message-ID"; else echo "FAIL sent again under another Message-ID"; exit 1; fi
if cmp -s "$work/answer-1" "$work/answer-2"; then echo "ok   answered with the original receipt"; else echo "FAIL another receipt"; exit 1; fi
stored=$(store_ls "$work/inbox" openas2 | grep -c 'resend')
if [ "$stored" = 1 ] && cmp -s "$(served "$work/inbox" openas2 resend.edi)" "$work/outgoing/resend"; then
    echo "ok   stored once"
else
    echo "FAIL stored $stored times"; exit 1
fi
for _ in $(seq 50); do
    [ "$(grep -c 'Message sent and MDN received successfully' "$work/openas2.log")" -gt "$confirmed" ] && break
    sleep 0.2
done
if [ "$(grep -c 'Message sent and MDN received successfully' "$work/openas2.log")" -gt "$confirmed" ] && ! grep -q 'MIC not matched' "$work/openas2.log"; then
    echo "ok   OpenAS2 took that receipt for the message it sent again"
else
    echo "FAIL OpenAS2 did not take the receipt"; exit 1
fi
