#!/usr/bin/env bash
# OpenAS2 and our server and client, both directions, on loopback: signed and encrypted messages with synchronous and
# delayed receipts, compressed both ways round.
# Usage: openas2.sh <As2Host.dll> <peers-directory> <work-directory>
# <peers-directory> is what tools/fetch-as2-peers.sh filled. The work directory is emptied first.
# Ports 14080 to 14082 on loopback, or set BASE_PORT.
set -euo pipefail
host=$(realpath "$1")
peers=$(realpath "$2")
work=$(mkdir -p "$3" && realpath "$3")
tools=$(realpath "$(dirname "$0")/../../../tools")
rm -rf "${work:?}"/*
ours=${BASE_PORT:-14080}
theirs=$((ours + 1))
theirs_receipts=$((ours + 2))
dotnet=$(command -v dotnet)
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
    for name in ofx openas2 openas2-async openas2-zip openas2-zipafter; do
        alias=openas2
        [ $name = ofx ] && alias=ofx
        echo "    <partner name=\"$name\" as2_id=\"$name\" x509_alias=\"$alias\" email=\"as2@example.invalid\"/>"
    done
    partnership openas2 ''
    partnership openas2-async "<attribute name=\"as2_receipt_option\" value=\"http://127.0.0.1:$theirs_receipts\"/>"
    partnership openas2-zip '<attribute name="compression_type" value="ZLIB"/>'
    partnership openas2-zipafter '<attribute name="compression_type" value="ZLIB"/><attribute name="compression_mode" value="compress-after-signing"/>'
    cat <<XML
    <partnership name="ofx-to-openas2">
        <sender name="ofx"/><receiver name="openas2"/>
    </partnership>
</partnerships>
XML
} > "$work/openas2/config/partnerships.xml"

# Its console reads standard input, so it gets one that stays open and says nothing.
mkfifo "$work/console"
exec 3<>"$work/console"
OPENAS2_PROPERTIES_FILE="$work/openas2.properties" setsid "$work/openas2/bin/start-openas2.sh" <&3 > "$work/openas2.log" 2>&1 3<&- &
peer=$!
host_pid=
stop() {
    # The server's own process group, which the start script leads.
    kill -- -"$peer" 2>/dev/null || true
    [ -z "$host_pid" ] || kill "$host_pid" 2>/dev/null || true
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
for name in openas2 openas2-async openas2-zip openas2-zipafter; do
    { printf 'ISA*00*~\r\nGS*PO~\n'; head -c 200000 /dev/urandom; } > "$work/outgoing/$name"
    cp "$work/outgoing/$name" "$work/data/$name.edi"
    mv "$work/data/$name.edi" "$work/data/outbox/$name/$name.edi"
done

status=0
wait $host_pid || status=$?
host_pid=
sleep 2
cat "$work/host.log"
# What it made of our receipts for its four messages: it compares the integrity check and logs a mismatch.
confirmed=$(grep -c 'Message sent and MDN received successfully' "$work/openas2.log" || true)
if [ "$confirmed" -lt 4 ] || grep -q 'MIC not matched' "$work/openas2.log"; then
    echo "FAIL OpenAS2 confirmed $confirmed of 4 receipts"
    exit 1
fi
echo "ok   OpenAS2 confirmed our receipts for its messages"
exit $status
