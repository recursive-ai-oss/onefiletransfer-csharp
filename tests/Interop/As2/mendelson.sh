#!/usr/bin/env bash
# mendelson AS2 and our server and client, both directions, on loopback: signed, encrypted and compressed messages with
# synchronous and delayed receipts, over HTTP and HTTPS, and a message signed with the wrong key each way.
#
# Paths come from the environment:
#   MENDELSON_HOME     what tools/fetch-mendelson.sh unpacked (<directory>/mendelson)
#   JAVA_HOME          the Java runtime it fetched (<directory>/jre)
#   XDOTOOL_ROOT       the xdotool it unpacked (<directory>/xdotool)
#   MENDELSON_PEER_DLL tests/Interop/As2/Mendelson, built
#   WORK               a directory for this run; what an earlier run left there is deleted
#   PART               all (the default); or one of send (our messages) and, for mendelson's, receive-http,
#                      receive-https-sync, receive-https-async and receive-wrong-signer. A whole run takes several minutes; each
#                      part takes less and starts mendelson anew.
# Needs dotnet, openssl, bwrap, Xvfb and ffmpeg.
#
# mendelson keeps its partners in its own database and offers no command line for them, so its window is driven with
# clicks on a 1600x1000 private display. Screenshots and logs are left in $WORK.
# Everything runs in a network and process namespace of its own: mendelson listens on all addresses, and there the only one is
# loopback. The account's home is replaced by a directory under $WORK. mendelson's window does not save a partner whose
# receipt address is a loopback number, so inside the namespace a hosts file names the two sides mendelson.test and ofx.test.
set -euo pipefail
: "${MENDELSON_HOME:?}" "${JAVA_HOME:?}" "${XDOTOOL_ROOT:?}" "${MENDELSON_PEER_DLL:?}" "${WORK:?}"
PART=${PART:-all}
case $PART in all | send | receive-http | receive-https-sync | receive-https-async | receive-wrong-signer) ;; *) echo "no such part: $PART" >&2; exit 64 ;; esac
here=$(cd "$(dirname "$0")" && pwd -P)
. "$here/../target.sh"
tools=$(cd "$here/../../../tools" && pwd -P)

if [ -z "${MENDELSON_INSIDE:-}" ]; then
    command -v bwrap >/dev/null || { echo "bwrap is needed to keep mendelson on loopback and out of your home directory" >&2; exit 1; }
    umask 077
    mkdir -p "$WORK"
    WORK=$(cd "$WORK" && pwd -P)
    if P="$WORK/" awk 'index($5, ENVIRON["P"]) == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo; then
        echo "something is mounted under $WORK: nothing was deleted" >&2
        exit 1
    fi
    find "$WORK" -mindepth 1 -maxdepth 1 -exec rm -rf --one-file-system -- {} +
    mkdir -p "$WORK/home" "$WORK/xdg"
    echo '127.0.0.1 localhost mendelson.test ofx.test' > "$WORK/hosts"
    account_home=$(getent passwd "$(id -u)" | cut -d: -f6)
    dotnet=$(command -v dotnet)
    dotnet_root=$(dirname "$(readlink -f "$dotnet")")
    # Whatever of this run lies below the home directory is mounted again, read-only, over the directory that replaces it.
    # ffmpeg may be somewhere the fixed PATH inside does not reach, so it goes in by its full name.
    ffmpeg=$(realpath "$(command -v ffmpeg)")
    keep=(--ro-bind "$ffmpeg" "$ffmpeg")
    for dir in "$(realpath "$MENDELSON_HOME")" "$(realpath "$JAVA_HOME")" "$(realpath "$XDOTOOL_ROOT")" \
        "$(dirname "$(realpath "$MENDELSON_PEER_DLL")")"; do
        keep+=(--ro-bind "$dir" "$dir")
    done
    oft_bridge_out "$WORK"
    status=0
    env -i ${OFT_TARGET:+OFT_TARGET="$OFT_TARGET" OFT_TARGET_ENDPOINT="${OFT_TARGET_ENDPOINT:-}" OFT_TARGET_BUCKET="${OFT_TARGET_BUCKET:-}"} PATH=/usr/bin:/bin HOME="$account_home" LANG=C.UTF-8 XDG_RUNTIME_DIR="$WORK/xdg" DISPLAY=:99 \
        MENDELSON_INSIDE=1 PART="$PART" FFMPEG="$ffmpeg" MENDELSON_HOME="$(realpath "$MENDELSON_HOME")" JAVA_HOME="$(realpath "$JAVA_HOME")" \
        XDOTOOL_ROOT="$(realpath "$XDOTOOL_ROOT")" MENDELSON_PEER_DLL="$(realpath "$MENDELSON_PEER_DLL")" WORK="$WORK" \
        DOTNET_ROOT="$dotnet_root" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
        bwrap --die-with-parent --unshare-net --unshare-pid --dev-bind / / --proc /proc --tmpfs /tmp \
        --bind "$WORK/home" "$account_home" --ro-bind "$dotnet_root" "$dotnet_root" \
        --ro-bind "$(realpath "$here/../../..")" "$(realpath "$here/../../..")" "${keep[@]}" --bind "$WORK" "$WORK" \
        --ro-bind "$WORK/hosts" /etc/hosts "$here/mendelson.sh" || status=$?
    [ -z "${oft_bridge_pid:-}" ] || kill "$oft_bridge_pid" 2>/dev/null
    exit $status
fi

oft_bridge_in "$WORK"
cd "$WORK"
xvfb_pid= java_pid= peer_pid=
stop() {
    kill $peer_pid $java_pid $xvfb_pid 2>/dev/null || true
}
trap stop EXIT

xdo() { LD_LIBRARY_PATH="$XDOTOOL_ROOT/usr/lib/x86_64-linux-gnu" "$XDOTOOL_ROOT/usr/bin/xdotool" "$@"; }
click() { xdo mousemove "$1" "$2" click 1; sleep "${3:-3}"; }
# field <x> <y> <text>: replaces what a text field holds.
field() { click "$1" "$2"; xdo key ctrl+a; sleep 1; xdo type --delay 50 "$3"; sleep 3; }
shot() { "$FFMPEG" -nostdin -loglevel error -y -f x11grab -video_size 1600x1000 -i "$DISPLAY" -frames:v 1 "$WORK/$1.png"; }
waitfor() { # <seconds> <command...>
    local end=$((SECONDS + $1))
    shift
    until "$@"; do
        [ $SECONDS -lt $end ] || { echo "FAIL waited too long for: $*" >&2; shot failed || true; exit 1; }
        sleep 1
    done
}

# Test certificates: ofx is us, mendelson is mendelson's, intruder is a key neither side knows the other to hold. The two
# TLS certificates name the two sides.
certs="$WORK/certs"
for name in ofx mendelson intruder; do "$tools/make-as2-test-certificate.sh" $name "$certs" 2>/dev/null; done
for name in tls:ofx.test mendelson-tls:mendelson.test; do
    host=${name#*:}
    name=${name%:*}
    openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 30 -subj "/CN=$host" \
        -addext subjectAltName=DNS:$host -keyout "$certs/$name.key" -out "$certs/$name.pem" 2>/dev/null
done

# A fresh copy of mendelson. On its first start it takes its keys from these two keystores, which it opens with the
# password "test".
cp -r "$MENDELSON_HOME" "$WORK/app"
store="$WORK/app/certificates.p12"
tls_store="$WORK/app/jetty10/etc/keystore"
rm "$store" "$tls_store"
p12() { # <alias> <name> <file>
    openssl pkcs12 -export -name "$1" -inkey "$certs/$2.key" -in "$certs/$2.pem" -out "$3" -passout pass:test
}
keytool() { "$JAVA_HOME/bin/keytool" "$@" 2>/dev/null >/dev/null; }
p12 mendelson mendelson "$store"
p12 intruder intruder "$WORK/intruder.p12"
keytool -importkeystore -noprompt -srckeystore "$WORK/intruder.p12" -srcstorepass test -destkeystore "$store" -deststorepass test -deststoretype PKCS12
keytool -importcert -noprompt -alias ofx -file "$certs/ofx.pem" -keystore "$store" -storetype PKCS12 -storepass test
p12 mendelson-tls mendelson-tls "$tls_store"
keytool -importcert -noprompt -alias ofx-tls -file "$certs/tls.pem" -keystore "$tls_store" -storetype PKCS12 -storepass test

mkdir -p "$WORK/outgoing"
for name in m1 m2 m3 m4 m5; do
    { printf 'ISA*00*%s~\r\nGS*PO~\n' $name; head -c 200000 /dev/urandom; } > "$WORK/outgoing/$name.edi"
done

Xvfb "$DISPLAY" -screen 0 1600x1000x24 -nolisten tcp > "$WORK/xvfb.log" 2>&1 &
xvfb_pid=$!
for _ in $(seq 600); do
    xdo getmouselocation > /dev/null 2>&1 && break
    sleep 0.1
done
# Started as published, by its own launcher (its install guide names the start scripts), which takes java from PATH.
(
    cd "$WORK/app"
    PATH="$JAVA_HOME/bin:$PATH" exec sh ./mendelson_as2_start.sh
) > "$WORK/mendelson.log" 2>&1 &
java_pid=$!

"$DOTNET_ROOT/dotnet" "$MENDELSON_PEER_DLL" "$WORK" "$PART" > "$WORK/peer.log" 2>&1 &
peer_pid=$!
waitfor 120 test -e "$WORK/serving"
waitfor 400 grep -q 'startup in' "$WORK/mendelson.log"
sleep 10

# The partner window. Its two entries are the local station "mycompany" and the partner "mendelsontest"; the names stay,
# as they name mendelson's directories, and the AS2 identities become "mendelson" and "ofx".
# The partner window shows a green plus where the main window is grey; on a busy machine either takes a while to come and go.
partner_window() { [ "$("$FFMPEG" -nostdin -loglevel error -f x11grab -video_size 1600x1000 -i "$DISPLAY" -frames:v 1 -vf crop=1:1:329:160 \
    -f rawvideo -pix_fmt rgb24 - | od -An -tx1 | tr -d ' ')" = 006837 ]; }
no_partner_window() { ! partner_window; }
# A click made while the window is not ready yet is lost, so it is made again.
open_partners() { partner_window || click 451 160 8; partner_window; }
partners() { waitfor 120 open_partners; sleep 3; }
local_station() { click 369 240 2; }
remote_partner() { click 376 221 2; }
close_partners() { partner_window && click 1178 833 8; no_partner_window; }
ok() { waitfor 120 close_partners; sleep 3; }
misc_tab() { click 514 221; }
security_tab() { click 571 221 2; }
send_tab() { click 631 221 2; }
local_mdn_tab() { click 633 221 2; }
mdn_tab() { click 683 221 2; }
polling_tab() { click 769 221 2; }
receiver=http://ofx.test:14090/as2
secure_receiver=https://ofx.test:14091/as2

# choose <combo y> <entry>: opens a certificate list and clicks its entry. The certificates are listed by name: intruder (1),
# mendelson (2), ofx (3). Clicked rather than typed, so that a list slow to open cannot turn a key into the OK button.
choose() { click 1267 "$1" 3; click 1000 $(($1 + 5 + 20 * $2)) 2; }

partners
local_station; misc_tab; field 776 337 mendelson
security_tab
choose 274 2
choose 311 2
shot local-security
local_mdn_tab; field 930 261 http://mendelson.test:8080/as2/HttpReceiver
remote_partner; misc_tab; field 776 337 ofx
security_tab
# Both certificates of the partner are ofx's. Then SHA-256 and AES-256 CBC in place of SHA-1 and 3DES.
choose 274 3
choose 311 3
click 1267 346 3; click 858 410 2
click 1267 380 3; click 874 464 2
shot partner-security
send_tab; field 898 297 $receiver; click 678 532
shot partner-send
mdn_tab; click 509 368
polling_tab; field 649 342 2
# Kept as a record of what was set.
shot partner-polling; misc_tab; shot partner-misc; local_station; misc_tab; shot local-misc; local_mdn_tab; shot local-mdn
ok
shot configured
touch "$WORK/configured"
waitfor 300 test -e "$WORK/sent"

outbox="$WORK/app/messages/mendelsontest/outbox/mycompany"
# send <name>: has mendelson pick the file up from the partner's outbox and gives it time to finish with the receipt.
send() {
    mkdir -p "$outbox"
    cp "$WORK/outgoing/$1.edi" "$outbox/$1.edi.tmp"
    mv "$outbox/$1.edi.tmp" "$outbox/$1.edi"
    waitfor 90 test ! -e "$outbox/$1.edi"
    sleep 12
    shot "after-$1"
}

# mendelson sends, over HTTP (m1, m2), over HTTPS with a synchronous (m3) and a delayed receipt (m4), and last with the
# wrong key (m5). Each block below starts from the settings above or from the blocks before it.
runs() { [ $PART = all ] || [ $PART = "$1" ]; }
if runs receive-http; then
    send m1
    partners; remote_partner; mdn_tab; click 509 433; ok
    send m2
fi
if runs receive-https-sync; then
    partners; remote_partner; send_tab; field 898 297 $secure_receiver; mdn_tab; click 509 368; ok
    send m3
fi
if runs receive-https-async; then
    partners; local_station; local_mdn_tab; field 930 261 https://mendelson.test:8443/as2/HttpReceiver
    remote_partner; send_tab; field 898 297 $secure_receiver; mdn_tab; click 509 433; ok
    send m4
fi
if runs receive-wrong-signer; then
    partners; remote_partner; send_tab; field 898 297 $receiver; mdn_tab; click 509 368
    local_station; security_tab; choose 311 1; shot wrong-key; ok
    send m5
fi
touch "$WORK/peer-sent"

status=0
wait $peer_pid || status=$?
peer_pid=
grep -v '^  audit' "$WORK/peer.log"
# What it made of our receipts for its messages: it compares the integrity check and says so in its event log.
case $PART in all) expected=4 ;; receive-http) expected=2 ;; receive-https-*) expected=1 ;; *) expected=0 ;; esac
confirmed=$({ grep -rh 'The Message Integrity Code (MIC) matches' "$WORK/app/log" || true; } | wc -l)
if [ "$expected" = 0 ]; then
    :
elif [ "$confirmed" -ge "$expected" ]; then
    echo "ok   mendelson found the integrity check of $confirmed of our receipts to match"
else
    echo "FAIL mendelson confirmed $confirmed of $expected receipts"
    status=1
fi
grep -o 'mendelson opensource AS2 [0-9.]* build [0-9]*' "$WORK/mendelson.log" | head -n 1
exit $status
