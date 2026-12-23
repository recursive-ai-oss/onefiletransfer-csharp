#!/usr/bin/env bash
# Drives Cyberduck's command line tool, duck, as a black box, against this library's FTPS, SFTP and WebDAV servers, each
# serving local disk or the storage target that OFT_TARGET names (start a stand-in with ../target.sh): login, transfers, resumed transfers that a dropped network cut, rename, delete, a refused login and
# paths that try to leave the user's root. Every upload is checked against what the server holds.
#
# Usage: tests/Interop/WebDav/duck.sh [work directory] [ftps] [sftp] [webdav]
#   DUCK_ROOT          what tools/fetch-duck.sh printed
#   INTEROP_FTP_DLL    tests/Interop/Ftp, built (it serves FTPS, and relays the FTPS and WebDAV connections it cuts)
#   INTEROP_WEBDAV_DLL tests/Interop/WebDav, built
#   INTEROP_SFTP_HOST  tests/Interop/SftpHost, built with IncludeSftp=true
#   STORE_DLL          tests/Interop/Store, built, for a target other than local disk
# A project not given is built into the work directory; SftpHost then needs a package source that has OneSsh
# (RestoreAdditionalProjectSources).
# Needs dotnet, bwrap, openssl, python3 and keytool (any Java's).
#
# duck is a Java program and finds the home directory from the account, whatever HOME says. So it runs under bwrap, where
# only the system, the package itself and the work directory exist, with a directory of this run in place of the home.
set -u
umask 077

work=${1:-${TMPDIR:-/tmp}/duck-interop}
[ $# -gt 0 ] && shift
protocols=${*:-ftps sftp webdav}
mkdir -p "$work"
work=$(cd "$work" && pwd -P)
duck_root=$(cd "${DUCK_ROOT:?set it to what tools/fetch-duck.sh printed}" && pwd -P)
here=$(cd "$(dirname "$0")" && pwd)
. "$here/../target.sh"
# driver <variable's value> <project> <assembly>: the built assembly, building it into the work directory when none is given.
driver() {
    if [ -n "$1" ]; then realpath "$1"; return; fi
    ONEFILETRANSFER_ARTIFACTS=$work/artifacts dotnet build "$here/../$2" -v quiet -clp:NoSummary >"$work/build.log" 2>&1 \
        || { cat "$work/build.log" >&2; return 1; }
    find "$work/artifacts" -name "$3" -path '*bin*' | head -n 1
}
ftp_dll=$(driver "${INTEROP_FTP_DLL:-}" Ftp/OneFileTransfer.Interop.Ftp.csproj '*.Interop.Ftp.dll') || exit 1
account_home=$(getent passwd "$(id -u)" | cut -d: -f6)
MiB=1048576

for left in home share dav sftp local; do
    if P="$work/$left" awk '$5 == ENVIRON["P"] || index($5, ENVIRON["P"] "/") == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo; then
        echo "something is mounted under $work/$left: nothing was deleted" >&2
        exit 1
    fi
    rm -rf --one-file-system -- "$work/$left"
done
mkdir -p "$work"/{home,share,dav,sftp,local}
rm -f "$work/trust" "$work/launcher-crashes"

pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null; done
    wait 2>/dev/null
}
trap cleanup EXIT
waitfor() {
    for _ in $(seq 150); do eval "$1" && return 0; sleep 0.2; done
    return 1
}
random_hex() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
free_ports() {
    python3 -c '
import random, socket
while True:
    first = random.randrange(20000, 30000)
    held = []
    try:
        for port in range(first, first + 10):
            for address in ("127.0.0.1", "127.0.0.2"):
                held.append(socket.socket())
                held[-1].bind((address, port))
        print(first)
        break
    except OSError:
        pass'
}

password=$(random_hex)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1,IP:127.0.0.2 -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log" || exit 1
cp "$duck_root/opt/duck/lib/runtime/lib/security/cacerts" "$work/trust"
chmod u+w "$work/trust"
trust() { keytool -importcert -noprompt -keystore "$work/trust" -storepass changeit -alias "$1" -file "$2" >/dev/null 2>&1; }
trust ftps "$work/cert.pem" || { echo "keytool could not add the test certificate"; exit 1; }

dav_port=0
if [[ " $protocols " == *" webdav "* ]]; then
    dav_dll=$(driver "${INTEROP_WEBDAV_DLL:-}" WebDav/OneFileTransfer.Interop.WebDav.csproj '*.Interop.WebDav.dll') || exit 1
    dotnet "$dav_dll" --desktop --work "$work/dav" --minutes 20 >"$work/dav.log" 2>&1 &
    pids+=($!)
    waitfor "grep -q '^password ' '$work/dav/share.txt' 2>/dev/null" || { echo "the WebDAV server did not start"; cat "$work/dav.log"; exit 1; }
    dav_port=$(awk '$1 == "port" { print $2 }' "$work/dav/share.txt")
    dav_password=$(awk '$1 == "password" { print $2; exit }' "$work/dav/share.txt")
    trust webdav "$work/dav/test-certificate.pem" || exit 1
fi
if [[ " $protocols " == *" ftps "* || " $protocols " == *" webdav "* ]]; then
    PEER_PASSWORD=$password dotnet "$ftp_dll" --share "$work/share" --cert "$work/cert.pem" --key "$work/key.pem" \
        --passive "$(free_ports)" --also-relay "$dav_port" >"$work/ftp.log" 2>&1 &
    pids+=($!)
    waitfor "[ -f '$work/share/server.env' ]" || { echo "the FTPS server did not start"; cat "$work/ftp.log"; exit 1; }
    . "$work/share/server.env"
    ftps_port=$PORT ftps_relay=$RELAY_PORT dav_relay=$OTHER_RELAY_PORT
fi
if [[ " $protocols " == *" sftp "* ]]; then
    sftp_dll=$(IncludeSftp=true driver "${INTEROP_SFTP_HOST:-}" SftpHost/SftpHost.csproj SftpHost.dll) || exit 1
    SFTPHOST_PASSWORD=$password dotnet "$sftp_dll" --listen --work "$work/sftp" --key "$work/host_key" \
        >"$work/sftp.log" 2>&1 &
    pids+=($!)
    waitfor "[ -f '$work/sftp/server.env' ]" || { echo "the SFTP server did not start"; cat "$work/sftp.log"; exit 1; }
    . "$work/sftp/server.env"
    sftp_port=$PORT sftp_relay=$RELAY_PORT
fi

sandbox=(bwrap --die-with-parent --unshare-pid --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind /etc /etc --proc /proc --dev /dev --tmpfs /tmp
    --ro-bind "$duck_root/opt/duck" /opt/duck --bind "$work" "$work" --bind "$work/home" "$account_home"
    --setenv HOME "$account_home" --unsetenv DBUS_SESSION_BUS_ADDRESS
    --setenv JAVA_TOOL_OPTIONS "-Djavax.net.ssl.trustStore=$work/trust -Djavax.net.ssl.trustStorePassword=changeit")
# duck <arguments>: its transcript, one line per step, in $work/duck.log (replaced) and $work/duck-<protocols>.log (kept).
duck() {
    local status attempt
    for attempt in $(seq 200); do
        timeout 120 "${sandbox[@]}" /opt/duck/bin/duck -y --nokeychain --verbose --retry 0 "$@" </dev/null >"$work/duck.raw" 2>&1
        status=$?
        # Seen with duck 9.7.0 on a 32-core Linux 7.0 machine: more than half of the starts end in a segmentation fault before
        # it has printed anything. Only a run that died without a word of its own is started again, and counted.
        [ $status -eq 139 ] && ! grep -qvE '^(Picked up .*)?$' "$work/duck.raw" || break
        echo crash >>"$work/launcher-crashes"
    done
    sed 's/\x1b[78]/\n/g; s/\r/\n/g' "$work/duck.raw" | grep -v '^\s*$' >"$work/duck.log"
    { echo "== duck $*"; cat "$work/duck.log"; echo "== exit $status"; } | sed "s/$password/****/g; s/${dav_password:-$password}/****/g" >>"$transcript"
    return $status
}
transcript=$work/duck-$(echo $protocols | tr " " -).log
: >"$transcript"
duck --version >/dev/null
echo "duck: $(grep -m1 -o 'Cyberduck [0-9.]* ([0-9]*)' "$work/duck.raw")"

failures=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failures=$((failures + 1)); }
check() { if eval "$2"; then ok "$1"; else fail "$1"; fi; }
same() { cmp -s "$1" "$2"; }
new_file() { head -c "$2" /dev/urandom >"$1"; }
last() { grep -vE '^(Picked up|\[|[<>] )' "$work/duck.log" | grep -iE 'fail|denied|cannot|error|invalid|not ' | head -n 1 | cut -c1-160; }
# describe <file> <old> <new>
describe() {
    local size
    size=$(stat -c %s "$1" 2>/dev/null) || { echo "no file"; return; }
    if same "$1" "$3"; then echo "$size bytes, the new file"
    elif same "$1" "$2"; then echo "$size bytes, the old file, unchanged"
    elif cmp -s -n "$size" "$1" "$3"; then echo "$size bytes, the start of the new file"
    elif cmp -s -n "$size" "$1" "$2"; then echo "$size bytes, the start of the old file"
    else echo "$size bytes, NEITHER the old nor the new file nor the start of one (contents mixed)"
    fi
}

local_dir=$work/local
new_file "$local_dir/new.bin" $((12 * MiB))

for protocol in $protocols; do
    case $protocol in
        ftps)
            user=alice secret=$password files=$work/share/files/alice cut=$work/share/cut
            base=ftps://localhost:$ftps_port relay=ftps://127.0.0.2:$ftps_relay
            mode="explicit FTPS, passive" ;;
        sftp)
            user=sam secret=$password files=$work/sftp/files/sam cut=$work/sftp/cut
            base=sftp://127.0.0.1:$sftp_port relay=sftp://127.0.0.1:$sftp_relay
            mode="SFTP" ;;
        webdav)
            user=alice secret=$dav_password files=$work/dav/data/alice cut=$work/share/cut
            base=davs://localhost:$dav_port relay=davs://localhost:$dav_relay
            mode="WebDAV over TLS" ;;
        *) echo "unknown protocol $protocol" >&2; exit 64 ;;
    esac
    echo "== $protocol: $mode, password login, duck as the client of our server, ${OFT_TARGET:-local} target"
    login=(--username "$user" --password "$secret")
    at() { served "${files%/*}" "$user" "$1"; }

    duck "${login[@]}" --mkdir "$base/dir/"
    check "create directory" "[ -d '$(at dir)' ]"
    duck "${login[@]}" --upload "$base/dir/a.bin" "$local_dir/new.bin"
    check "upload: 12 MiB, bytes compared on the server" "same '$local_dir/new.bin' '$(at dir/a.bin)'"
    duck "${login[@]}" --longlist "$base/dir/"
    check "list" "grep -q 'a\.bin' '$work/duck.log'"
    rm -f "$local_dir/down.bin"
    duck "${login[@]}" --download "$base/dir/a.bin" "$local_dir/down.bin"
    check "download: bytes compared" "same '$local_dir/new.bin' '$local_dir/down.bin'"
    duck "${login[@]}" --move "$base/dir/a.bin" "$base/dir/b.bin"
    check "rename" "[ ! -e '$(at dir/a.bin)' ] && same '$local_dir/new.bin' '$(at dir/b.bin)'"
    duck "${login[@]}" --delete "$base/dir/b.bin"
    check "delete" "[ ! -e '$(at dir/b.bin)' ]"

    # Download cut part way, onto an existing longer file, then resumed.
    duck "${login[@]}" --upload "$base/whole.bin" "$local_dir/new.bin"
    new_file "$local_dir/old.bin" $((16 * MiB))
    cp "$local_dir/old.bin" "$local_dir/over.bin"
    echo "down $((4 * MiB))" >"$cut"
    duck "${login[@]}" --existing overwrite --download "$relay/whole.bin" "$local_dir/over.bin"
    check "the download was cut (duck exit $?)" "[ ! -e '$cut' ]"
    echo "note after the cut the local file is $(describe "$local_dir/over.bin" "$local_dir/old.bin" "$local_dir/new.bin")"
    duck "${login[@]}" --existing resume --download "$relay/whole.bin" "$local_dir/over.bin"
    check "download resumed after a cut, over an existing longer local file: the local file is $(describe "$local_dir/over.bin" "$local_dir/old.bin" "$local_dir/new.bin")" \
        "same '$local_dir/over.bin' '$local_dir/new.bin'"

    # Upload cut part way, over an existing file, longer than the new one or shorter than the point of the cut.
    # longer: the old file is longer than the new one. shorter: it is shorter than the point of the cut. between: it is
    # shorter than the new file and longer than what arrived before the cut.
    for kind in longer:16:5 shorter:2:6 between:8:3; do
        IFS=: read -r name old_mib cut_mib <<<"$kind"
        new_file "$local_dir/old-$name" $((old_mib * MiB))
        new_file "$local_dir/new-$name" $((12 * MiB))
        duck "${login[@]}" --upload "$base/over-$name.bin" "$local_dir/old-$name"
        same "$local_dir/old-$name" "$(at over-$name.bin)" || fail "could not put the old file there"
        echo "up $((cut_mib * MiB))" >"$cut"
        duck "${login[@]}" --existing overwrite --upload "$relay/over-$name.bin" "$local_dir/new-$name"
        check "the upload was cut (duck exit $?)" "[ ! -e '$cut' ]"
        sleep 3
        echo "note after the cut the file on the server is $(describe "$(at over-$name.bin)" "$local_dir/old-$name" "$local_dir/new-$name")"
        duck "${login[@]}" --existing resume --upload "$relay/over-$name.bin" "$local_dir/new-$name"
        status=$?
        state=$(describe "$(at over-$name.bin)" "$local_dir/old-$name" "$local_dir/new-$name")
        what="upload resumed after a cut, over an existing file ($name)"
        if same "$(at over-$name.bin)" "$local_dir/new-$name"; then
            ok "$what, duck exit $status: the file on the server is $state"
        elif same "$(at over-$name.bin)" "$local_dir/old-$name" && grep -qE 'Transfer incomplete|Connection failed|^Upload .* failed' "$work/duck.log"; then
            # Safe, not resumed: duck gave up and the old file is whole.
            ok "$what, not resumed and nothing changed, duck exit $status: $(grep -m1 -E '^< HTTP/1.1 400|^< [45][0-9][0-9] |Connection failed|Resume |\. failed|Unexpected' "$work/duck.log" | cut -c1-150)"
        else
            fail "$what, duck exit $status: the file on the server is $state"
        fi
    done

    duck --username "$user" --password not-the-password --list "$base/"
    status=$?
    check "denied login (wrong password), duck exit $status: $(grep -m1 -iE 'login failed|^Login ' "$work/duck.log")" \
        "[ $status -ne 0 ] && grep -qi 'login failed' '$work/duck.log'"

    # A file of another user, beside this one's root. duck resolves "../" itself before it sends a path, so the server is also asked with
    # the Windows form, which duck sends as it is.
    new_file "$local_dir/secret" 1024
    store_put "${files%/*}" "$local_dir/secret" other outside.bin
    outside() { served "${files%/*}" other outside.bin; }
    rm -f "$local_dir/stolen.bin"
    duck "${login[@]}" --download "$base/../other/outside.bin" "$local_dir/stolen.bin"
    check "../ download: nothing from outside the root arrives (duck exit $?)" "! same '$local_dir/stolen.bin' '$local_dir/secret'"
    duck "${login[@]}" --upload "$base/../other/outside.bin" "$local_dir/new.bin"
    check "../ upload: the file outside the root is unchanged (duck exit $?)" "same '$(outside)' '$local_dir/secret'"
    for direction in download upload; do
        rm -f "$local_dir/stolen.bin"
        if [ $direction = download ]; then
            duck "${login[@]}" --download "$base/..\\other\\outside.bin" "$local_dir/stolen.bin"
        else
            duck "${login[@]}" --upload "$base/..\\other\\outside.bin" "$local_dir/new.bin"
        fi
        status=$?
        seen=$(grep -E '^< (HTTP/1.1 4|5[0-9][0-9] )' "$work/duck.log" | grep -v ' 405 ' | tail -n 1 | cut -c3-)
        check "..\\ $direction refused by the server (duck exit $status): ${seen:-$(last)}" \
            "{ [ $status -ne 0 ] || grep -q '^< 5' '$work/duck.log'; } && same '$(outside)' '$local_dir/secret' && [ ! -e '$local_dir/stolen.bin' ] && ! store_ls '${files%/*}' $user | grep -qF 'outside'"
    done
done

[ -f "$work/launcher-crashes" ] && echo "note duck's launcher crashed and was started again $(wc -l <"$work/launcher-crashes") times"
[ $failures -eq 0 ] && echo "all checks passed" || echo "$failures checks FAILED"
exit $((failures > 0))
