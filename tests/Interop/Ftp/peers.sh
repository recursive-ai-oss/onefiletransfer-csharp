#!/usr/bin/env bash
# Runs our FTP client against an FTP server somebody else wrote, run as a black box on loopback: explicit FTPS with PROT P
# (and implicit where the server has it), passive mode, upload, list, download, resumed transfers that a dropped network cut,
# rename, delete, a refused login, "../" escapes, and whether data connections resume the TLS session. PeerServers.cs makes
# the checks, reading the server's own disk.
#
# Usage: tests/Interop/Ftp/peers.sh <pure-ftpd | filezilla-server> [work directory]
#   PURE_FTPD_ROOT         what tools/fetch-pure-ftpd.sh printed
#   FILEZILLA_SERVER_ROOT  what tools/fetch-filezilla-server.sh printed
#   INTEROP_FTP_DLL        this project, built; built into the work directory when not set
# Needs dotnet, openssl and python3; Pure-FTPd also needs unshare with a range of subordinate user ids (/etc/subuid), since
# it has to believe it is root; FileZilla Server needs bwrap, which keeps it away from your home directory.
set -u
umask 022

peer=${1:?usage: $0 <pure-ftpd | filezilla-server> [work directory]}
here=$(cd "$(dirname "$0")" && pwd)
work=${2:-${TMPDIR:-/tmp}/ftp-peers-$peer}
mkdir -p "$work"
work=$(cd "$work" && pwd -P)

# Deletes what an earlier run left, and only when nothing is mounted under it. Pure-FTPd's users own files under ids that
# only exist in a user namespace, so it is done in one.
remove() {
    local path=$1
    [ -e "$path" ] || return 0
    if P="$path" awk '$5 == ENVIRON["P"] || index($5, ENVIRON["P"] "/") == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo; then
        echo "something is mounted under $path: nothing was deleted" >&2
        exit 1
    fi
    if [ "$peer" = pure-ftpd ]; then
        unshare --user --map-root-user --map-auto rm -rf --one-file-system -- "$path"
    else
        rm -rf --one-file-system -- "$path"
    fi
}

driver=${INTEROP_FTP_DLL:-}
if [ -z "$driver" ]; then
    ONEFILETRANSFER_ARTIFACTS=$work/artifacts dotnet build "$here/OneFileTransfer.Interop.Ftp.csproj" -v quiet -clp:NoSummary >"$work/build.log" 2>&1 \
        || { cat "$work/build.log"; exit 1; }
    driver=$(find "$work/artifacts" -name '*.Interop.Ftp.dll' -path '*bin*' | head -n 1)
fi
driver=$(realpath "$driver")

free_ports() {
    python3 - "$1" <<'EOF'
import random, socket, sys
count = int(sys.argv[1])
while True:
    first = random.randrange(20000, 30000)
    try:
        sockets = []
        for port in range(first, first + count):
            for address in ('127.0.0.1', '127.0.0.2'):
                s = socket.socket()
                sockets.append(s)
                s.bind((address, port))
        print(first)
        break
    except OSError:
        pass
EOF
}
listening() {
    for _ in $(seq 100); do
        (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

server=
stop() {
    # unshare ignores TERM while its child runs; killing it outright takes the whole process namespace with it.
    local signal=TERM
    [ "$peer" = pure-ftpd ] && signal=KILL
    [ -n "$server" ] && kill -s "$signal" "$server" 2>/dev/null && wait "$server" 2>/dev/null
    server=
}
trap stop EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log" \
    || { cat "$work/openssl.log"; exit 1; }
chmod 644 "$work/key.pem"
password=$(openssl rand -hex 16)
failures=0

# run <label> <user's root on disk> <port> <implicit port> <first passive port>
run() {
    mkdir -p "$work/$1"
    PEER_PASSWORD=$password dotnet "$driver" --peer "$1" --user tester --root "$2" --work "$work/$1" --ca "$work/cert.pem" \
        --port "$3" --implicit-port "$4" --passive "$5" --passive-count 10 || failures=$((failures + 1))
}

case $peer in
pure-ftpd)
    root=$(cd "${PURE_FTPD_ROOT:?set it to what tools/fetch-pure-ftpd.sh printed}" && pwd -P)
    ftpd=$root/usr/sbin/pure-ftpd
    # The default overwrites a file in place; with --notruncate the old file stays until the upload is complete.
    for variant in default notruncate; do
        extra=()
        [ "$variant" = notruncate ] && extra=(--notruncate)
        data=$work/server-$variant
        remove "$data"
        remove "$work/pure-ftpd-$variant"
        mkdir -p "$data/home"
        printf '%s\n%s\n' "$password" "$password" \
            | "$root/usr/bin/pure-pw" useradd tester -f "$data/passwd" -u 1000 -g 1000 -d "$data/home" >"$work/pure-pw.log" 2>&1 \
            && "$root/usr/bin/pure-pw" mkdb "$data/users.pdb" -f "$data/passwd" >>"$work/pure-pw.log" 2>&1 \
            || { cat "$work/pure-pw.log"; exit 1; }
        unshare --user --map-root-user --map-auto chown -R 1000:1000 "$data/home" || exit 1
        port=$(free_ports 1)
        passive=$(free_ports 10)
        unshare --user --map-root-user --map-auto --mount --pid --fork --kill-child \
            "$ftpd" -4 -S "127.0.0.1,$port" -p "$passive:$((passive + 9))" -l "puredb:$data/users.pdb" -E -A -H -f none \
            --tls 3 -2 "$work/cert.pem,$work/key.pem" -O "clf:$data/transfers.log" "${extra[@]}" >"$work/pure-ftpd-$variant.log" 2>&1 &
        server=$!
        listening "$port" || { echo "Pure-FTPd did not start"; cat "$work/pure-ftpd-$variant.log"; exit 1; }
        # It names no version; the package does (tools/fetch-pure-ftpd.sh).
        greeting=$(exec 3<>"/dev/tcp/127.0.0.1/$port" && head -n 1 <&3)
        echo "Pure-FTPd 1.0.50 (greeting: ${greeting%$'\r'}), $variant, virtual user with a password, TLS required for control and data"
        run "pure-ftpd-$variant" "$data/home" "$port" 0 "$passive"
        stop
    done
    ;;
filezilla-server)
    root=$(cd "${FILEZILLA_SERVER_ROOT:?set it to what tools/fetch-filezilla-server.sh printed}" && pwd -P)
    bin=$root/opt/filezilla-server/bin
    data=$work/server
    remove "$data"
    remove "$work/filezilla-server"
    mkdir -p "$data"/{home,config,files}
    # Only the system, the server itself and this run's folder exist for it: no home directory of yours.
    sandbox=(bwrap --die-with-parent --unshare-pid --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin
        --symlink usr/lib /lib --symlink usr/lib64 /lib64 --ro-bind /etc /etc --proc /proc --dev /dev --tmpfs /tmp
        --ro-bind "$root" "$root" --bind "$data" "$data" --setenv HOME "$data/home" --unsetenv DBUS_SESSION_BUS_ADDRESS)
    "${sandbox[@]}" "$bin/filezilla-server" --version 2>&1 | head -n 1
    # It writes its default configuration, which is then edited.
    "${sandbox[@]}" timeout 30 "$bin/filezilla-server" --config-dir "$data/config" --write-config >"$work/filezilla-server-config.log" 2>&1
    [ -f "$data/config/settings.xml" ] || { cat "$work/filezilla-server-config.log"; exit 1; }
    hash=$(printf '%s\n' "$password" | "${sandbox[@]}" "$bin/filezilla-server-crypt" password)
    port=$(free_ports 1)
    implicit=$(free_ports 1)
    admin=$(free_ports 1)
    passive=$(free_ports 10)
    python3 - "$data" "$work" "$port" "$implicit" "$admin" "$passive" "$hash" <<'EOF' || exit 1
import re, sys
from xml.sax.saxutils import escape
data, work, port, implicit, admin, passive, hash = sys.argv[1:]
def edit(text, pattern, replacement, count=1):
    text, made = re.subn(pattern, lambda m: replacement, text, count=count, flags=re.S)
    assert made, pattern
    return text
path = data + '/config/settings.xml'
settings = open(path).read()
listeners = ''.join(f'<listener enabled="true"><address>127.0.0.1</address><port>{p}</port><tls_mode>{m}</tls_mode></listener>'
                    for p, m in ((port, 2), (implicit, 1)))
ftp = re.search(r'<ftp_server>.*?</ftp_server>', settings, re.S).group(0)
new = edit(ftp, r'<listener .*</listener>', listeners)
new = edit(new, r'<session>\s*(<!--[^>]*-->\s*)?<pasv>.*?</pasv>', f'<session><pasv><port_range><min>{passive}</min><max>{int(passive) + 9}</max></port_range></pasv>')
for tag, file in (('key', 'key.pem'), ('certs', 'cert.pem')):
    pem = escape(open(f'{work}/{file}').read())
    new = edit(new, rf'<{tag} type="blob".*?</{tag}>', f'<{tag} type="blob" base64="false">{pem}</{tag}>')
settings = settings.replace(ftp, new)
settings = edit(settings, r'<local_port>\d+</local_port>', f'<local_port>{admin}</local_port>')
open(path, 'w').write(settings)

values = dict(re.findall(r'--password\.(\w+)=(\S+)', hash))
path = data + '/config/users.xml'
users = open(path).read()
user = (f'<user name="tester" enabled="true"><mount_point tvfs_path="/" access="1" native_path="" new_native_path="{data}/files/tester" recursive="2" flags="0" />'
        f'<password index="1"><hash>{values["hash"]}</hash><salt>{values["salt"]}</salt><iterations>{values["iterations"]}</iterations></password>'
        '<methods>password</methods></user>')
open(path, 'w').write(edit(users, r'</filezilla>', user + '</filezilla>'))
EOF
    mkdir -p "$data/files/tester"
    "${sandbox[@]}" "$bin/filezilla-server" --config-dir "$data/config" >"$work/filezilla-server.log" 2>&1 &
    server=$!
    listening "$port" && listening "$implicit" || { echo "FileZilla Server did not start"; cat "$work/filezilla-server.log"; exit 1; }
    run filezilla-server "$data/files/tester" "$port" "$implicit" "$passive"
    stop
    ;;
*)
    echo "unknown server $peer" >&2
    exit 64
    ;;
esac
[ $failures -eq 0 ] || echo "$failures runs FAILED" >&2
exit $((failures > 0))
