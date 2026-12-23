#!/usr/bin/env bash
# Runs our clients against a server somebody else wrote, run as a black box on loopback, with the client's local side on
# local disk or on the storage target that OFT_TARGET names (start a stand-in with target.sh). ClientPeer makes the
# checks, reading the server's own disk.
#
# Usage: tests/Interop/client-peers.sh <vsftpd|sftp-server|rclone> <ClientPeer.dll> <work directory>
#   ONEFILETRANSFER_VSFTPD       what tools/fetch-vsftpd.sh printed (FTP over explicit TLS, anonymous login)
#   ONEFILETRANSFER_SFTP_SERVER  what tools/fetch-sftp-peers.sh printed (SFTP over the program's input and output)
#   RCLONE                       rclone, when it is not the one on the PATH ("rclone serve webdav" over TLS)
# Needs dotnet, openssl and python3.
set -u
umask 022
[ $# -eq 3 ] || { echo "usage: $0 <vsftpd|sftp-server|rclone> <ClientPeer.dll> <work directory>" >&2; exit 64; }
peer=$1
driver=$(realpath "$2")
mkdir -p "$3"
work=$(cd "$3" && pwd -P)
rm -rf --one-file-system -- "$work/served" "$work/client" "$work/empty"
mkdir -p "$work/served" "$work/client" "$work/empty"

free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}
listening() {
    for _ in $(seq 100); do
        (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    echo "the server did not start"
    cat "$work/server.log"
    exit 1
}
certificate() {
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
        -keyout "$work/key.pem" -out "$work/cert.pem" 2>"$work/openssl.log" || { cat "$work/openssl.log"; exit 1; }
}
server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; wait 2>/dev/null' EXIT

case $peer in
    vsftpd)
        vsftpd=${ONEFILETRANSFER_VSFTPD:?set it to what tools/fetch-vsftpd.sh printed}
        certificate
        port=$(free_port)
        passive=$((20000 + RANDOM % 9000))
        # vsftpd.conf(5) documents each option.
        cat >"$work/vsftpd.conf" <<EOF
listen=YES
listen_address=127.0.0.1
listen_port=$port
background=NO
run_as_launching_user=YES
anonymous_enable=YES
local_enable=NO
write_enable=YES
anon_upload_enable=YES
anon_mkdir_write_enable=YES
anon_other_write_enable=YES
anon_world_readable_only=NO
anon_umask=022
ftp_username=$(id -un)
anon_root=$work/served
secure_chroot_dir=$work/empty
pasv_min_port=$passive
pasv_max_port=$((passive + 11))
xferlog_enable=YES
vsftpd_log_file=$work/vsftpd.log
ssl_enable=YES
allow_anon_ssl=YES
force_anon_logins_ssl=YES
force_anon_data_ssl=YES
require_ssl_reuse=YES
rsa_cert_file=$work/cert.pem
rsa_private_key_file=$work/key.pem
ssl_ciphers=HIGH
EOF
        "$vsftpd" -v 0>&1 2>&1
        "$vsftpd" "$work/vsftpd.conf" >"$work/server.log" 2>&1 &
        server=$!
        listening "$port"
        dotnet "$driver" ftp "$work/client" "$work/served" "$port" "$work/cert.pem"
        ;;
    sftp-server)
        program=${ONEFILETRANSFER_SFTP_SERVER:?set it to what tools/fetch-sftp-peers.sh printed}
        dotnet "$driver" sftp "$work/client" "$work/served" "$program"
        ;;
    rclone)
        rclone=${RCLONE:-rclone}
        certificate
        port=$(free_port)
        "$rclone" version | head -n 1
        export PEER_PASSWORD=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
        HOME=$work/client "$rclone" --config "$work/rclone.conf" serve webdav "$work/served" --addr "127.0.0.1:$port" \
            --cert "$work/cert.pem" --key "$work/key.pem" --user alice --pass "$PEER_PASSWORD" >"$work/server.log" 2>&1 &
        server=$!
        listening "$port"
        dotnet "$driver" webdav "$work/client" "$work/served" "https://localhost:$port/" "$work/cert.pem"
        ;;
    *)
        echo "unknown peer: $peer" >&2
        exit 64
        ;;
esac
