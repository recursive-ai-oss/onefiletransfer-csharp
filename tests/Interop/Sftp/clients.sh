#!/usr/bin/env bash
# Drives OpenSSH's sftp, lftp or rclone, as a black box, against SftpServer.Listen (tests/Interop/SftpHost/Listen.cs) over
# SSH with a public-key login: upload, list, download, a resumed download where the client has one, rename, delete and a
# path that tries to leave the user's root. The user's files are on local disk or on the storage target that OFT_TARGET
# names (start a stand-in with ../target.sh, and set STORE_DLL to ../Store, built).
#
# Usage: tests/Interop/Sftp/clients.sh <openssh|lftp|rclone> <SftpHost.dll> <work directory>
#   <SftpHost.dll>  tests/Interop/SftpHost built with IncludeSftp=true
#   LFTP, RCLONE    the program, when it is not the one on the PATH
# Needs ssh, ssh-keygen and sftp. Nothing of the caller's SSH configuration, keys or known hosts is read or written.
set -u
umask 077
[ $# -eq 3 ] || { echo "usage: $0 <openssh|lftp|rclone> <SftpHost.dll> <work directory>" >&2; exit 64; }
client=$1
driver=$(realpath "$2")
mkdir -p "$3"
work=$(cd "$3" && pwd -P)
. "$(dirname "$0")/../target.sh"
rm -rf --one-file-system -- "$work/host" "$work/home"
rm -f "$work"/{host_key,client_key,client_key.pub,known_hosts,ssh_config,rclone.conf}
mkdir -p "$work/host/keys" "$work/home"
export HOME=$work/home
unset SSH_AUTH_SOCK
lftp=${LFTP:-lftp}
rclone=${RCLONE:-rclone}

ssh-keygen -q -t ed25519 -N '' -C interop -f "$work/client_key" || exit 1
cp "$work/client_key.pub" "$work/host/keys/sam"
server=
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; wait 2>/dev/null' EXIT
SFTPHOST_PASSWORD=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n') \
    dotnet "$driver" --listen --work "$work/host" --key "$work/host_key" >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 150); do [ -f "$work/host/server.env" ] && break; sleep 0.2; done
[ -f "$work/host/server.env" ] || { echo "the server did not start"; cat "$work/server.log"; exit 1; }
. "$work/host/server.env"
files=$work/host/files

cat >"$work/ssh_config" <<EOF
Host *
    Port $PORT
    User sam
    IdentityFile $work/client_key
    IdentitiesOnly yes
    IdentityAgent none
    UserKnownHostsFile $work/known_hosts
    GlobalKnownHostsFile /dev/null
    StrictHostKeyChecking accept-new
    BatchMode yes
EOF

failures=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; failures=$((failures + 1)); fi; }
at() { served "$files" sam "$1"; }
same() { cmp -s "$1" "$2"; }
head -c 12000000 /dev/urandom >"$work/new.bin"
head -c 1000000 /dev/urandom >"$work/secret"
store_put "$files" "$work/secret" other outside.bin
rm -f "$work/down.bin" "$work/stolen.bin"

# run <commands>: one session of the client, its output in out.log.
case $client in
    openssh)
        ssh -V 2>&1
        run() { printf '%s\n' "$1" | (cd "$work" && sftp -q -F "$work/ssh_config" -b - 127.0.0.1) >"$work/out.log" 2>&1; }
        mkdir_="mkdir dir" put="put new.bin dir/a.bin" list="ls -l dir" get="get dir/a.bin down.bin"
        resume="reget dir/a.bin down.bin" rename="rename dir/a.bin dir/b.bin" delete="rm dir/b.bin"
        escape="get ../other/outside.bin stolen.bin"
        ;;
    lftp)
        "$lftp" --version | head -n 1
        run() {
            printf '%s\n' "set cmd:fail-exit yes" "set net:max-retries 1" "set net:timeout 30" "set xfer:clobber yes" \
                "set sftp:auto-confirm yes" "set sftp:connect-program \"ssh -a -x -F $work/ssh_config\"" \
                "open -u sam, sftp://127.0.0.1:$PORT" "$1" >"$work/lftp.script"
            (cd "$work" && "$lftp" -f "$work/lftp.script") >"$work/out.log" 2>&1
        }
        mkdir_="mkdir dir" put="put new.bin -o dir/a.bin" list="cls -l dir/" get="get dir/a.bin -o down.bin"
        resume="get -c dir/a.bin -o down.bin" rename="mv dir/a.bin dir/b.bin" delete="rm dir/b.bin"
        escape="get ../other/outside.bin -o stolen.bin"
        ;;
    rclone)
        "$rclone" version | head -n 1
        printf '%s\n' "[s]" "type = sftp" "host = 127.0.0.1" "port = $PORT" "user = sam" "key_file = $work/client_key" \
            "shell_type = none" "md5sum_command = none" "sha1sum_command = none" >"$work/rclone.conf"
        run() { (cd "$work" && eval "\"$rclone\" --config \"$work/rclone.conf\" --retries 1 --low-level-retries 1 $1") >"$work/out.log" 2>&1; }
        mkdir_="mkdir s:dir" put="copyto new.bin s:dir/a.bin" list="lsl s:dir" get="copyto s:dir/a.bin down.bin"
        resume= rename="moveto s:dir/a.bin s:dir/b.bin" delete="deletefile s:dir/b.bin"
        escape="copyto s:../other/outside.bin stolen.bin"
        ;;
    *)
        echo "unknown client: $client" >&2
        exit 64
        ;;
esac

check "public-key login, create a directory" "run '$mkdir_' && [ -d \"\$(at dir)\" ]"
check "upload, 12 MB compared with what the server holds" "run '$put' && same '$work/new.bin' \"\$(at dir/a.bin)\""
check "list" "run '$list' && grep -q 'a\.bin' '$work/out.log'"
check "download" "run '$get' && same '$work/new.bin' '$work/down.bin'"
if [ -n "$resume" ]; then
    truncate -s 5000000 "$work/down.bin"
    check "resume a download" "run '$resume' && same '$work/new.bin' '$work/down.bin'"
fi
check "rename" "run '$rename' && [ ! -e \"\$(at dir/a.bin)\" ] && same '$work/new.bin' \"\$(at dir/b.bin)\""
check "delete" "run '$delete' && [ ! -e \"\$(at dir/b.bin)\" ]"
run "$escape"
check "another user's file is not reached through ../" "! same '$work/secret' '$work/stolen.bin'"

[ $failures -eq 0 ] && echo "all checks passed" || { echo "$failures checks FAILED"; tail -n 20 "$work/out.log"; }
exit $((failures > 0))
