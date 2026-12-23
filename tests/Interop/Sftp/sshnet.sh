#!/usr/bin/env bash
# Drives SSH.NET, as a black box, against SftpServer.Listen (tests/Interop/SftpHost/Listen.cs) with a user on local disk:
# password and public-key logins, transfers, resumed transfers that a dropped network cut, rename, delete, a refused login
# and "../" escapes. SshNetClient/Program.cs makes the checks.
#
# Usage: tests/Interop/Sftp/sshnet.sh [work directory]
#   STORE_DLL         tests/Interop/Store, built, for a target other than local disk (start one with ../target.sh)
#   SSHNET_PACKAGES   what tools/fetch-sshnet.sh printed
#   INTEROP_SFTP_HOST tests/Interop/SftpHost built with IncludeSftp=true; built into the work directory when not set, which
#                     needs a package source that has OneSsh (RestoreAdditionalProjectSources)
# Needs dotnet and ssh-keygen.
set -u
umask 077

here=$(cd "$(dirname "$0")" && pwd)
work=${1:-${TMPDIR:-/tmp}/sftp-sshnet}
mkdir -p "$work"
work=$(cd "$work" && pwd -P)
packages=$(cd "${SSHNET_PACKAGES:?set it to what tools/fetch-sshnet.sh printed}" && pwd -P)
rm -rf --one-file-system -- "$work/host" "$work/client"
rm -f "$work/host_key" "$work/client_key" "$work/client_key.pub"
mkdir -p "$work/host/keys" "$work/client"

driver=${INTEROP_SFTP_HOST:-}
if [ -z "$driver" ]; then
    IncludeSftp=true ONEFILETRANSFER_ARTIFACTS=$work/artifacts dotnet build "$here/../SftpHost/SftpHost.csproj" -v quiet -clp:NoSummary \
        >"$work/build-host.log" 2>&1 || { cat "$work/build-host.log"; exit 1; }
    driver=$(find "$work/artifacts" -name SftpHost.dll -path '*bin*' | head -n 1)
fi
# The client is restored from the fetched folder alone, with a package cache of its own, so the pinned files are what runs.
NUGET_PACKAGES=$work/nuget ONEFILETRANSFER_ARTIFACTS=$work/client-build RestoreAdditionalProjectSources= \
    dotnet build "$here/SshNetClient/SshNetClient.csproj" --source "$packages" -v quiet -clp:NoSummary >"$work/build-client.log" 2>&1 \
    || { cat "$work/build-client.log"; exit 1; }
client=$(find "$work/client-build" -name SshNetClient.dll -path '*bin*' | head -n 1)

ssh-keygen -q -t ed25519 -N '' -C interop -f "$work/client_key" || exit 1
cp "$work/client_key.pub" "$work/host/keys/sam"

server=
stop() { [ -n "$server" ] && kill "$server" 2>/dev/null && wait "$server" 2>/dev/null; }
trap stop EXIT
export SFTPHOST_PASSWORD=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
dotnet "$driver" --listen --work "$work/host" --key "$work/host_key" >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 150); do [ -f "$work/host/server.env" ] && break; sleep 0.2; done
[ -f "$work/host/server.env" ] || { echo "the server did not start"; cat "$work/server.log"; exit 1; }
set -a
. "$work/host/server.env"
set +a

dotnet "$client" "$work/host" "$work/client" "$work/client_key"
result=$?

# The server announces an upload once, when it is committed, and never for one that was cut. Uploads: two logins, the file
# for the download check, and an old and a resumed new file for each of the two resume checks.
announced=$(grep -c '^upload user=sam ' "$work/server.log")
if [ "$announced" -eq 7 ]; then
    echo "ok   one upload event for each committed upload, none for a cut one: $announced"
else
    echo "FAIL upload events: $announced, not 7"
    grep '^upload ' "$work/server.log"
    result=1
fi
exit $result
