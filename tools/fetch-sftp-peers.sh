#!/usr/bin/env bash
# Unpacks OpenSSH's sftp-server from the Ubuntu package, pinned, for the client tests. Nothing is installed.
# Usage: fetch-sftp-peers.sh <directory>   then set ONEFILETRANSFER_SFTP_SERVER to the path it prints.
set -euo pipefail
version=1:10.2p1-2ubuntu3.8
sha256=8093b5bbc911802f946069953640796ecc40234cf25aea3892f0b05304908ed4
dir=${1:?usage: fetch-sftp-peers.sh <directory>}
mkdir -p "$dir"
cd "$dir"
deb=$(ls openssh-sftp-server_*_amd64.deb 2>/dev/null || true)
if [ -z "$deb" ]; then
  apt-get download "openssh-sftp-server=$version"
  deb=$(ls openssh-sftp-server_*_amd64.deb)
fi
echo "$sha256  $deb" | sha256sum -c --quiet -
dpkg -x "$deb" root
echo "$PWD/root/usr/lib/openssh/sftp-server"
