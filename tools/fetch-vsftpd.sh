#!/bin/sh
# Fetches vsftpd for the interoperability tests and prints the path of its binary. It is run as a black box.
# Usage: tools/fetch-vsftpd.sh <directory>   (x86-64 Linux)
set -eu
version=3.0.5-0.4
sha256=92d369be2bb868acfb5cf3c6c6e740166b00cd81d6b170d42a392114065a99a9
deb=vsftpd_${version}_amd64.deb
dir=${1:?usage: $0 <directory>}
mkdir -p "$dir"
cd "$dir"
[ -f "$deb" ] || curl -fsSL -o "$deb" "http://archive.ubuntu.com/ubuntu/pool/main/v/vsftpd/$deb"
echo "$sha256  $deb" | sha256sum -c --quiet -
dpkg -x "$deb" root
echo "$PWD/root/usr/sbin/vsftpd"
