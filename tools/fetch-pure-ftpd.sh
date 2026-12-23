#!/usr/bin/env bash
# Fetches Pure-FTPd from the Ubuntu packages, pinned, for the interoperability checks. Nothing is installed; it is run as a
# black box.
# Usage: tools/fetch-pure-ftpd.sh <directory>   (x86-64 Linux); then set PURE_FTPD_ROOT to the path it prints.
set -euo pipefail
dest=${1:?usage: fetch-pure-ftpd.sh <directory>}
mkdir -p "$dest/packages" "$dest/root"
dest=$(cd "$dest" && pwd)
pool=http://archive.ubuntu.com/ubuntu/pool/universe/p/pure-ftpd

# fetch <url> <sha256>
fetch() {
    local file=$dest/packages/${1##*/}
    [ -f "$file" ] || curl -q --fail --location --silent --show-error --output "$file" "$1"
    echo "$2  $file" | sha256sum --check --quiet
    dpkg -x "$file" "$dest/root"
}

fetch "$pool/pure-ftpd_1.0.50-2.2build4_amd64.deb" ffdb231e4890ba660637ca45c399c8620f576a848eac30a94df69725fded188f
fetch "$pool/pure-ftpd-common_1.0.50-2.2build4_all.deb" 1ac975fb011e63ffd9c3c3b06eb6816da446e25d947514e4e083625241e35b4c
echo "$dest/root"
