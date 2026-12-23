#!/usr/bin/env bash
# Fetches davfs2 and the neon library it uses from the Ubuntu packages, pinned, for the interoperability checks. Nothing
# is installed; it is run as a black box.
# Usage: tools/fetch-davfs2.sh <directory>   (x86-64 Linux); then set DAVFS2_ROOT to the path it prints.
set -euo pipefail
dest=${1:?usage: fetch-davfs2.sh <directory>}
mkdir -p "$dest/packages" "$dest/root"
dest=$(cd "$dest" && pwd)
pool=http://archive.ubuntu.com/ubuntu/pool/universe

# fetch <url> <sha256>
fetch() {
    local file=$dest/packages/${1##*/}
    [ -f "$file" ] || curl -q --fail --location --silent --show-error --output "$file" "$1"
    echo "$2  $file" | sha256sum --check --quiet
    dpkg -x "$file" "$dest/root"
}

fetch "$pool/d/davfs2/davfs2_1.7.2-1_amd64.deb" 2aa75edec9af881aa79eedce9e5ff4be0ece15da31a66467c530a8d5b1218720
fetch "$pool/n/neon27/libneon27t64_0.36.0-1_amd64.deb" 5fb8e4d199ff06e3fb87ef8e0c89a4da8d9b856c0f242618bd934316a3d42244
echo "$dest/root"
