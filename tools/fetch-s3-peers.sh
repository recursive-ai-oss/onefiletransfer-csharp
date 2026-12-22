#!/usr/bin/env bash
# Downloads the S3 servers the client is tested against, pinned by SHA-256, from conda-forge's published
# packages, and unpacks them under the directory given. They are only ever run, never linked or shipped:
#   minio-server  AGPL-3.0-only   (its publisher no longer offers downloads)
#   seaweedfs     Apache-2.0
# Usage: tools/fetch-s3-peers.sh <directory>     Needs curl, unzip and tar with zstd. Linux x64.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <directory>" >&2; exit 64; }
mkdir -p "$1"
root=$(cd "$1" && pwd)
base=https://conda.anaconda.org/conda-forge/linux-64

fetch() {
    local name=$1 file=$2 sha=$3
    local package="$root/$file" target="$root/$name"
    [ -f "$package" ] || curl --fail --silent --show-error --location -o "$package.part" "$base/$file"
    [ -f "$package" ] || mv "$package.part" "$package"
    echo "$sha  $package" | sha256sum --check --quiet
    rm -rf "$target"
    mkdir -p "$target"
    # A .conda package is a zip holding the files in a zstd-compressed tar.
    unzip -q -o "$package" 'pkg-*.tar.zst' -d "$target"
    tar --zstd -xf "$target"/pkg-*.tar.zst -C "$target"
    rm "$target"/pkg-*.tar.zst
}

fetch minio minio-server-2025.10.15.17.29.55-ha770c72_1.conda \
    4de06c59e37080837f9c6c3b40f1eac87c4b8dbf2f693b453de721bbe3354b72
fetch seaweedfs seaweedfs-4.58-hfc2019e_0.conda \
    5bef99ce8d777115ad0f933c1209bb3c18eb2930d564905d9c430d4304e5a96d

"$root/minio/bin/minio" --version | head -1
"$root/seaweedfs/bin/weed" version
