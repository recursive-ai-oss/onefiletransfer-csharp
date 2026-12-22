#!/usr/bin/env bash
# Fetches the pinned cadaver and rclone used by the WebDAV interop checks and unpacks them under the given directory.
# Usage: tools/fetch-webdav-clients.sh <directory>
# Then run <directory>/cadaver (a wrapper that finds the unpacked neon library) and <directory>/rclone.
set -euo pipefail

dest=${1:?usage: fetch-webdav-clients.sh <directory>}
mkdir -p "$dest/packages" "$dest/root"
dest=$(cd "$dest" && pwd)

# fetch <url> <sha256>
fetch() {
    local file=$dest/packages/${1##*/}
    [ -f "$file" ] || curl --fail --location --silent --show-error --output "$file" "$1"
    echo "$2  $file" | sha256sum --check --quiet
}

ubuntu=http://archive.ubuntu.com/ubuntu/pool
fetch "$ubuntu/universe/c/cadaver/cadaver_0.28+dfsg-2_amd64.deb" 69ca4b6b5fda455304c4b7ea4e286b1f24af8b02fbf6d42f81a300d1c5f3f348
fetch "$ubuntu/universe/n/neon27/libneon27t64-gnutls_0.36.0-1_amd64.deb" a421063ee8f039fed72fb0b220c21487893a6771ca6ea06947d62593be4fad4d
fetch https://downloads.rclone.org/v1.76.1/rclone-v1.76.1-linux-amd64.zip 76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31

for package in "$dest"/packages/*.deb; do
    dpkg -x "$package" "$dest/root"
done
unzip -q -o -j "$dest/packages/rclone-v1.76.1-linux-amd64.zip" 'rclone-v1.76.1-linux-amd64/rclone' -d "$dest"
chmod +x "$dest/rclone"

cat >"$dest/cadaver" <<EOF
#!/bin/sh
LD_LIBRARY_PATH="$dest/root/usr/lib/x86_64-linux-gnu" exec "$dest/root/usr/bin/cadaver" "\$@"
EOF
chmod +x "$dest/cadaver"

# cadaver exits non-zero after printing its version.
{ "$dest/cadaver" --version || true; } | head -n 1
RCLONE_CONFIG=/dev/null "$dest/rclone" version | head -n 1
