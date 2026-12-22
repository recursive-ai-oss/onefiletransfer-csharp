#!/usr/bin/env bash
# Fetches the pinned lftp used by the FTP interop checks and unpacks it under the given directory.
# Usage: tools/fetch-lftp.sh <directory>    then run <directory>/usr/bin/lftp
set -euo pipefail

dest=${1:?usage: fetch-lftp.sh <directory>}
package=lftp_4.9.3-1.1ubuntu2_amd64.deb
url=http://archive.ubuntu.com/ubuntu/pool/main/l/lftp/$package
sha256=994f0e52e7c223e21b7f8513cc16243bd6b6c0e36bba49dc003340b0c75a0593

mkdir -p "$dest"
[ -f "$dest/$package" ] || curl --fail --location --silent --show-error --output "$dest/$package" "$url"
echo "$sha256  $dest/$package" | sha256sum --check --quiet
dpkg -x "$dest/$package" "$dest"
"$dest/usr/bin/lftp" --version | head -n 1
