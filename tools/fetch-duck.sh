#!/usr/bin/env bash
# Fetches Cyberduck's command line tool, duck, pinned, from its publisher's package repository, for the interoperability
# checks. Nothing is installed; it is run as a black box. The package brings its own Java runtime.
# Usage: tools/fetch-duck.sh <directory>   (x86-64 Linux); then set DUCK_ROOT to the path it prints.
set -euo pipefail
dest=${1:?usage: fetch-duck.sh <directory>}
name=duck_9.7.0.46636_amd64.deb
mkdir -p "$dest/packages" "$dest/root"
dest=$(cd "$dest" && pwd)
file=$dest/packages/$name
[ -f "$file" ] || {
    curl -q --fail --location --silent --show-error --output "$file.part" "https://s3.amazonaws.com/repo.deb.cyberduck.io/pool/stable/d/du/$name"
    mv "$file.part" "$file"
}
echo "e1d7e4510bc5329410f1def22f3cdbc99b603b140709ccd2f6f4c4d8401f21a7  $file" | sha256sum --check --quiet
dpkg -x "$file" "$dest/root"
echo "$dest/root"
