#!/usr/bin/env bash
# Fetches FileZilla Server, pinned, and unpacks it for the interoperability checks. Nothing is installed; it is run as a
# black box.
# Usage: tools/fetch-filezilla-server.sh <directory>   (x86-64 Linux); then set FILEZILLA_SERVER_ROOT to the path it prints.
#
# filezilla-project.org only gives out download links that expire, and may refuse scripts. If the fetch fails, open
# https://filezilla-project.org/download.php?type=server in a browser, save the Linux package into <directory> under the
# name below (or pass its link in FILEZILLA_SERVER_URL) and run this again. The hash is checked either way.
set -euo pipefail
dest=${1:?usage: fetch-filezilla-server.sh <directory>}
version=1.13.2
name=FileZilla_Server_${version}_x86_64-linux-gnu.deb
sha256=878770cfebfdc5b6db6e246d0209802b9ec36fb0b6b95dec20e0c3502e14aad8
mkdir -p "$dest/packages" "$dest/root"
dest=$(cd "$dest" && pwd)
file=$dest/packages/$name
[ -f "$file" ] || { [ -f "$dest/$name" ] && cp "$dest/$name" "$file"; } || {
    agent='Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0'
    url=${FILEZILLA_SERVER_URL:-$(curl -q -sS --fail -A "$agent" 'https://filezilla-project.org/download.php?platform=linux64&type=server' \
        | grep -oE "https://dl[0-9]*\.cdn\.filezilla-project\.org/server/$name[^\"']*" | head -n 1 || true)}
    [ -n "$url" ] || { echo "no download link: save $name into $dest by hand (see the top of this script)" >&2; exit 1; }
    curl -q --fail --location --silent --show-error -A "$agent" --output "$file.part" "$url"
    mv "$file.part" "$file"
}
echo "$sha256  $file" | sha256sum --check --quiet
dpkg -x "$file" "$dest/root"
echo "$dest/root"
