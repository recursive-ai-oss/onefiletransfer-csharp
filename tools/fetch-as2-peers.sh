#!/usr/bin/env bash
# Fetches the AS2 products the transport is tested against, pinned by SHA-256, and unpacks them under the directory given.
# They are only ever run, never linked or shipped:
#   OpenAS2 4.16.0        GPL-3.0      its published server package
#   Eclipse Temurin 21    GPL-2.0 with the Classpath exception, the Java runtime OpenAS2 needs
#   pyas2lib 1.4.4        GPL-2.0      from PyPI into a virtual environment, with the dependencies listed beside this script
# Usage: tools/fetch-as2-peers.sh <directory>     Needs curl, unzip, tar and uv. Linux x64.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <directory>" >&2; exit 64; }
tools=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
root=$(cd "$1" && pwd)

fetch() {
    local file="$root/$1" url=$2 sha=$3
    if [ ! -f "$file" ]; then
        curl --fail --silent --show-error --location -o "$file.part" "$url"
        mv "$file.part" "$file"
    fi
    echo "$sha  $file" | sha256sum --check --quiet
}

fetch OpenAS2Server-4.16.0.zip https://sourceforge.net/projects/openas2/files/OpenAS2Server-4.16.0.zip/download \
    bb99b0ebbb9e5a47ffdb77519757d0072f6e02bf67af9686816745da561d1593
rm -rf "$root/openas2"
unzip -q "$root/OpenAS2Server-4.16.0.zip" -d "$root/openas2"
chmod +x "$root"/openas2/bin/*.sh

fetch temurin-jre.tar.gz \
    https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz \
    18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0
rm -rf "$root/jre"
mkdir "$root/jre"
tar -xzf "$root/temurin-jre.tar.gz" -C "$root/jre" --strip-components=1

# pyas2lib's cryptography dependency predates newer interpreters.
uv venv --quiet --clear --python 3.9 "$root/pyas2"
VIRTUAL_ENV="$root/pyas2" uv pip install --quiet --require-hashes -r "$tools/pyas2-requirements.txt"

"$root/jre/bin/java" -version 2>&1 | head -n 1
VIRTUAL_ENV="$root/pyas2" uv pip list 2>/dev/null | grep -i pyas2lib
