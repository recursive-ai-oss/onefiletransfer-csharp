#!/usr/bin/env bash
# Fetches the mendelson AS2 check's peer, pinned by SHA-256, and unpacks it under the directory given. Only ever run, never
# linked or shipped:
#   mendelson opensource AS2 1.1 b69   GPL       its published Linux package
#   Eclipse Temurin 21                 GPL-2.0 with the Classpath exception, the Java runtime it needs
#   xdotool 3.20160805.1               BSD       drives its window, as Ubuntu 26.04 publishes it
# Usage: tools/fetch-mendelson.sh <directory>     Needs curl, unzip, tar and dpkg. Linux x64.
# Prints the three variables tests/Interop/As2/mendelson.sh takes.
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: $0 <directory>" >&2; exit 64; }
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

zip=install_mendelson_opensource_as2_1.1b69.zip
fetch $zip "https://sourceforge.net/projects/mec-as2/files/$zip/download" \
    2a739c2256360abce4664b70b000e0c7f09a982c28c0aeee64c6eddfba294ddf
rm -rf "$root/mendelson"
unzip -q "$root/$zip" -d "$root/mendelson"

fetch temurin-jre.tar.gz \
    https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz \
    18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0
rm -rf "$root/jre"
mkdir "$root/jre"
tar -xzf "$root/temurin-jre.tar.gz" -C "$root/jre" --strip-components=1

ubuntu=http://archive.ubuntu.com/ubuntu/pool/universe/x/xdotool
rm -rf "$root/xdotool"
for package in xdotool_3.20160805.1-5.1build1_amd64.deb:fda12b12adf99fa7d93cbc89baf53def35449e9ea04ec0f34dc5a92042a6a68f \
    libxdo3_3.20160805.1-5.1build1_amd64.deb:b4edfb3fcb5a3b6bd2b407dbb6f7071c975db611e86774d8a3026a28133e96e5; do
    fetch "${package%:*}" "$ubuntu/${package%:*}" "${package#*:}"
    dpkg -x "$root/${package%:*}" "$root/xdotool"
done

echo "MENDELSON_HOME=$root/mendelson"
echo "JAVA_HOME=$root/jre"
echo "XDOTOOL_ROOT=$root/xdotool"
