#!/bin/sh
# Makes a self-signed certificate and key for a test AS2 partner. Test material only.
#   tools/make-as2-test-certificate.sh <name> <output directory>
set -eu
name=${1:?usage: make-as2-test-certificate.sh <name> <directory>}
directory=${2:?usage: make-as2-test-certificate.sh <name> <directory>}
mkdir -p "$directory"
umask 077
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 365 -subj "/CN=$name test certificate" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -keyout "$directory/$name.key" -out "$directory/$name.pem"
