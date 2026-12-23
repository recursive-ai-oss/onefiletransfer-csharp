#!/usr/bin/env bash
# Fetches SSH.NET and the packages it needs, pinned, into a folder that serves as the only package source of the
# interoperability client (tests/Interop/Sftp/SshNetClient).
# Usage: tools/fetch-sshnet.sh <directory>   then set SSHNET_PACKAGES to the path it prints.
set -euo pipefail
dest=${1:?usage: fetch-sshnet.sh <directory>}
mkdir -p "$dest"
dest=$(cd "$dest" && pwd)

# fetch <id> <version> <sha256>
fetch() {
    local file=$dest/$1.$2.nupkg
    [ -f "$file" ] || curl -q --fail --location --silent --show-error --output "$file" "https://api.nuget.org/v3-flatcontainer/$1/$2/$1.$2.nupkg"
    echo "$3  $file" | sha256sum --check --quiet
}

fetch ssh.net 2026.0.1 c933c4e0163cd7d78960796fcf27b5908cf2feb05fd95ccfd9d3cc37334a5b2b
fetch bouncycastle.cryptography 2.7.0 f091ffccab4d03993e660bace277659a79dee0972f54d7f1f4bd46d680966241
fetch microsoft.extensions.logging.abstractions 8.0.3 e4c498d5a13051b4577a148f1d8c3470167215c507e2392069b75dc61322bb74
fetch microsoft.extensions.dependencyinjection.abstractions 8.0.2 51f2df1100245f10da54f0bb7e813f277155117777d4fbbab902214e27372606
echo "$dest"
