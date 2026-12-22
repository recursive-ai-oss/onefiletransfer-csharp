#!/usr/bin/env bash
# Downloads the S3 clients the server is tested with, pinned by version and SHA-256, under the directory given. They are
# only ever run, never linked or shipped:
#   rclone 1.76.1  (MIT), the release archive from downloads.rclone.org
#   s3cmd  2.4.0   (GPL-2.0-or-later), the wheel from PyPI in its own virtual environment
# The AWS CLI is taken from the system.
# Usage: tools/fetch-s3-clients.sh <directory>     Needs curl, unzip and uv. Linux x64.
set -euo pipefail
# s3cmd 2.4.0 predates the Python it may run on; its compile warnings are noise.
export PYTHONWARNINGS=ignore

[ $# -eq 1 ] || { echo "usage: $0 <directory>" >&2; exit 64; }
mkdir -p "$1"
root=$(cd "$1" && pwd)

rclone=rclone-v1.76.1-linux-amd64
[ -f "$root/$rclone.zip" ] || {
    curl --fail --silent --show-error --location -o "$root/$rclone.zip.part" "https://downloads.rclone.org/v1.76.1/$rclone.zip"
    mv "$root/$rclone.zip.part" "$root/$rclone.zip"
}
echo "76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31  $root/$rclone.zip" | sha256sum --check --quiet
rm -rf "${root:?}/$rclone"
unzip -q "$root/$rclone.zip" -d "$root"

cat >"$root/s3cmd-requirements.txt" <<'REQUIREMENTS'
s3cmd==2.4.0 --hash=sha256:13ad8a44d44cc0535ba8c878c91fd68cd830dc48f6388722fa44a7aaf3f18017
python-dateutil==2.9.0.post0 --hash=sha256:a8b2bc7bffae282281c8140a97d3aa9c14da0b136dfe83f850eea9a5f7470427
six==1.17.0 --hash=sha256:4721f391ed90541fddacab5acf947aa0d3dc7d27b2e1e8eda2be8970586c3274
python-magic==0.4.27 --hash=sha256:c212960ad306f700aa0d01e5d7a325d20548ff97eb9920dcd29513174f0294d3
REQUIREMENTS
uv venv --quiet --clear "$root/s3cmd"
VIRTUAL_ENV="$root/s3cmd" uv pip install --quiet --require-hashes --only-binary :all: -r "$root/s3cmd-requirements.txt"

"$root/$rclone/rclone" version | head -1
"$root/s3cmd/bin/python" "$root/s3cmd/bin/s3cmd" --version
