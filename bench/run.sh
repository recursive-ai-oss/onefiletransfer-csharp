#!/usr/bin/env bash
# Builds the speed comparison and runs groups of it. See README.md in this folder.
# Usage: bench/run.sh OUT_DIRECTORY GROUP... [-- OPTION...]
# Environment: ONESSH_FEED, a package source with OneSsh (needed for the SFTP groups); SSHD and MINIO, server programs.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage: $0 <out directory> <group>... [-- option...]" >&2; exit 64; }
out=$1
shift
groups=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do groups+=("$1"); shift; done
[ $# -eq 0 ] || shift

root=$(cd "$(dirname "$0")/.." && pwd)
export ONEFILETRANSFER_ARTIFACTS=${ONEFILETRANSFER_ARTIFACTS:-$root/artifacts}
build=(dotnet build "$root/bench/OneFileTransfer.Bench" -c Release -v quiet -clp:NoSummary)
[ -z "${ONESSH_FEED:-}" ] || build+=(-p:IncludeSftp=true "-p:RestoreAdditionalProjectSources=$(cd "$ONESSH_FEED" && pwd)")
"${build[@]}"

program=$ONEFILETRANSFER_ARTIFACTS/bin/OneFileTransfer.Bench/release/OneFileTransfer.Bench.dll
peers=()
[ -z "${SSHD:-}" ] || peers+=(--sshd "$SSHD")
[ -z "${MINIO:-}" ] || peers+=(--minio "$MINIO")
status=0
for group in "${groups[@]}"; do
  echo "=== $group"
  start=$SECONDS
  dotnet "$program" run --group "$group" --out "$out" ${peers[@]+"${peers[@]}"} "$@" || status=1
  echo "=== $group took $((SECONDS - start)) s"
done
exit $status
