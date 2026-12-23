#!/usr/bin/env bash
# Builds, instruments and fuzzes.
#   fuzz/run.sh <target | all> <seconds for each> <work directory> <tools directory>
#
# The work directory is an absolute path outside the checkout. Each target keeps its corpus in <work>/<target>/corpus, so a
# later run with the same directory carries on where this one stopped: a long campaign is a series of short runs. Inputs that
# make a target fail are saved in <work>/<target>/findings, and the exit status is then not zero.
set -euo pipefail
usage='usage: run.sh <target|all> <seconds> <work> <tools>'
selected="${1:?$usage}"
seconds="${2:?$usage}"
work="${3:?$usage}"
tools="${4:?$usage}"
case "$work" in
  /*) ;;
  *) echo "the work directory must be an absolute path: $work" >&2; exit 2 ;;
esac
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dotnet_bin="$(command -v "${DOTNET:-dotnet}")"
mkdir -p "$work"

# A directory of this run's own: nothing that was there before is removed.
bin="$(mktemp -d "$work/bin.XXXXXX")"
trap 'rm -rf -- "$bin"' EXIT

"$dotnet_bin" build "$root/fuzz/OneFileTransfer.Fuzz" -c Release -v quiet -clp:NoSummary -o "$bin"
program="$bin/OneFileTransfer.Fuzz.dll"
if [ "$selected" = all ]; then
  targets="$("$dotnet_bin" "$program" list)"
else
  targets="$selected"
fi

# Seeds are written by the library itself, so before it is instrumented.
for target in $targets; do
  mkdir -p "$work/$target/corpus" "$work/$target/findings" "$bin/seeds/$target"
  "$dotnet_bin" "$program" seeds "$target" "$bin/seeds/$target"
done

for library in "" .As2 .Ftp .S3 .Sftp .WebDav; do
  # The instrumentation tool is built for an older runtime than the SDK here.
  DOTNET_ROLL_FORWARD=Major "$tools/sharpfuzz" "$bin/RecursiveAI.OneFileTransfer$library.dll"
done

status=0
for target in $targets; do
  here="$work/$target"
  if ! FUZZ_TARGET="$target" TMPDIR="$bin" "$tools/libfuzzer-dotnet" --target_path="$dotnet_bin" --target_arg="$program" \
    -max_total_time="$seconds" -timeout=30 -rss_limit_mb=2048 -max_len=16384 \
    -artifact_prefix="$here/findings/" -print_final_stats=1 "$here/corpus" "$bin/seeds/$target" > "$here/log" 2>&1; then
    status=1
    echo "$target: FAILED, see $here/log"
    tail -n 40 "$here/log"
  fi

  # Coverage at the start and at the end, and how much was run.
  first="$(grep -m1 -oE 'INITED +cov: [0-9]+ ft: [0-9]+' "$here/log" || true)"
  last="$(grep -oE 'cov: [0-9]+ ft: [0-9]+' "$here/log" | tail -n 1 || true)"
  runs="$(grep -oE 'number_of_executed_units: +[0-9]+' "$here/log" | grep -oE '[0-9]+$' || true)"
  saved="$(find "$here/findings" -type f | wc -l)"
  echo "$target: ${first:-no INITED line} -> ${last:-none}, runs ${runs:-?}, saved findings $saved"
  if [ "$saved" -gt 0 ]; then
    status=1
  fi
done
exit "$status"
