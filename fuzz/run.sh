#!/usr/bin/env bash
# Builds, instruments and fuzzes the path resolver.
#   fuzz/run.sh <tools directory> <work directory> <seconds>
set -euo pipefail
tools="${1:?usage: run.sh <tools> <work> <seconds>}"
work="${2:?work directory, outside the checkout}"
seconds="${3:?seconds}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dotnet_bin="$(command -v "${DOTNET:-dotnet}")"
bin="$work/bin"
rm -rf "$bin"
mkdir -p "$bin" "$work/corpus" "$work/findings"

"$dotnet_bin" build "$root/fuzz/OneFileTransfer.Fuzz" -c Release -v quiet -clp:NoSummary -o "$bin"
"$tools/sharpfuzz" "$bin/RecursiveAI.OneFileTransfer.dll"

# Seeds, as UTF-16.
i=0
for seed in 'a/b' '../x' '/a/../b' 'CON.txt' 'a:b' '//h/s' $'dir\n../x/y.' 'x/..\\y'; do
  printf '%s' "$seed" | iconv -f utf-8 -t utf-16le > "$work/corpus/seed-$((i++))"
done

"$tools/libfuzzer-dotnet" --target_path="$dotnet_bin" --target_arg="$bin/OneFileTransfer.Fuzz.dll" \
  -max_total_time="$seconds" -timeout=10 -rss_limit_mb=1024 -max_len=16384 \
  -artifact_prefix="$work/findings/" -print_final_stats=1 "$work/corpus"
