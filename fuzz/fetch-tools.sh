#!/usr/bin/env bash
# Fetches the pinned fuzzing tools (Linux x64) into a directory: fuzz/fetch-tools.sh <directory>
set -euo pipefail
dir="${1:?usage: fetch-tools.sh <directory>}"
mkdir -p "$dir"
curl -fsSL -o "$dir/libfuzzer-dotnet" https://github.com/Metalnem/libfuzzer-dotnet/releases/download/v2025.05.02.0904/libfuzzer-dotnet-ubuntu
echo "c2c2a90d94c409a4af339a0d4f244e0442c5a5d249be0f1252ba07871f285958  $dir/libfuzzer-dotnet" | sha256sum -c -
chmod +x "$dir/libfuzzer-dotnet"
"${DOTNET:-dotnet}" tool update SharpFuzz.CommandLine --version 2.2.0 --tool-path "$dir"
