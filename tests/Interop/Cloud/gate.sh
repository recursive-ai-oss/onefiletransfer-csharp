#!/usr/bin/env bash
# Builds the check and runs it in a cleared environment: of the caller's variables only PATH, DOTNET_ROOT, the locale
# and OFT_GATE_* reach it, and HOME is an empty directory, so no other credential can be picked up. Secrets stay in the
# environment: none is put on a command line. See README.md.
# Usage: gate.sh aws|r2|azure|gcs [run | cleanup [prefix]]
set -euo pipefail
umask 077
[ $# -ge 1 ] || { echo "usage: $0 aws|r2|azure|gcs [run|cleanup]" >&2; exit 64; }
service=$1
shift
[ $# -ge 1 ] || set -- run
here=$(cd "$(dirname "$0")" && pwd -P)
work=${OFT_GATE_WORK:-$(mktemp -d)}
mkdir -p "$work/home"
dll=${OFT_GATE_DLL:-}
if [ -z "$dll" ]; then
    # The build gets none of the administrator's variables.
    (
        for name in $(compgen -e); do [[ $name == OFT_GATE_* ]] && unset "$name"; done
        dotnet build "$here/Cloud.csproj" -c Release -o "$work/bin" -v quiet -clp:NoSummary >&2
    )
    dll=$work/bin/OneFileTransfer.Interop.Cloud.dll
fi
for name in $(compgen -e); do
    case $name in
        PATH | DOTNET_ROOT | LANG | LC_ALL | OFT_GATE_*) ;;
        *) unset "$name" ;;
    esac
done
export HOME="$work/home" DOTNET_CLI_TELEMETRY_OPTOUT=1
# exec, so that Ctrl+C reaches the check itself, which then deletes what it created.
exec dotnet "$dll" "$service" "$@"
