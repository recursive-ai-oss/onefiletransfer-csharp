#!/usr/bin/env bash
# OpenSSH's sftp client driving our server over standard input and output, with no SSH in between.
# Usage: openssh-sftp.sh <SftpHost.dll> <work-directory>
# The files are on local disk and in memory. With OFT_TARGET set (start a stand-in with target.sh, and set STORE_DLL to
# tests/Interop/Store, built) they are on that target instead.
# The work directory is created empty and used as HOME, so no user configuration is read.
set -euo pipefail
host=$(realpath "$1")
work=$(mkdir -p "$2" && realpath "$2")
dotnet=$(command -v dotnet)
. "$(dirname "$0")/target.sh"
rm -rf "${work:?}"/*
export HOME="$work/home"
mkdir -p "$HOME"

fail() { echo "FAILED: $*" >&2; exit 1; }
# The server's one user is "test".
there() { [ -e "$(served "$work/root" test "$1")" ]; }

# run <log> <server options> <batch commands>
run() {
  local log=$1 options=$2 batch=$3
  printf '#!/bin/sh\nexec "%s" "%s" %s\n' "$dotnet" "$host" "$options" > "$work/server.sh"
  chmod +x "$work/server.sh"
  printf '%s\n' "$batch" | (cd "$work/local" && sftp -vvv -F /dev/null -b - -D "$work/server.sh") > "$work/$log.out" 2> "$work/$log.err"
}

mkdir -p "$work/local/tree/sub/deeper"
head -c 3000000 /dev/urandom > "$work/local/big.bin"
printf 'hello\n' > "$work/local/tree/a.txt"
head -c 100000 /dev/urandom > "$work/local/tree/sub/b.bin"
printf 'deep\n' > "$work/local/tree/sub/deeper/c.txt"
head -c 1000000 "$work/local/big.bin" > "$work/local/half.bin"
head -c 1234567 "$work/local/big.bin" > "$work/local/partial.bin"

# The batch is one session, since the memory target lasts as long as the server.
batch='pwd
mkdir /docs
put big.bin /docs/big.bin
get /docs/big.bin got.bin
put half.bin /docs/resume.bin
@RESUME@
reget /docs/big.bin partial.bin
ls -la /docs
rename /docs/resume.bin /docs/renamed.bin
chmod 600 /docs/renamed.bin
rm /docs/renamed.bin
mkdir /docs/empty
rmdir /docs/empty
put -r tree /docs
get -r /docs/tree fetched
put -p tree/a.txt /docs/preserved.txt
cp /docs/preserved.txt /docs/copied.txt
get /docs/copied.txt copied.txt
df /
version'

# An object store cannot add to a committed file, so appending with reput is refused there (checked further down).
append=$'reput big.bin /docs/resume.bin\nget /docs/resume.bin got-reput.bin'
targets='local memory'
oft_local || { targets=$OFT_TARGET; append='pwd'; }
batch=${batch/@RESUME@/"$append"}
for target in $targets; do
  rm -rf "$work/local/got.bin" "$work/local/got-reput.bin" "$work/local/fetched" "$work/local/copied.txt" "$work/root"
  oft_local || store rm test ""
  cp "$work/local/big.bin" "$work/local/partial.bin"
  truncate -s 1234567 "$work/local/partial.bin"
  if [ "$target" != memory ]; then
    options="--local $work/root --quota 100000000 --log $work/$target.log"
  else
    options="--memory --quota 100000000 --log $work/$target.log"
  fi

  run "$target" "$options" "$batch" || fail "$target session (see $work/$target.err)"
  cmp "$work/local/big.bin" "$work/local/got.bin" || fail "$target get"
  ! oft_local || cmp "$work/local/big.bin" "$work/local/got-reput.bin" || fail "$target reput"
  cmp "$work/local/big.bin" "$work/local/partial.bin" || fail "$target reget"
  cmp "$work/local/tree/a.txt" "$work/local/copied.txt" || fail "$target copy"
  diff -r "$work/local/tree" "$work/local/fetched" || fail "$target recursive"
  grep -E 'Remote version|Server supports|server upload/download buffer' "$work/$target.err" | sed "s/^/$target: /"
  grep -A3 'Size ' "$work/$target.out" | head -2
  echo "$target: onUpload fired $(grep -c '^onUpload' "$work/$target.log") times"
done

# An upload cut off by killing the client, then resumed in a second session.
rm -rf "$work/root" "$work/cut.log"
oft_local || store rm test ""
printf '#!/bin/sh\nexec "%s" "%s" --local "%s" --log "%s"\n' "$dotnet" "$host" "$work/root" "$work/cut.log" > "$work/server.sh"
(cd "$work/local" && printf 'put big.bin /cut.bin\n' | timeout --foreground -s KILL 2 sftp -l 2000 -F /dev/null -b - -D "$work/server.sh" > /dev/null 2>&1) || true
sleep 2
! there cut.bin || fail "a cut upload was published"
! grep -q '^onUpload' "$work/cut.log" || fail "onUpload fired for a cut upload"
grep -E '^audit Upload' "$work/cut.log" | sed 's/^/cut: /'
# An object target's kept upload is known only to the server process that received it, so the next session sends it again.
again=reput
oft_local || again=put
run resume "--local $work/root --log $work/cut.log" "$again big.bin /cut.bin
get /cut.bin got-cut.bin" || fail "resume (see $work/resume.err)"
cmp "$work/local/big.bin" "$work/local/got-cut.bin" || fail "resume content"
grep -E '^(audit Upload|onUpload)' "$work/cut.log" | tail -3 | sed 's/^/resumed: /'

# Refusals, each with the status the client reports.
refused() {
  local name=$1 options=$2 command=$3
  run "refused-$name" "$options" "$command" && fail "$name was allowed"
  echo "$name: $(grep -vE '^debug|^sftp>' "$work/refused-$name.err" | tail -1)"
  grep -E 'SSH2_FXP_STATUS [1-9]' "$work/refused-$name.err" | tail -1 | sed 's/^/    /' || true
}

local_root="--local $work/root"
refused climb "$local_root" 'get ../../etc/passwd x'
refused backslash "$local_root" 'put half.bin "a\\\\..\\\\b"'
refused no-read "$local_root --permissions write,list" 'get /cut.bin x'
refused no-write "$local_root --permissions read,list" 'put half.bin /x'
refused no-delete "$local_root --permissions read,write,list" 'rm /cut.bin'
refused no-list "$local_root --permissions read,write" 'ls /'
refused no-mkdir "$local_root --permissions read,write,list" 'mkdir /x'
refused quota "--memory --quota 1500000" 'put big.bin /x'
refused pre-commit "$local_root --reject virus" 'put half.bin /virus.bin'
! there virus.bin || fail "a rejected upload was stored"
if ! oft_local; then
  refused reput-committed "$local_root" $'put half.bin /committed.bin\nreput big.bin /committed.bin'
  cmp "$work/local/half.bin" "$(served "$work/root" test committed.bin)" || fail "a refused reput changed the file"
fi
refused no-owners "$local_root" 'chown 0 /cut.bin'
refused symlink "$local_root" 'symlink /cut.bin /link'
refused hardlink "$local_root" 'ln /cut.bin /link'
echo OK
