#!/usr/bin/env bash
# The interoperability matrix: every driver under tests/Interop, on every storage target it can use, one row at a time.
# A row that fails does not stop the rows after it. See README.md.
#
# Usage: tests/Interop/matrix.sh list
#        tests/Interop/matrix.sh run <row | row@target | protocol | all> ...
#        tests/Interop/matrix.sh fetch <directory>     the peers that tools/ can fetch, and <directory>/env.sh naming them
#   OFT_PEERS        the directory fetch filled; its env.sh is read
#   OFT_WORK         logs and the servers' files (default: oft-matrix in TMPDIR, or ~/.cache); not below /tmp
#   OFT_RESULTS      one line a row is appended here (default: OFT_WORK/results.txt)
#   OFT_DRIVERS      artifacts directory holding the driver projects already built; what is missing is built there
#   OFT_ROW_MINUTES  the longest one row may run (default: 20)
# Exit status: 1 when a row failed, 0 otherwise; skipped rows do not fail the run, and are listed as skipped.
set -u
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
tools=$repo/tools

usage() { sed -n '/^# Usage/,/^# Exit/p' "$here/matrix.sh" | cut -c3- >&2; exit 64; }

all='local minio seaweedfs azure gcs'
# row | protocol | targets | peer | mode | direction | auth | features
rows="
ftp-curl|ftp|$all|curl|FTPS explicit and implicit, PROT P|client of our server|password|upload, list, download, resume, rename, delete, refusals
ftp-lftp|ftp|$all|lftp|FTPS explicit and implicit, PROT P|client of our server|password|upload, list, download, resume, rename, delete, directories
ftp-filezilla|ftp|$all|FileZilla|FTPS explicit and implicit|client of our server|password|upload, list, download, resume, rename, delete
ftp-duck|ftp|$all|Cyberduck CLI|FTPS explicit|client of our server|password|upload, list, download, resume, rename, delete, escapes
ftp-client-vsftpd|ftp|$all|vsftpd|FTPS explicit|our client to its server|anonymous|push from and pull into the target, list, rename, delete
ftp-client-vsftpd-suite|ftp|local|vsftpd|FTPS explicit and implicit|our client to its server|anonymous|session reuse, resume, trees, refusals
ftp-client-pure-ftpd|ftp|$all|Pure-FTPd|FTPS explicit|our client to its server|password|transfers, resume, push and pull with the target, escapes
ftp-client-filezilla-server|ftp|$all|FileZilla Server|FTPS explicit and implicit|our client to its server|password|transfers, resume, push and pull with the target, escapes
sftp-openssh|sftp|$all|OpenSSH sftp|SFTP on standard input and output|client of our server|none|transfers, resume, trees, refusals
sftp-openssh-ssh|sftp|$all|OpenSSH sftp|SFTP over SSH|client of our server|public key|upload, list, download, resume, rename, delete, escape
sftp-lftp|sftp|$all|lftp|SFTP over SSH|client of our server|public key|upload, list, download, resume, rename, delete, escape
sftp-rclone|sftp|$all|rclone|SFTP over SSH|client of our server|public key|upload, list, download, rename, delete, escape
sftp-sshnet|sftp|$all|SSH.NET|SFTP over SSH|client of our server|password, public key|transfers, resume, rename, delete, refusals
sftp-filezilla|sftp|$all|FileZilla|SFTP over SSH|client of our server|password, public key|host keys, transfers, folders, rename, delete, resume
sftp-duck|sftp|$all|Cyberduck CLI|SFTP over SSH|client of our server|password|upload, list, download, resume, rename, delete, escapes
sftp-client-openssh|sftp|$all|OpenSSH sftp-server|SFTP on standard input and output|our client to its server|none|push from and pull into the target, list, rename, delete
sftp-client-openssh-suite|sftp|local minio seaweedfs|OpenSSH sftp-server|SFTP on standard input and output|our client to its server|none|transfers, resume, trees, names
webdav-curl|webdav|$all|curl|WebDAV over TLS|client of our server|password|collections, upload, list, download, copy, move, delete, refusals
webdav-cadaver|webdav|$all|cadaver|WebDAV over TLS|client of our server|password|collections, transfers, copy, move, locks, delete
webdav-rclone|webdav|$all|rclone|WebDAV over TLS|client of our server|password|transfers, listing, move, delete
webdav-duck|webdav|$all|Cyberduck CLI|WebDAV over TLS|client of our server|password|upload, list, download, resume, rename, delete, escapes
webdav-davfs2|webdav|$all|davfs2|WebDAV over TLS|client of our server|password|mount, save in place, rename, delete, locks, cut transfers
webdav-libreoffice|webdav|$all|LibreOffice|WebDAV over TLS|client of our server|password|Writer and Calc save in place, locks, refresh
webdav-client-rclone|webdav|$all|rclone serve webdav|WebDAV over TLS|our client to its server|password|push from and pull into the target, list, rename, delete
webdav-client-rclone-suite|webdav|local minio seaweedfs|rclone serve webdav|WebDAV over TLS|our client to its server|password|transfers, resume, names
s3-aws|s3|$all|AWS CLI|S3 over HTTP, SigV4|client of our server|access key|transfers, multipart, listing, copy, checksums
s3-rclone|s3|$all|rclone|S3 over HTTP, SigV4|client of our server|access key|transfers, multipart, listing, sync, copy
s3-s3cmd|s3|$all|s3cmd|S3 over HTTP, SigV4|client of our server|access key|transfers, multipart, listing
s3-presigned|s3|$all|curl|S3 over HTTP, presigned URLs|client of our server|presigned URL|upload, download, refusals
s3-virtual-host|s3|$all|AWS CLI and rclone|S3 over HTTPS, bucket in the host name|client of our server|access key|transfers
s3-duck|s3|$all|Cyberduck CLI|S3 over HTTP, SigV4|client of our server|access key|transfers, multipart, resume, listing, refusals
s3-aws-sdk|s3|$all|AWS SDK for .NET|S3 over HTTP and HTTPS, SigV4|client of our server|access key|transfers, multipart, conditions, presigned, refusals
aspnetcore|s3|local minio seaweedfs azure|curl, AWS CLI, rclone, s3cmd, cadaver|ASP.NET Core sample: FTPS, WebDAV, S3|client of our server|password, access key|one file over several protocols, large bodies, refusals
as2-openas2|as2|$all|OpenAS2|AS2 over HTTP, signed, encrypted, compressed|both|certificates|sync and async receipts both ways, resend after restart
as2-pyas2|as2|$all|pyas2lib|AS2 over HTTP, signed, encrypted; compressed to it|both|certificates|sync receipts both ways
as2-mendelson|as2|$all|mendelson AS2|AS2 over HTTP and HTTPS, signed, encrypted, compressed|both|certificates|sync and async receipts, wrong signer
storage-client-minio|storage|minio|MinIO|S3 REST|our client to its server|access key|the peer tests of the S3 client
storage-client-seaweedfs|storage|seaweedfs|SeaweedFS|S3 REST|our client to its server|access key|the peer tests of the S3 client
storage-client-azurite|storage|azure|Azurite|Azure Blob REST|our client to its server|shared key|the peer tests of the Azure Blob client
storage-client-fake-gcs|storage|gcs|fake-gcs-server|GCS JSON API|our client to its server|anonymous|the peer tests of the GCS client
storage-client-cloud-sdk|storage|local|Azure and Google SDKs|Azurite and fake-gcs-server|both write, both read|shared key, anonymous|blobs, blocks, metadata
"
# storage-client-cloud-sdk starts its own two stand-ins.

field() { echo "$rows" | awk -F'|' -v row="$1" -v n="$2" '$1 == row { print $n }'; }
names() { echo "$rows" | awk -F'|' 'NF > 1 { print $1 }'; }

fetch() {
    local dir
    mkdir -p "$1"
    dir=$(cd "$1" && pwd -P)
    local env=$dir/env.sh failed=0
    : >"$env"
    # one <variable> <script> <subdirectory>: the variable is the last line the script prints.
    one() {
        local out
        if out=$("$tools/$2" "$dir/$3"); then
            [ -z "$1" ] || printf 'export %s=%q\n' "$1" "$(tail -n 1 <<<"$out")" >>"$env"
        else
            echo "could not fetch with $2" >&2
            failed=1
        fi
    }
    set_() { printf 'export %s=%q\n' "$1" "$2" >>"$env"; }
    one '' fetch-s3-peers.sh s3-peers && set_ OFT_S3_PEERS "$dir/s3-peers"
    one '' fetch-s3-clients.sh s3-clients && {
        set_ S3_CLIENTS_DIR "$dir/s3-clients"
        set_ S3CMD_VENV "$dir/s3-clients/s3cmd"
    }
    one '' fetch-webdav-clients.sh webdav && {
        set_ WEBDAV_CLIENTS_DIR "$dir/webdav"
        set_ CADAVER "$dir/webdav/cadaver"
        set_ RCLONE "$dir/webdav/rclone"
    }
    one '' fetch-lftp.sh lftp && set_ LFTP "$dir/lftp/usr/bin/lftp"
    one ONEFILETRANSFER_VSFTPD fetch-vsftpd.sh vsftpd
    one ONEFILETRANSFER_SFTP_SERVER fetch-sftp-peers.sh sftp-server
    one PURE_FTPD_ROOT fetch-pure-ftpd.sh pure-ftpd
    one FILEZILLA_SERVER_ROOT fetch-filezilla-server.sh filezilla-server
    one FILEZILLA_ROOT fetch-filezilla.sh filezilla
    one DUCK_ROOT fetch-duck.sh duck
    one DAVFS2_ROOT fetch-davfs2.sh davfs2
    one SSHNET_PACKAGES fetch-sshnet.sh sshnet
    one '' fetch-as2-peers.sh as2 && set_ AS2_PEERS "$dir/as2"
    one '' fetch-mendelson.sh mendelson && {
        set_ MENDELSON_HOME "$dir/mendelson/mendelson"
        set_ MENDELSON_JAVA_HOME "$dir/mendelson/jre"
        set_ XDOTOOL_ROOT "$dir/mendelson/xdotool"
    }
    echo "wrote $env"
    return $failed
}

# --- what one row needs, builds and runs -----------------------------------------------------------------------------

skip() { reason=$*; return 77; }
have() { command -v "$1" >/dev/null 2>&1 || skip "$1 is not installed"; }
given() { [ -n "${!1:-}" ] && [ -e "${!1}" ] || skip "$1 is not set to ${2:-what tools/ fetched}"; }
userns() { unshare --user --map-root-user --mount true 2>/dev/null || skip "no unprivileged user namespaces"; }
sandbox() { have bwrap && { bwrap --unshare-pid --dev-bind / / --proc /proc true 2>/dev/null || skip "bwrap cannot make namespaces"; }; }

built=' '
# dll <project file, from tests/> : sets $dll to the assembly, building the project when needed.
dll() {
    local project=$repo/tests/$1 name assembly
    name=$(basename "$1" .csproj)
    case $1 in samples/*) project=$repo/$1 ;; esac
    assembly=$name.dll
    case $name in OneFileTransfer.Tests) assembly='OneFileTransfer.Tests.dll' ;; esac
    if [[ $built != *" $name "* ]] && { [ -z "${OFT_DRIVERS:-}" ] || ! compgen -G "$drivers/bin/$name/*/$assembly" >/dev/null; }; then
        if ! ONEFILETRANSFER_ARTIFACTS=$drivers dotnet build "$project" -v quiet -clp:NoSummary >"$work/build-$name.log" 2>&1; then
            reason="the driver $name did not build; see $work/build-$name.log"
            return 1
        fi
        built+="$name "
    fi
    dll=$(compgen -G "$drivers/bin/$name/*/$assembly" | head -n 1)
    [ -n "$dll" ] || { reason="no $assembly under $drivers"; return 1; }
}
ftp_dll() { dll Interop/Ftp/OneFileTransfer.Interop.Ftp.csproj; }
sftp_dll() {
    [ "${IncludeSftp:-}" = true ] || { skip "IncludeSftp is not true: SFTP over SSH needs OneSsh"; return; }
    dll Interop/SftpHost/SftpHost.csproj
}
dav_dll() { dll Interop/WebDav/OneFileTransfer.Interop.WebDav.csproj; }
s3_dll() { dll Interop/S3/OneFileTransfer.Interop.S3.csproj; }

# prepare <row> <target> <run directory>: sets command (what to run), version (a command that prints the peer's version) or
# seen (a pattern for it in the row's log). Returns 77 with reason when the machine lacks something, 1 when a build fails.
prepare() {
    local row=$1 target=$2 run=$3 curl=${CURL:-curl} lftp=${LFTP:-lftp} rclone=${RCLONE:-rclone} cadaver=${CADAVER:-cadaver}
    command=() version= seen= suite=
    # Runs a class of the test project. A stand-in's address is only known once it runs.
    local run_tests=(bash -c 'case $OFT_TARGET in
            minio | seaweedfs) export ONEFILETRANSFER_S3_ENDPOINT=$OFT_TARGET_ENDPOINT ;;
            azure) export ONEFILETRANSFER_AZURE_ENDPOINT=$OFT_TARGET_ENDPOINT/devstoreaccount1 ;;
            gcs) export ONEFILETRANSFER_GCS_ENDPOINT=$OFT_TARGET_ENDPOINT ;;
        esac
        exec dotnet "$@"' suite)
    have dotnet && have python3 && have curl || return
    case $row in
    ftp-curl)
        have "$curl" && ftp_dll || return
        version="$curl --version"
        command=(dotnet "$dll" --only curl --curl "$curl" --work "$run/w") ;;
    ftp-lftp)
        have "$lftp" && ftp_dll || return
        version="$lftp --version"
        command=(dotnet "$dll" --only lftp --lftp "$lftp" --work "$run/w") ;;
    ftp-filezilla)
        given FILEZILLA_ROOT && have Xvfb && ftp_dll || return
        seen='^FileZilla [0-9].*'
        command=(bash "$here/Ftp/filezilla.sh" "$FILEZILLA_ROOT" "$dll" "$run/w" "$([ "$target" = local ] && echo lena || echo sam)") ;;
    ftp-duck | sftp-duck | webdav-duck)
        given DUCK_ROOT && sandbox && have openssl && have keytool || return
        local ftp dav=
        ftp_dll || return
        ftp=$dll
        command=(env "DUCK_ROOT=$DUCK_ROOT" "INTEROP_FTP_DLL=$ftp")
        if [ "$row" = webdav-duck ]; then dav_dll || return; command+=("INTEROP_WEBDAV_DLL=$dll"); fi
        if [ "$row" = sftp-duck ]; then sftp_dll || return; command+=("INTEROP_SFTP_HOST=$dll"); fi
        local protocol=${row%-duck}
        [ "$protocol" != ftp ] || protocol=ftps
        seen='Cyberduck [0-9.]* ([0-9]*)'
        command+=(bash "$here/WebDav/duck.sh" "$run/w" "$protocol") ;;
    ftp-client-vsftpd)
        given ONEFILETRANSFER_VSFTPD && have openssl && dll Interop/ClientPeer/ClientPeer.csproj || return
        seen='vsftpd: version [0-9.]*'
        command=(bash "$here/client-peers.sh" vsftpd "$dll" "$run/w") ;;
    ftp-client-vsftpd-suite)
        given ONEFILETRANSFER_VSFTPD && dll Interop/Vsftpd/OneFileTransfer.Interop.Vsftpd.csproj || return
        version="'$ONEFILETRANSFER_VSFTPD' -v 0>&1"
        suite=yes
        command=(dotnet "$dll") ;;
    ftp-client-pure-ftpd)
        given PURE_FTPD_ROOT && have openssl && ftp_dll || return
        unshare --user --map-root-user --map-auto true 2>/dev/null || { skip "no user namespace with subordinate ids (/etc/subuid)"; return; }
        seen='^Pure-FTPd [0-9.]*'
        command=(env "PURE_FTPD_ROOT=$PURE_FTPD_ROOT" "INTEROP_FTP_DLL=$dll" bash "$here/Ftp/peers.sh" pure-ftpd "$run/w") ;;
    ftp-client-filezilla-server)
        given FILEZILLA_SERVER_ROOT && sandbox && have openssl && ftp_dll || return
        seen='^FileZilla Server [0-9.]*'
        command=(env "FILEZILLA_SERVER_ROOT=$FILEZILLA_SERVER_ROOT" "INTEROP_FTP_DLL=$dll" bash "$here/Ftp/peers.sh" filezilla-server "$run/w") ;;
    sftp-openssh)
        have sftp && dll Interop/SftpHost/SftpHost.csproj || return
        version='ssh -V'
        command=(bash "$here/openssh-sftp.sh" "$dll" "$run/w") ;;
    sftp-openssh-ssh)
        have sftp && have ssh-keygen && sftp_dll || return
        version='ssh -V'
        command=(bash "$here/Sftp/clients.sh" openssh "$dll" "$run/w") ;;
    sftp-lftp)
        have "$lftp" && have ssh && sftp_dll || return
        version="$lftp --version"
        command=(env "LFTP=$lftp" bash "$here/Sftp/clients.sh" lftp "$dll" "$run/w") ;;
    sftp-rclone)
        have "$rclone" && have ssh-keygen && sftp_dll || return
        version="$rclone version"
        command=(env "RCLONE=$rclone" bash "$here/Sftp/clients.sh" rclone "$dll" "$run/w") ;;
    sftp-sshnet)
        given SSHNET_PACKAGES && have ssh-keygen && sftp_dll || return
        seen='SSH-2.0-Renci[^ ]*'
        command=(env "SSHNET_PACKAGES=$SSHNET_PACKAGES" "INTEROP_SFTP_HOST=$dll" bash "$here/Sftp/sshnet.sh" "$run/w") ;;
    sftp-filezilla)
        given FILEZILLA_ROOT && sandbox && have Xvfb && have ffmpeg && have ssh-keygen && sftp_dll || return
        version="'$FILEZILLA_ROOT/usr/bin/fzsftp' -v </dev/null"
        seen='FileZilla [0-9][0-9.]*'
        local parts='trust login file-lena folder-lena large-lena manage-lena resume-lena'
        [ "$target" = local ] || parts='file-sam folder-sam large-sam manage-sam resume-sam'
        # shellcheck disable=SC2086
        command=(bash "$here/Sftp/filezilla.sh" "$FILEZILLA_ROOT" "$dll" "$run/w" $parts) ;;
    sftp-client-openssh)
        given ONEFILETRANSFER_SFTP_SERVER && dll Interop/ClientPeer/ClientPeer.csproj || return
        version='ssh -V'
        command=(bash "$here/client-peers.sh" sftp-server "$dll" "$run/w") ;;
    sftp-client-openssh-suite)
        given ONEFILETRANSFER_SFTP_SERVER && dll OneFileTransfer.Tests/OneFileTransfer.Tests.csproj || return
        version='ssh -V'
        suite=yes
        command=("${run_tests[@]}" "$dll" -noColor -class OneFileTransfer.Tests.SftpPeerTests) ;;
    webdav-curl)
        have "$curl" && dav_dll || return
        version="$curl --version"
        command=(dotnet "$dll" --only curl --curl "$curl" --work "$run/w") ;;
    webdav-cadaver)
        have "$cadaver" && have script && dav_dll || return
        version="$cadaver --version"
        command=(dotnet "$dll" --only cadaver --cadaver "$cadaver" --work "$run/w") ;;
    webdav-rclone)
        have "$rclone" && dav_dll || return
        version="$rclone version"
        command=(dotnet "$dll" --only rclone --rclone "$rclone" --work "$run/w") ;;
    webdav-davfs2)
        given DAVFS2_ROOT && userns && { [ -e /dev/fuse ] || skip "no /dev/fuse"; } && dav_dll || return
        local dav=$dll
        ftp_dll || return
        seen='davfs2 [0-9.]*'
        command=(env "DAVFS2_ROOT=$DAVFS2_ROOT" "INTEROP_WEBDAV_DLL=$dav" "INTEROP_FTP_DLL=$dll" bash "$here/WebDav/davfs2.sh" "$run/w") ;;
    webdav-libreoffice)
        have libreoffice && have Xvfb && have xwininfo && have ffmpeg && sandbox || return
        /usr/bin/python3 -c 'import uno' 2>/dev/null || { skip "LibreOffice's Python bridge (python3-uno) is not installed"; return; }
        dav_dll || return
        version='libreoffice --version'
        command=(bash -c 'status=0; for part in writer calc locked refresh; do /usr/bin/python3 "$1" --driver "$2" --work "$3/$part" --only "$part" || status=1; done; exit $status'
            libreoffice "$here/WebDav/libreoffice.py" "$dll" "$run") ;;
    webdav-client-rclone)
        have "$rclone" && have openssl && dll Interop/ClientPeer/ClientPeer.csproj || return
        version="$rclone version"
        command=(env "RCLONE=$rclone" bash "$here/client-peers.sh" rclone "$dll" "$run/w") ;;
    webdav-client-rclone-suite)
        have "$rclone" && dll OneFileTransfer.Tests/OneFileTransfer.Tests.csproj || return
        version="$rclone version"
        suite=yes
        command=(env "ONEFILETRANSFER_RCLONE=$(command -v "$rclone")" "${run_tests[@]}" "$dll" -noColor -class OneFileTransfer.Tests.WebDavClientPeerTests) ;;
    s3-aws | s3-rclone | s3-s3cmd | s3-presigned | s3-virtual-host)
        local aws=${AWS:-aws} part=${row#s3-} venv=${S3CMD_VENV:-}
        case $part in
            aws) have "$aws" || return; version="$aws --version" ;;
            rclone) have "$rclone" || return; version="$rclone version" ;;
            s3cmd) given S3CMD_VENV || return; version="'$venv/bin/python' '$venv/bin/s3cmd' --version" ;;
            presigned) have "$aws" && have "$curl" || return; version="$curl --version" ;;
            virtual-host) have "$aws" && have "$rclone" || return; version="$aws --version" ;;
        esac
        s3_dll || return
        command=(dotnet "$dll" --only "$part" --aws "$aws" --curl "$curl" --rclone "$rclone" --s3cmd "${venv:-unused}" --work "$run/w") ;;
    s3-duck)
        given DUCK_ROOT && sandbox && s3_dll || return
        seen='^Cyberduck [0-9.]* ([0-9]*)'
        command=(env "DUCK_ROOT=$DUCK_ROOT" "S3_DLL=$dll" "WORK=$run/w" bash "$here/S3/duck.sh") ;;
    s3-aws-sdk)
        dll Interop/S3Sdk/S3Sdk.csproj || return
        version="sed -n 's/^ *\"AWSSDK.S3\\/\\([0-9.]*\\)\": {.*/AWSSDK.S3 \\1/p' '${dll%.dll}.deps.json'"
        command=(env "WORK=$run/w" dotnet "$dll") ;;
    aspnetcore)
        given S3_CLIENTS_DIR && given WEBDAV_CLIENTS_DIR && have aws && dll samples/AspNetCoreHost/AspNetCoreHost.csproj || return
        version="$curl --version"
        command=(bash "$here/AspNetCore/run.sh" "$dll" "$S3_CLIENTS_DIR" "$WEBDAV_CLIENTS_DIR" 256) ;;
    as2-openas2)
        given AS2_PEERS && have openssl && dll Interop/As2Host/As2Host.csproj || return
        version="ls '$AS2_PEERS' | sed -n 's/^OpenAS2Server-\\(.*\\)\\.zip\$/OpenAS2 \\1/p'"
        command=(bash "$here/As2/openas2.sh" "$dll" "$AS2_PEERS" "$run/w") ;;
    as2-pyas2)
        given AS2_PEERS && have openssl && dll Interop/As2Host/As2Host.csproj || return
        version="'$AS2_PEERS/pyas2/bin/python' -c 'import importlib.metadata as m; print(\"pyas2lib\", m.version(\"pyas2lib\"))'"
        command=(bash "$here/As2/pyas2.sh" "$dll" "$AS2_PEERS" "$run/w") ;;
    as2-mendelson)
        given MENDELSON_HOME && given MENDELSON_JAVA_HOME && given XDOTOOL_ROOT && sandbox && have Xvfb && have ffmpeg \
            && have openssl && dll Interop/As2/Mendelson/MendelsonPeer.csproj || return
        seen='mendelson opensource AS2 [0-9.]* build [0-9]*'
        command=(env "MENDELSON_HOME=$MENDELSON_HOME" "JAVA_HOME=$MENDELSON_JAVA_HOME" "XDOTOOL_ROOT=$XDOTOOL_ROOT"
            "MENDELSON_PEER_DLL=$dll" "WORK=$run/w" bash "$here/As2/mendelson.sh") ;;
    storage-client-minio | storage-client-seaweedfs | storage-client-azurite | storage-client-fake-gcs)
        dll OneFileTransfer.Tests/OneFileTransfer.Tests.csproj || return
        suite=yes
        local class=S3PeerTests
        case $row in
            *-azurite) class=AzureBlobPeerTests; version="echo Azurite 3.38.0 image" ;;
            *-fake-gcs) class=GcsPeerTests; version="echo fake-gcs-server 1.56.1 image" ;;
            *-minio) version="'${OFT_S3_PEERS:-}/minio/bin/minio' --version" ;;
            *) version="'${OFT_S3_PEERS:-}/seaweedfs/bin/weed' version" ;;
        esac
        command=("${run_tests[@]}" "$dll" -noColor -class "OneFileTransfer.Tests.$class") ;;
    storage-client-cloud-sdk)
        { command -v docker >/dev/null && docker info >/dev/null 2>&1; } || { skip "Docker is not usable"; return; }
        dll Interop/CloudSdk/CloudSdk.csproj || return
        version="sed -n 's/^ *\"\\(Azure.Storage.Blobs\\|Google.Cloud.Storage.V1\\)\\/\\([0-9.]*\\)\": {.*/\\1 \\2/p' '${dll%.dll}.deps.json' | tr '\\n' ' '"
        command=(env "CLOUD_SDK_DLL=$dll" "WORK=$run/w" bash "$here/CloudSdk/run.sh") ;;
    *)
        reason="no such row"
        return 1 ;;
    esac
}

# --- running -----------------------------------------------------------------------------------------------------------

# run_row <row> <target>
run_row() {
    local row=$1 target=$2 run status=0 result peer=
    local command version seen suite reason= dll
    run=$work/$row@$target
    if [ -e "$run" ]; then
        if P="$run/" awk 'index($5, ENVIRON["P"]) == 1 { found = 1 } END { exit !found }' /proc/self/mountinfo; then
            echo "something is mounted under $run: nothing was deleted" >&2
            exit 1
        fi
        # Pure-FTPd's users own files under ids that exist only in a user namespace.
        rm -rf --one-file-system -- "$run" 2>/dev/null || unshare --user --map-root-user --map-auto rm -rf --one-file-system -- "$run"
    fi
    mkdir -p "$run"
    local log=$run/row.log
    : >"$log"
    echo "== $row on $target"
    local started=$SECONDS
    prepare "$row" "$target" "$run" || status=$?
    if [ $status -eq 0 ] && [ "$target" != local ]; then
        if dll Interop/Store/Store.csproj; then export STORE_DLL=$dll; else status=1; fi
    fi
    if [ $status -eq 0 ]; then
        # A private home and runtime directory: no peer reads the caller's own settings or keys, or reaches its session.
        mkdir -p "$run/home" && mkdir -m 700 -p "$run/xdg"
        HOME=$run/home XDG_RUNTIME_DIR=$run/xdg timeout -k 20 "${OFT_ROW_MINUTES:-20}m" bash "$here/target.sh" run "$target" "$run/target" -- "${command[@]}" >"$log" 2>&1 </dev/null
        status=$?
        [ -z "$version" ] || peer=$(eval "$version" 2>&1 | head -n 1)
        [ -z "$seen" ] || peer=$(grep -ao -m 1 "$seen" "$log" | head -n 1)
        if [ $status -eq 0 ] && [ -n "$suite" ]; then
            local succeeded skipped
            # The summary line of the test runner: "Total: 11, Errors: 0, Failed: 0, Skipped: 0, ...".
            skipped=$(sed -n 's/.*Total: [0-9]*, Errors: .* Skipped: \([0-9]*\).*/\1/p' "$log" | tail -n 1)
            succeeded=$(sed -n 's/.*Total: \([0-9]*\), Errors: .*/\1/p' "$log" | tail -n 1)
            succeeded=$((${succeeded:-0} - ${skipped:-0}))
            if [ "$succeeded" -le 0 ]; then
                status=77
                echo "SKIP: every test was skipped" >>"$log"
            else
                reason="$succeeded tests passed, ${skipped:-0} skipped"
            fi
        fi
    fi
    case $status in
        0) result="pass${reason:+ ($reason)}" ;;
        77)
            [ -n "$reason" ] || reason=$(sed -n 's/^SKIP: //p' "$log" | tail -n 1)
            result="skipped: $reason" ;;
        *)
            [ -n "$reason" ] || reason=$(grep -a -m 1 -E '^ *(FAIL|FAILED|failed )|\[FAIL\]' "$log" | cut -c1-200)
            [ $status -ne 124 ] || reason="ran longer than ${OFT_ROW_MINUTES:-20} minutes"
            result="FAIL (exit $status): ${reason:-see $log}" ;;
    esac
    peer=$(tr '|\r' '/ ' <<<"${peer:-version not reported}" | cut -c1-90)
    local line="$row@$target | $(field "$row" 4): $peer | $(field "$row" 5) | $(field "$row" 6) | $(field "$row" 7) | $target | $(field "$row" 8) | $result"
    echo "$line" | tr '\n' ' ' >>"$results"
    echo >>"$results"
    echo "$line"
    echo "   $((SECONDS - started)) s, log $log"
    case $result in
        pass*) passed=$((passed + 1)) ;;
        skipped*) skipped_rows=$((skipped_rows + 1)) ;;
        *) failed=$((failed + 1)) ;;
    esac
}

[ $# -ge 1 ] || usage
if [ -n "${OFT_PEERS:-}" ]; then
    [ -f "$OFT_PEERS/env.sh" ] || { echo "OFT_PEERS has no env.sh: run $0 fetch $OFT_PEERS" >&2; exit 64; }
    . "$OFT_PEERS/env.sh"
fi
case $1 in
    list)
        echo "$rows" | awk -F'|' 'NF > 1 { printf "%-28s %-8s %s | %s | %s | on %s\n", $1, $2, $4, $5, $6, $3 }'
        exit 0 ;;
    fetch)
        [ $# -eq 2 ] || usage
        fetch "$2"
        exit $? ;;
    run) shift ;;
    *) usage ;;
esac
[ $# -ge 1 ] || usage

# Nothing of the caller's own cloud accounts, keys or desktop reaches a driver or a peer.
for name in $(compgen -e); do
    case $name in AWS_* | AZURE_* | GOOGLE_* | CLOUDSDK_*) unset "$name" ;; esac
done
export AWS_EC2_METADATA_DISABLED=true
unset XDG_CONFIG_HOME XDG_CACHE_HOME XDG_DATA_HOME XDG_STATE_HOME
unset SSH_AUTH_SOCK DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
export IncludeSftp=${IncludeSftp:-true}

# Every name is checked before anything runs.
selected=()
for wanted in "$@"; do
    name=${wanted%@*} only=
    [ "$name" = "$wanted" ] || only=${wanted#*@}
    matched=0
    for row in $(names); do
        [ "$name" = all ] || [ "$name" = "$row" ] || [ "$name" = "$(field "$row" 2)" ] || continue
        for target in $(field "$row" 3); do
            [ -z "$only" ] || [ "$only" = "$target" ] || continue
            selected+=("$row $target")
            matched=1
        done
    done
    [ $matched -eq 1 ] || { echo "no row matches $wanted (see $0 list)" >&2; exit 64; }
done

work=${OFT_WORK:-${TMPDIR:-$HOME/.cache}/oft-matrix}
mkdir -p "$work"
work=$(cd "$work" && pwd -P)
results=${OFT_RESULTS:-$work/results.txt}
drivers=${OFT_DRIVERS:-$work/artifacts}
passed=0 failed=0 skipped_rows=0
trap 'echo "interrupted" >&2; exit 130' INT TERM
for entry in "${selected[@]}"; do
    # shellcheck disable=SC2086
    run_row $entry
done
echo "$passed passed, $failed failed, $skipped_rows skipped; results in $results"
exit $((failed > 0))
