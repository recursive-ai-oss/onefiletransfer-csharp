# Interoperability checks

Other clients and servers, run as black boxes on loopback against this library. `matrix.sh` runs every check, on every
storage target it can use, and prints one result line a row. A row that lacks a program or a feature of the machine is
reported as skipped with the reason, and a failed row does not stop the rows after it. The exit status is 1 when a row
failed; read the last line for the number skipped.

```sh
tests/Interop/matrix.sh fetch ~/oft-peers       # the peers that tools/ can fetch, pinned by hash
export OFT_PEERS=~/oft-peers
tests/Interop/matrix.sh list                    # the rows and their targets
tests/Interop/matrix.sh run sftp                # a protocol's rows
tests/Interop/matrix.sh run s3-aws@azure        # one row on one target
tests/Interop/matrix.sh run all
```

The targets are local disk, `minio`, `seaweedfs`, `azure` (Azurite) and `gcs` (fake-gcs-server). Where a peer drives
one of our servers, the target is the server's storage; where our client drives a peer's server, it is the client's local
side. `target.sh` starts the stand-in for a row and removes it afterwards, and the checks look at what an object store
holds through this library's own client (`Store/`).

SFTP over SSH needs the OneSsh packages. Until they are on nuget.org, set `RestoreAdditionalProjectSources` to a feed
that has them (and `OneSshVersion` if the feed has another version). `IncludeSftp` is set by the script.

Logs and the servers' files go under `OFT_WORK`, which must not be below `/tmp`, and one line a row is appended to
`OFT_WORK/results.txt`. The header of `matrix.sh` lists the other settings.

## What a Linux x64 machine needs

- The .NET 10 SDK, bash, python3, curl 8, openssl, OpenSSH (`ssh`, `sftp`, `ssh-keygen`) and the AWS CLI.
- Docker, for the Azure and Google Cloud stand-ins.
- `bwrap` and unprivileged user namespaces; for Pure-FTPd also a range of subordinate user ids (`/etc/subuid`); for
  davfs2 `/dev/fuse`.
- For the programs with a window: Xvfb, ffmpeg, `xwininfo` and `keytool` (from any Java), and for LibreOffice its
  Python bridge (`python3-uno`).
- To fetch: curl, unzip, tar with zstd, dpkg, apt-get and [uv](https://docs.astral.sh/uv/). FileZilla Server's site
  gives out links that expire: when that fetch fails, save the package by hand as `tools/fetch-filezilla-server.sh`
  describes and fetch again.

`as2-mendelson` drives a window and takes several minutes; `PART` (see `As2/mendelson.sh`) runs one part of it.

The scripts for Windows and macOS (`Ftp/winscp.ps1`, `Sftp/winscp.ps1`, `WebDav/windows.ps1`, `WebDav/office.ps1`, `WebDav/macos.sh`)
are run by hand and are not rows, and neither are the checks against the real cloud services ([Cloud](Cloud/README.md)).
