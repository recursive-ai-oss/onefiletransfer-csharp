# Interoperability drivers for more clients and servers

Each driver runs one program as a black box on loopback and exits non-zero on a failed check. The header of each script
names its environment variables and needs. `tools/fetch-<name>.sh` fetches each program, pinned by SHA-256.

| Driver | Program | Direction |
|---|---|---|
| `tests/Interop/Ftp/peers.sh pure-ftpd` | Pure-FTPd 1.0.50 | our FTP client, its server |
| `tests/Interop/Ftp/peers.sh filezilla-server` | FileZilla Server 1.13.2 | our FTP client, its server |
| `tests/Interop/Sftp/sshnet.sh` | SSH.NET 2026.0.1 | its client, our SFTP server |
| `tests/Interop/WebDav/duck.sh` | Cyberduck CLI 9.7.0 | its client, our FTPS, SFTP and WebDAV servers |
| `tests/Interop/WebDav/davfs2.sh` | davfs2 1.7.2 | its client, our WebDAV server |

## Observed behaviour

Seen with the versions above; none of it is read from their source.

- **Pure-FTPd** issues no TLS 1.3 session ticket (also seen with `openssl s_client`), so no TLS 1.3 data connection
  resumes; over TLS 1.2 the client resumes. It does not demand resumption. A cut upload leaves the part that arrived,
  with `--notruncate` too. It has no implicit FTPS.
- **FileZilla Server** demands that data connections resume the control connection's TLS session and answers 425
  otherwise. The client resumes, explicit and implicit, over TLS 1.3 and 1.2.
- **duck** resolves `../` itself before it sends a path. It sends `..\name` as it is, which the servers refuse.
  - It opens FTP data connections to the address of the control connection, whatever `PASV` names, and downloads in two
    parts.
  - It reconnects and carries on by itself when a transfer breaks, even with `--retry 0`.
  - It takes the size to resume an upload from a directory listing. The FTP server lists the length of the kept upload,
    so the resume works. The SFTP server lists the committed file, so where that is shorter than the new file, duck writes
    from the wrong position and is refused; the old file stays.
  - It resumes a WebDAV upload with `PUT` and `Content-Range`, which is refused with 400; the old file stays.
  - It ends some failed uploads with "Upload complete" and exit status 0.
  - Its launcher often dies with a segmentation fault before printing anything (seen on a 32-core Linux 7.0 machine); the
    driver starts it again.
- **davfs2** sends whole files, and after a cut upload sends the whole file again. It locks a file it opens for writing.
  Its mount needs no root when made inside a user and mount namespace (`unshare`); `bwrap` does not allow the mount.
