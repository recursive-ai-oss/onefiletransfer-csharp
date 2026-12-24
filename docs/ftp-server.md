# FTP and FTPS server

This document describes behaviour, not an API. Users, permissions, quotas, paths, commits and limits follow the other documents here.

```csharp
await using var server = FtpServer.Listen(21, tls, auth: users, onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} {path}"));
await server.RunAsync();
```

The callbacks and `RunAsync` are described in [events and commits](events-and-commits.md#the-one-line-servers).

## Security defaults

- Logins need TLS. Without it `USER` gets 530, so the password is never sent. Plaintext logins must be enabled by name.
- Explicit FTPS (`AUTH TLS`) or implicit FTPS (a setting), TLS 1.2 and 1.3.
- Data connections are protected. In explicit mode a transfer before `PBSZ 0` and `PROT P` gets 521; in implicit mode protection is on from the start. `PROT C` gets 534 unless clear data connections are enabled by name.
- `anonymous` and `ftp` get 530 unless enabled by name; the authenticator still decides.
- Three failed logins close the connection (421), on top of the back-off that applies across connections.
- `CCC` is refused (534) and `REIN` is not offered (502), because neither can take TLS off the control connection safely.
- Bytes that arrived in clear text behind `AUTH TLS` are discarded before the handshake (RFC 4217 section 4 also resets user and transfer settings).

## Commands

| Group | Commands |
|---|---|
| Session | `USER PASS ACCT QUIT NOOP SYST HELP FEAT OPTS HOST STAT ABOR` |
| Security | `AUTH TLS`, `PBSZ`, `PROT` |
| Parameters | `TYPE` (A, I, L 8), `STRU F`, `MODE S`, `ALLO`, `REST` |
| Data connections | `PASV EPSV PORT EPRT` |
| Transfers | `RETR STOR APPE STOU` |
| Listings | `LIST NLST MLSD MLST` |
| Files and directories | `PWD CWD CDUP MKD RMD DELE RNFR RNTO SIZE MDTM MFMT` (and the `X` forms of the directory commands) |

Sources: RFC 959, 2228, 2389, 2428, 2577, 2640, 3659, 4217, 7151 and, for `MFMT`, draft-somers-ftp-mfxx-04. Anything else gets 502, a line that is not a command 500.

`FEAT` lists `MFMT` only after login, and only where the user's storage can set modification times: local disk, memory and custom stores that say so ([storage-and-users.md](storage-and-users.md)). Sent elsewhere it gets 504.

- Names are UTF-8 (RFC 2640) and decoded strictly; invalid UTF-8 gets 501. Telnet commands before `ABOR` are skipped.
- **ASCII type changes nothing.** Files are stored and sent byte for byte, so `SIZE` and `REST` always count stored bytes.
- `RNTO` replaces an existing file, as a POSIX rename does. Rename needs the Write and Delete permissions, and Overwrite to replace. So do `STOR` and `APPE` of an existing file (550), and `perm` leaves out `a` and `w` without it. `RMD` removes empty directories only.
- A file uploaded as `name.filepart` (WinSCP) or `name.????????.partial` (rclone) is announced by `onUpload` when `RNTO` gives it its name, and the pre-commit hook can refuse that rename with 550; see [uploads under a temporary name](events-and-commits.md#uploads-under-a-temporary-name).
- `LIST` answers in the shape of `ls -l` with placeholder owner and mode and UTC times; leading options such as `-a` are ignored. Wildcards are not expanded.
- `MLSD` and `MLST` give the facts `type`, `size`, `modify` and `perm`; `perm` follows the user's permissions.
- A command sent during a transfer is run after it, except `ABOR` and `STAT`.
- `STAT` with a path lists at most 10 000 entries and answers 552 for more: unlike `LIST` and `MLSD`, its reply is held
  whole until the client has taken it.

## Replies on failure

| Failure | Reply |
|---|---|
| Refused path or missing permission, not found, conflict, rejected by the pre-commit hook | 550 |
| Quota or size limit | 552 |
| Not supported by the storage target | 504 |
| Storage failure | 451 |
| Data connection lost, aborted or stalled | 426 |
| No data connection / TLS failed on it / protection level refused | 425 / 522 / 521 |

Reply texts are fixed; they do not repeat what the storage said.

## Data connections

- A passive listener is bound to the address the client reached, on a port from the configured range (or any), takes one connection and is closed. A connection from any address other than the control connection's is reset without a byte, and the server keeps waiting for the right one.
- `PORT` and `EPRT` must name the control connection's own address and a port of 1024 or above, else 504 (RFC 2577). Active mode can be turned off.
- Both refusals, and failed TLS handshakes, are in the [audit events](events-and-commits.md#audit). An `ABOR` that arrives while a data connection is still being set up gets 426.
- Behind NAT, set the public IPv4 address for `PASV` replies and forward the passive port range. `EPSV` replies carry no address.

### TLS sessions on data connections

`SslStream` lets a server resume TLS sessions but does not tell it whether a session was resumed, so the server **cannot require** that a data connection resumes the control connection's session. A data connection is instead tied to the control connection by its peer address, and, when the client presented a certificate on the control connection, by requiring the same certificate (522 otherwise). Someone who shares the client's address, such as another user behind the same NAT, and wins the race to a passive port is therefore not told apart by the server; with a client certificate they are.

## A transfer that is cut short

When a download or listing is aborted, the session is ended or the server stops, the data connection is reset, so that
what arrived cannot look complete. macOS can lose such a reset when the client is reading at that moment, leaving the
client's connection open for good, so there the connection is closed in order: under TLS the missing `close_notify` shows
that it was cut; without TLS only the control connection does, with a reply other than 226 or none.

## When an upload is complete

An upload is committed, and reported, only when its data connection ended properly:

- **Under TLS** the client must send `close_notify` before closing. A bare TCP close gets 426 and the upload is treated as cut off, because it cannot be told from a truncation.
- **Without TLS** (only when enabled) stream mode offers nothing but the TCP close, so a client that dies can leave a short file that looks complete. A reset, an idle timeout, `ABOR` or a control connection that is already closed still stop the commit.

An upload that is cut off is kept for resume where the storage target can, and discarded otherwise. Nothing becomes visible and no upload event is raised.

### Resume

- While an upload is kept, `SIZE`, `LIST`, `MLSD` and `MLST` report **its** length, even when an older file has the same name, and listings show a new file that exists only as a kept upload. A client that takes the size from either and carries on from there produces the right file. The listings leave out the time, and `NLST` leaves kept uploads out. Downloading still gives the committed file, and `DELE` drops the kept upload with it. Only users with the Write permission see any of this. After a server restart `SIZE` still finds uploads that the storage target kept, but listings no longer show them.
  - The cost: a downloading client also asks for the size, and curl stops at that many bytes and reports success. So after `SIZE` has given a length shorter than the file, `RETR` of it on the same connection gets 450 while the kept upload is there, unless a transfer or a listing (`STOR`, `APPE`, `STOU`, `LIST`, `NLST`, `MLSD`) came in between: a client that asked about its upload and went on is then given the whole committed file. (lftp, which would have coped with the direct case, is refused there too: the server cannot tell them apart.)
- `APPE` continues a kept upload; so does `REST n` then `STOR` when `n` is its length.
- A kept upload belongs to the user who sent it: others see only the committed file, or none ([kept uploads](events-and-commits.md#kept-uploads)). Any other `STOR` by that user to the same name, or their deleting the file, drops it. `REST n` then `STOR` with any other `n` above 0 gets 550 and changes nothing: restarting from the committed file then would join its bytes to the rest of the file that was being sent.
- Without a kept upload, `APPE` appends to the file and `REST n` then `STOR` keeps its first `n` bytes, unless an upload over that file may have been lost: then both get 550, the file stays as it was and the reply says to send the whole file. On S3, Azure Blob, GCS and targets that cannot keep uploads this is every non-empty file, so there is no appending there; on local disk and memory it is only after an actual loss ([lost uploads](events-and-commits.md#lost-uploads)). `APPE` to a new or empty file works everywhere. Both also get 550 while the same user has an upload of the file open on another connection: it may have been cut without the server having noticed, and the file there is still the older one.
- `APPE` with no data to a file changes nothing: 226, and no upload event.
- `REST n` then `RETR` sends from byte `n`.
- Observed after a restart on an S3 target: curl 8.18.0 `-C -` sends `SIZE` then `APPE`, gets the 550 and fails (exit 25), and the old file stays. lftp 4.9.3 `put -c` gets the 550 to `REST`, `STOR` and then sends the whole file from 0.

## Limits and stopping

The host's limits apply: connections overall and per address and sessions per user (421), command length (8 KiB; 500 and close), time to log in including the TLS handshake (1 minute), idle time for the control connection and for each read or write on a data connection (5 minutes), and file size. Establishing a data connection, handshake included, has its own timeout (30 seconds). Transfers use a fixed buffer, and listings are sent as they are read.

A graceful stop closes idle connections with 421 and lets transfers finish until the caller's patience runs out, then cuts them off (keeping uploads as above). A client that has just transferred a file may still ask after it: until 2 seconds after the transfer's final reply, `SIZE`, `MDTM`, `MFMT`, `MLST`, `NOOP` and `QUIT` are answered. Any other command gets 421, and then the connection is closed. RFC 959 allows 421 as the answer to any command once the server knows it must shut down, and its alternating dialogue (section 5.4) is why the reply does not arrive unasked right behind a 226.

## Clients

Observed by running the clients against this server on Linux; `tests/Interop/Ftp` repeats it.

| Client | Observed |
|---|---|
| curl 8.18.0 (OpenSSL 3.5.5) | Tries `AUTH SSL` (504), then `AUTH TLS`. Sends `close_notify` after uploads. Resumes the TLS session on data connections (TLS 1.2 and 1.3). `-C -` uploads use `SIZE` then `APPE`. |
| lftp 4.9.3 (GnuTLS 3.8.12) | Sends `HOST` and `FEAT`. Sends `close_notify` after uploads. Resumes the TLS session on data connections (TLS 1.2 and 1.3). `put -c` uses `SIZE`, `REST` and `STOR`. Sets times with `MFMT` after uploads. |
| FileZilla 3.69.6 | Connects with `AUTH TLS` or implicit TLS and uses `PASV` and `MLSD`. Sends `close_notify` after uploads, so they are accepted. Takes the position to resume at from the listing and uses `REST` then `STOR` or `RETR`. After a dropped connection it reconnects by itself and, when the target exists, asks what to do: Resume carries on. With "Preserve timestamps" it sends `MFMT`. Storage that cannot set times (S3) leaves `MFMT` out of `FEAT`; sent there anyway it gets 504, the upload still counts as successful and the file has the time it was stored. Renames and deletes files and directories. |
| WinSCP 6.7.2 (Windows, scripted) | Uses `PASV`, `MLSD` and `MFMT`; resumes the TLS session on data connections. `get -resume` and its own reconnect carry a cut download on. A cut upload is not carried on: after reconnecting, or with `put -resume`, it lists the length the server kept and sends the whole file with `STOR`, which replaces the kept upload. It resolves `../` itself before it sends a transfer. |

curl and lftp did upload, list, download, resume in both directions, rename and delete over explicit and implicit FTPS, in passive and active mode. `tests/Interop/Ftp/winscp.ps1` repeats the WinSCP checks, over explicit and implicit FTPS on local disk and in memory. `tests/Interop/Ftp/filezilla.sh` repeats the FileZilla checks, over explicit FTPS on local disk and on an S3 server, and upload, list and download over implicit FTPS. On S3 only whole parts of a cut upload are kept, so a resume there repeats up to one part.
