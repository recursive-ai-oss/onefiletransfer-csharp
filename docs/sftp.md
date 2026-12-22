# SFTP

The `.Sftp` package holds an SFTP server and client that work over any pair of streams: an SSH subsystem channel, or a
server program's standard input and output. Logging in and the SSH transport are not part of it.

- `SftpServerChannel.ServeAsync(session, input, output, settings, cancellationToken)` serves one channel for a
  `TransferSession`. One session may serve several channels at once. Only asynchronous stream calls are made.
- `SftpClient.ConnectAsync(input, output, ...)` returns a client.

## Versions

The server speaks versions 3 to 6 (draft-ietf-secsh-filexfer-02, -04, -05 and -13) and answers with the lower of the
client's version and `SftpServerSettings.MaxVersion`. The client speaks version 3.

| Client | Asks for | How known |
|---|---|---|
| OpenSSH `sftp` 10.2p1 | 3 | observed |
| lftp 4.9.3 | 6 by default, settable to 3, 4 or 5 | its manual page; all four observed |
| FileZilla | 3 | FileZilla wiki, "SFTP specifications" |
| WinSCP | up to 6; with its automatic setting, 6 only with servers it knows | WinSCP documentation, "The SFTP Page" |

Versions 4 to 6 are served as far as such clients use them: typed attributes, 64-bit times, the version 5 and 6 open
dispositions and rename flags, the version 6 `realpath` control byte and the finer status codes. Not served: access
control lists, byte-range locks, delete-on-close, `LINK`, and text-mode translation. Because version 4 and later have a
text mode, the server announces that its line ending is line feed, so that clients do any conversion.

## Requests

| Request | Behaviour |
|---|---|
| `OPEN`, `CLOSE`, `READ`, `WRITE` | see Uploads below |
| `OPENDIR`, `READDIR` | listed a page at a time; `.` and `..` are not listed |
| `STAT`, `LSTAT`, `FSTAT` | the same answer: there are no links |
| `SETSTAT`, `FSETSTAT` | see Attributes below |
| `REMOVE`, `MKDIR`, `RMDIR` | files, and empty directories |
| `RENAME` | never replaces, except with the version 5 and 6 overwrite or atomic flag |
| `REALPATH` | the normalised path; the start directory is the user's root, `/` |
| `READLINK`, `SYMLINK` | refused, `SSH_FX_OP_UNSUPPORTED` |

### Extensions

From OpenSSH's `PROTOCOL` document. Only what works is announced.

| Extension | |
|---|---|
| `posix-rename@openssh.com` | rename that replaces a file. Never replaces or merges a directory. |
| `statvfs@openssh.com`, `fstatvfs@openssh.com` | only for a user with a quota, which is reported as the file system |
| `lsetstat@openssh.com` | as `SETSTAT` |
| `limits@openssh.com` | packet, read, write and handle limits |
| `expand-path@openssh.com`, `home-directory` | `~` and the user's own name mean the root |
| `copy-data` | copies between an open download and an open upload, through the server |
| `hardlink@openssh.com`, `fsync@openssh.com` | not announced and refused: storage targets have no hard links and no flush |

Unix `rename(2)` is atomic; on object stores a rename is a copy and a delete. The atomic rename flag of versions 5 and 6
is accepted only on the local and memory targets.

## Paths

Every path goes through the session, with the rules in [paths.md](paths.md). Paths are relative to the user's root,
whether or not they start with `/`. A name that is not valid UTF-8 is refused. Each refusal is
`SSH_FX_PERMISSION_DENIED`.

## Order and limits

Requests on one handle are carried out one at a time, in the order sent. A request that names a path waits for every
request before it, and every later request waits for it. Requests on different handles proceed together, and their
replies may arrive in any order.

| Setting of `SftpServerSettings` | Default |
|---|---|
| `MaxDataBytes`: data in one read or write | 256 KiB |
| `MaxOpenHandles` | 64 |
| `MaxPendingRequests`: no more are read until one finishes | 64 |
| `ReorderWindowBytes`: how far ahead of the next byte a write may reach | 8 MiB |
| `MaxReorderBytes`: all held writes of a channel | 16 MiB |
| `IdleTimeout` | 5 minutes |

A held write counts as at least 1 KiB against the reorder budget. The idle timeout and cancellation work through the
streams, so the transport's asynchronous reads and writes must honour cancellation.

The session's own limits (file size, quota, listing size, open transfers) apply as well. A packet longer than the limit,
or of length zero, or a first packet that is not the version request, closes the channel. Any other malformed request is
answered with `SSH_FX_BAD_MESSAGE` and the channel goes on.

## Uploads

Storage targets take a file from start to end and publish it whole. The upload is committed, the pre-commit hook run and
the upload event raised when the client **closes the handle**. A refusal at that point is the status of the close.

| What the client does | Result |
|---|---|
| writes in order | stored |
| writes ahead of the next byte, within the window | held until the gap is filled |
| writes beyond the window, or goes back over written data, or overlaps | `SSH_FX_OP_UNSUPPORTED`; upload discarded |
| closes with a gap | `SSH_FX_BAD_MESSAGE`; upload discarded |
| opens an existing file without truncating and writes from any offset up to its length | the bytes before the offset are kept and the rest rewritten; if the result is shorter than the old file, `SSH_FX_OP_UNSUPPORTED` and the old file stays |
| opens for append | offsets are ignored and data is added at the end |
| opens and closes without writing | an existing file is unchanged |
| opens a file with a suspended upload without truncating, and closes without writing | `SSH_FX_BAD_MESSAGE`; nothing is published and the suspended upload stays |

These rules are the same on every target. Once a write has failed, every later request on the handle, the close
included, fails too, so a client that ignores the error cannot publish a damaged file. Keeping old bytes means copying
them through the server.

A user who may write but neither read nor list can create a file or replace it by truncating, but cannot carry on an
existing one.

### Interrupted uploads and resume

If the input ends, the channel is cancelled or the connection is lost while a write handle is open, the upload is
incomplete and no upload event is raised. When the input ends in an orderly way, requests already received are finished
first, so a close that was sent counts. A connection lost while a close is still being carried out (the pre-commit hook,
the commit) discards the upload.

On a target that keeps partial uploads (local, memory) the data is suspended, unless
`ResumeInterruptedUploads` is off; on other targets it is discarded. While an upload is suspended, `STAT` of that path
reports the suspended length to a user who may write, even where an older file is still in place; that is what a client
asks before resuming. Listings and downloads show only committed files. A client resumes by opening without truncation
and writing from the reported length; closing then commits.

If everything arrived and only the close was lost, the two sides have the same length: the package client then closes
with an empty write and the file is committed, while OpenSSH `sftp` declines to resume (observed with 10.2p1) and the
file has to be sent again.

Resuming assumes, as SFTP clients do, that the bytes already held are the start of the file being sent. Where nothing
was suspended and an older file is in place, a client that resumes adds the tail of its file to the old content.

## Attributes

Storage targets have no permission bits, owners or links.

- Reported permissions show what the user may do: directories `0755`, files `0644`, without the write bits for a user
  who may not write. No owner or group is reported.
- Setting permissions or owners succeeds and changes nothing, so that clients which set them after uploading work.
  It needs the write permission. OpenSSH's `chown` and `chgrp` stop in the client, which needs the current owner first.
- Setting the modification time works where the target can (local, memory) and is otherwise accepted and ignored.
  Set on an upload's handle, it is applied after the commit.
- Changing a file's size is refused.

## Status codes

Version 3 has nine codes: not found, permission denied (also a pre-commit refusal), unsupported and bad message have
their own; quota, limits, conflicts, unknown handles and storage failures are `SSH_FX_FAILURE`. Later versions report
invalid handle, file already exists, quota exceeded, directory not empty and not a directory. A `ReplyCode` set on an
exception, for example by the pre-commit hook, is sent as the status.

## Client

`SftpClient` covers listing, one entry, rename, delete, directories, attributes, free space, and streamed transfers of
files and whole directories with resume. Its local side is the one every client in this library uses
(`RecursiveAI.OneFileTransfer.Clients`): a stream, a local file or a storage target, with the same method names, commit
rules and results as the [FTP client](ftp-client.md). It differs where the protocol or the connection does:

| | SFTP client |
|---|---|
| Connection | a pair of streams that are already logged in. The `Storage` overloads need `SftpClientSettings.UserName` |
| Concurrency | calls may run concurrently; requests are multiplexed on the one connection |
| Recursive transfers | one file at a time, each pipelined; no extra connections |
| Rename | never replaces unless `overwrite` is asked for, which needs `posix-rename@openssh.com` |
| Listed entries | carry the POSIX mode bits |
| End of an upload | every write and the close are acknowledged, so the size is not asked for afterwards |

Reads and writes are pipelined; a transfer holds at most `MaxPendingRequests` blocks.

A download is committed only when the server has signalled the end of the file and, where it gave a size, that many bytes
arrived. A broken one leaves nothing in a storage target and no local file, unless partial downloads are kept.

An upload looks at its source before touching the remote file. If the source fails, changes length or the call is
cancelled, the remote file is not closed, so that a server which publishes on close takes nothing; a server which writes
in place, as OpenSSH's does, keeps what arrived.

Resuming an upload asks for the remote length and writes from there without truncating; a remote file longer than the
source is replaced. Where the server already has every byte, one empty write and the close are still sent. Resuming a
download continues a kept partial copy, and starts again if that is longer than the remote file.

Failures are the library's typed errors with the SFTP status code. Version 3 has no status for "already exists", so when
making a directory or renaming fails generally, the client looks whether something is at the target and reports a
conflict if so. A lost connection is a protocol error.

Everything a server says is untrusted: reply, listing and download sizes are bounded; a listed name that holds a slash or
a control character, or is not valid UTF-8, fails the listing; a name going to a storage target or local directory must
also pass the [path rules](paths.md), and a recursive download checks every name before it writes anything.

| Setting of `SftpClientSettings` | Default |
|---|---|
| `MaxPendingRequests` | 32 |
| `BlockBytes` | 64 KiB, or 32 KiB with a server that states no limit |
| `MaxReplyBytes` | 1 MiB |
| `MaxListingEntries`, `MaxListingBytes` | 100 000, 32 MiB |
| `MaxFileBytes` | 16 GiB |
| `MaxDirectoryDepth` | 32 |

The client sets no timeouts of its own: cancel the call, or dispose the client, to give up on a server that is silent.

## Interoperability checks

- `tests/Interop/openssh-sftp.sh` runs OpenSSH's `sftp -D` against the host in `tests/Interop/SftpHost`.
- `tools/fetch-sftp-peers.sh` unpacks OpenSSH's `sftp-server`; set `ONEFILETRANSFER_SFTP_SERVER` to run the client tests
  against it.

Observed with OpenSSH 10.2p1 and lftp 4.9.3: put, get, resume in both directions, listing, rename, delete, directories,
permissions and recursive copies work on the local and memory targets; lftp does so at versions 3, 4, 5 and 6.
