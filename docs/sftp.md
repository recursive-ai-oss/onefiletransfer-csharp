# SFTP

The `.Sftp` package holds an SFTP server and client. Over SSH they log in and encrypt with
[OneSsh](https://recursiveai.org/onessh/); the protocol itself also works over any pair of streams, such as a server
program's standard input and output.

## Hosting a server

```csharp
await using var server = SftpServer.Listen(2222, "host_key", auth: users,
    onUpload: async (user, path, stream) => await ImportAsync(user.Name, path, stream));
await server.RunAsync();
```

`auth` is any provider in [users-and-passwords.md](users-and-passwords.md): users from code or JSON, a password
file, `authorized_keys` files or a callback. Where each user's files go is the user's `Storage`. The callbacks and
`RunAsync` are described in [events and commits](events-and-commits.md#the-one-line-servers).

**Host key.** Clients remember it, so it must not change. Given a path, `Listen` reads the private key file there
(Ed25519, ECDSA or RSA, unencrypted; in OpenSSH's format, or PEM as OpenSSL writes it). If there is no file it makes one (ECDSA P-256) that only its owner can read: mode
600, and on Windows an access list naming only the current user. A file that is there and is not a key is an error and is
never overwritten; on Unix, one that others than its owner can get at is refused. `ssh-keygen -y -f host_key` prints the
public key for a client's `known_hosts`. `SftpHostKey.LoadOrCreate` and `SftpHostKey.Load` (which takes a passphrase) do
the same for a server configured through settings. The ECDSA PEM files that the `ssh-keygen` of macOS writes with `-m PEM`
or `-m PKCS8` are not read; `ssh-keygen -p -f <file>` rewrites one in OpenSSH's format. `Listen` also takes a key object in place of the path.

To host the server in an ASP.NET Core application, see [aspnetcore.md](aspnetcore.md#sftp).

`SftpServer.Start(SftpServerSettings)` takes a shared `TransferHost` (limits, events, audit), the address, several host
keys, the channel settings below and a sink for the SSH layer's own audit records.

- **Audit:** the record of a successful login names the key exchange, host key algorithm, cipher and MAC in `Detail`.
- **Logins:** password and public key. User certificates and keyboard-interactive are not accepted.
- **What a client gets:** the `sftp` subsystem. Shells, commands, terminals, port and agent forwarding and other
  subsystems are refused.
- **Back-off:** every wrong password is audited and counts against the address and the user name, as in
  [limits.md](limits.md). A client offers its public keys one by one until one fits, so refused keys are treated
  together: a connection that ends without logging in counts as one failure, however many keys it offered, and one that
  logs in counts none for them. The audit record for such a connection is a denied login saying `3 public keys refused`;
  `SshAudit` also receives each offer. While an address or name is backing off every key is refused, and a key refused
  for that reason looks to the client like an unknown one. The SSH layer ends a connection after six failed attempts, so
  a client with many keys should still name the one to use (`ssh -o IdentitiesOnly=yes -i key`).
- **Limits:** connections overall and per address are counted before a byte is exchanged; sessions per user at login; the
  time to log in is `TransferLimits.LoginTimeout`.
- **Idle:** a channel is closed after `IdleTimeout` without a request, and a connection that has had no SFTP channel open
  for that long is closed too.
- **Stopping:** `StopAsync(token)` stops accepting and ends each session once it has no file open. A session that closed
  an upload less than 2 seconds before that is left until the 2 seconds are over, so that a client which uploads under a
  temporary name can still rename it. Uploads in progress may finish until the token is cancelled. `DisposeAsync` cuts everything off. A cut upload is handled as under
  [Interrupted uploads](#interrupted-uploads-and-resume).
- **Audit:** the host's records of an SFTP connection carry a `ConnectionId`, the same as in the records `SshAudit`
  receives from the SSH layer.
- **Algorithms** are OneSsh's defaults.

## Connecting

```csharp
await using SftpClient client = await SftpClient.ConnectAsync(new SftpConnectionSettings
{
    Host = "files.example.com",
    UserName = "alice",
    Password = password,                                     // or PrivateKey
    HostKeyVerifier = SshHostKeyVerifiers.KnownHosts("known_hosts"),
});
await client.DownloadAsync("reports/today.csv", Storage.Local("/srv/incoming"));
```

There is no default host-key decision. Give the expected key (`SshHostKeyVerifiers.PublicKey` or `Fingerprint`), a
`known_hosts` file, or an `ISshHostKeyVerifier` of your own. An unknown or changed key fails with an
`SshHostKeyException` before anything secret is sent. Storage targets are resolved for the login name unless
`Client.UserName` says otherwise. Disposing the client closes the connection. The SSH agent and `ssh_config` are not
read.

A server that goes silent does not hold a call for ever: when requests wait and the server has sent nothing and taken
nothing for `SftpClientSettings.ReplyTimeout` (60 seconds), every call in progress fails and the client is unusable. Any
byte that moves starts the time again, so a slow transfer is not cut.

While a request that changes something waits, the limit is ten times as long (10 minutes by default): opening, writing,
closing, renaming, removing, setting attributes, making or removing a directory, and every extension request. A server over
object storage does these by copying or deleting objects, which for a large file or folder takes long, and SFTP has no way
to ask a busy server whether it is still there. A server that has gone silent during one of these is given up on after that
longer time.

## Over other streams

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
| `RENAME` | never replaces, except with the version 5 and 6 overwrite or atomic flag; replacing needs Overwrite, here and in `posix-rename@openssh.com` |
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
| `MaxPendingBytes`: the memory those requests hold, data asked to be read included; no more are read while it is full | 4 MiB |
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
existing one. Opening an existing file for writing, truncating or not, needs Overwrite and is refused at `OPEN`.

### Interrupted uploads and resume

If the input ends, the channel is cancelled or the connection is lost while a write handle is open, the upload is
incomplete and no upload event is raised. A write to storage that this interrupts is part of the cut: what was taken
before it is kept. When the input ends in an orderly way, requests already received are finished
first, so a close that was sent counts. A connection lost while a close is still being carried out (the pre-commit hook,
the commit) discards the upload.

On a target that keeps partial uploads (local, memory, and the cloud targets, which keep whole parts; see [s3.md](s3.md))
the data is suspended, unless `ResumeInterruptedUploads` is off; on other targets it is discarded. While an upload is
suspended, `STAT` of that path, and `FSTAT` of a handle opened on it without truncation, report the suspended length to
a user who may write, even where an older file is still in place; that is what a client asks before resuming. Listings
and downloads show only committed files. A client resumes by opening without truncation and writing from the reported
length; closing then commits.

What a client that resumes can rely on:

- **The server may not have noticed the cut yet**, for as long as the idle time limit when the network gives no sign, or
  while it is still handing data to the storage target. Until then `STAT` reports the committed file as it was (or no
  file). Writing after its bytes, or from a position inside it, is refused with `SSH_FX_OP_UNSUPPORTED` while the same
  user has an upload of that path open on any connection to the server, and the file stays as it was: ask again later, or
  send the whole file. A matching size does not show that the upload is stored.
- **The suspended length can be less than what was sent, down to 0.** A target keeps only what it can carry on from: S3
  and Azure Blob whole parts and blocks (8 MiB by default), Cloud Storage multiples of 256 KiB, local disk and memory
  everything taken. `STAT` then reports 0 although an older file is in place: resume from 0, which is sending the whole
  file. Where the cut came before any of the data, nothing is suspended and `STAT` reports the older file.
- **A newer upload wins.** An upload still open when the same user starts another of the same path is not suspended when
  it is cut.
- This knowledge is in one server's memory. Servers that share a storage target do not see each other's open uploads.

So a listing and `STAT` differ for such a file, and have to. With the committed size from `STAT`, a client could not
resume over an existing file. With the suspended length in listings, a client that stops reading at the listed size would
cut downloads short without noticing: Cyberduck's `duck` 9.7.0 does that with the size it is given, and with such
listings a folder download of ours ended with part of the committed file and exit status 0. What remains is that `duck`
downloading that one file by name, which asks `STAT`, gets only that many bytes of it, as a user who may write and has a
kept upload there. OpenSSH `get` and `get -r` (10.2p1) read the whole committed file.

**A client that reads only up to the length `STAT` gives gets a short copy** of a file over which the same user has a kept
upload, and no error. It lasts until that upload is gone: the user resumes and completes it, uploads the file again from
the start, deletes the file or renames another onto it, or the storage target lets the kept upload expire. Other users are
given the committed length.

While an upload is suspended, a write that appends from another position than its length is refused. A write that does
not append, from any other position but the start, never fills what comes
before it from the older file: a position short of the suspended length is refused, and one beyond it (the older file's
size as a listing shows it, say) fails the upload unless the bytes between arrive. The older file and the suspended
upload both stay.

If everything arrived and only the close was lost, the two sides have the same length: the package client then closes
with an empty write and the file is committed, while OpenSSH `sftp` declines to resume (observed with 10.2p1) and the
file has to be sent again.

A suspended upload belongs to the user who sent it. Another user of the same directory sees only the committed file, or
none, and cannot resume or drop it; see [events-and-commits.md](events-and-commits.md#kept-uploads).

A server can lose a suspended upload and keep the file it was going to replace. A client that resumes then takes that
older file for its own cut upload, and would add the tail of one file to the other. SFTP has nothing that tells this apart
from appending to a file, or editing it from some position on (OpenSSH `reput` opens with the append flag and writes at the
length `STAT` gave; observed with 10.2p1). So where an upload over the file may have been lost, and whenever
`ResumeInterruptedUploads` is off, a write that appends, or starts inside the file, to an existing file that is not empty
and has no suspended upload is refused with `SSH_FX_OP_UNSUPPORTED`, and the file stays as it was. Writing the whole file
from its start works, with or without truncating. On S3, Azure Blob and GCS this is every such file, which gives up
appending and in-place editing there; on local disk and memory only after an actual loss. See
[lost uploads](events-and-commits.md#lost-uploads) for the list and what it does not cover.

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
source is replaced. Where the server already has every byte, one empty write and the close are still sent; what that means for a file that was already that long
is under [resuming with nothing to send](ftp-client.md#resuming-with-nothing-to-send). A server that
refuses to write at that position as unsupported, as this library's does once it has lost the cut upload, gets the whole
file instead if that loses nothing: the source can be read again, and there is no file at the path or the file is the
start of the source, which the client checks by downloading it. The result's `StartOffset` is then 0. Otherwise the call
fails with a path conflict and nothing is replaced; upload without resuming to replace the file. Resuming a
download continues a kept partial copy only after the
[checks of the FTP client](ftp-client.md#resuming-a-download), on the size and modification time the server reports.

Failures are the library's typed errors with the SFTP status code. Version 3 has one general failure status, and some
servers answer "no such file" for a directory used as a file, so after either the client looks at the path: something
already there when making a directory or renaming, a directory where a file was wanted, or a directory to remove that is
not empty, is a path conflict. A lost connection is a protocol error.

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

## WinSCP and FileZilla

Observed with WinSCP 6.7.2 on Windows (user on local disk) and FileZilla 3.69.6 on Linux (users on local disk and on S3,
against MinIO): password and Ed25519 key logins (RSA too with WinSCP), an unknown and a changed host key, listing,
upload, download and overwrite of single files, folders of many files and files of hundreds of megabytes, names with
spaces and other than ASCII, creating, renaming and deleting, modification times, and resuming after the connection
drops.

| | WinSCP | FileZilla |
|---|---|---|
| SFTP version | 3, because it does not know the server; its setting *Preferred SFTP protocol version* (`SFTPMaxVersion`) gets 4, 5 or 6 | 3 |
| Key file | its own `.ppk` format (`winscp.com /keygen key /output=key.ppk` converts) | an OpenSSH private key file, with the logon type *Key file* |
| Upload of a file over 100 kB | under `name.filepart`, then renamed | under its own name |
| A new file cut part way | carried on | sent again from the start, as a listing does not show the partial upload |
| A replaced file or a download cut part way | carried on | carried on |

In a WinSCP script, `-hostkey` takes the fingerprint as `ecdsa-sha2-nistp256 256 <digest>` for an ECDSA P-256 key, the
digest being what follows `SHA256:` elsewhere.

**WinSCP's temporary names.** `onUpload` is given `name`, not `name.filepart`: it is raised when WinSCP renames the
complete file, and the pre-commit hook is asked both when the file has arrived and before that rename (see
[uploads under a temporary name](events-and-commits.md#uploads-under-a-temporary-name)). To replace a file WinSCP deletes
the old one just before the rename, so the application gets a delete event and then the upload event. If the hook answers
yes the first time and no the second, the old file is already gone and the new one stays under its temporary name. WinSCP
sets the modification time after the rename, so a callback that moves the file away at once can make that step fail.

A user without the Delete permission can neither replace a file this way nor finish the rename, so WinSCP's upload of a
large file stays as `name.filepart` and is announced under that name; nothing stored is lost. For the file to get its own name, such users have to turn the
temporary name off (Preferences, Transfer, Endurance; `put -resumesupport=off` in a script), which gives up resuming.

## Interoperability checks

The tests also run OpenSSH against the server and the client against `sshd`, when these are set:
`ONEFILETRANSFER_OPENSSH` (the directory of `ssh`, `sftp` and `ssh-keygen`), `ONEFILETRANSFER_SSHD` (an `sshd` program,
run unprivileged on loopback with its own keys and configuration) and `ONEFILETRANSFER_S3_ENDPOINT`. Observed with
OpenSSH 10.2p1: `sftp` logs in by key and by password, uploads, lists, downloads, renames and deletes on the local and S3
targets; the client pulls a file from `sshd`.

- `tests/Interop/Sftp/winscp.ps1` (Windows) and `tests/Interop/Sftp/filezilla.sh` (Linux) repeat the WinSCP and FileZilla
  checks against `tests/Interop/SftpHost`.
- `tests/Interop/openssh-sftp.sh` runs OpenSSH's `sftp -D` against the host in `tests/Interop/SftpHost`.
- `tools/fetch-sftp-peers.sh` unpacks OpenSSH's `sftp-server`; set `ONEFILETRANSFER_SFTP_SERVER` to run the client tests
  against it.

Observed with OpenSSH 10.2p1 and lftp 4.9.3: put, get, resume in both directions, listing, rename, delete, directories,
permissions and recursive copies work on the local and memory targets; lftp does so at versions 3, 4, 5 and 6.
