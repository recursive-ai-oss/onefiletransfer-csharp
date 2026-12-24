# Uploads, events and audit

## Commit

An upload is written to temporary storage and becomes visible only when it is committed, which happens only after the protocol has seen the transfer complete. Until then the destination keeps its previous state.

- A connection that drops, a source that fails or a body shorter than announced cannot be committed.
- A discarded upload leaves nothing behind.
- Where the protocol can resume and the target can keep partial uploads, an interrupted upload may be suspended instead ([kept uploads](#kept-uploads)).
- Parent directories must exist, except for protocols that address files by key.

Uploads that belong together, such as the attachments of one AS2 message, can be completed as a set: every one passes the pre-commit hook before any is published, a failure to publish one removes the new files already published, and the upload events follow only when all are in place. This is not a transaction of the store, and a replaced file is not brought back.

## Kept uploads

A kept (suspended) upload belongs to the user who sent it, matched by user name, also after a restart where the target
keeps it that long. One is kept for each path and user.

- Only that user sees its length, resumes it or drops it. Another user with the same directory sees the committed file at
  that path, or nothing, and can upload, delete or rename there without touching it.
- A new upload by the owner to the same path, or their deleting or renaming onto it, drops it.
- Finishing it later replaces whatever is at the path by then, which needs `Permissions.Overwrite` if there is a file.
- On local disk, deleting a directory, and renaming it, take the kept uploads inside with it, whoever owns them.

A custom target implements this through the `owner` argument of `IResumableFileStore` and `IResumableUpload`.

### Lost uploads

A client that resumes assumes the server still has what it sent. If the server has lost that and an older file is at the
path, the client would add the end of one file to the start of the other. FTP and SFTP cannot say whether an append means
this or is a deliberate one, so the server refuses to add to a file whenever an upload over it may have been lost. It
counts as adding: FTP `APPE`, `REST n` then `STOR` with `n` above 0, and an SFTP write that appends or starts inside the
file, each with no kept upload, on a file that is not empty.

| Target | Refused |
|---|---|
| S3, Azure Blob, GCS, custom targets that do not set `KeepsSuspendedUploads` or cannot keep uploads | always: a restart loses every kept upload and leaves no trace |
| local disk | after an upload over the file was refused or failed, a process was killed during one, a kept upload of it expired, or a cut one was over `MaxPendingUploadsPerUser` |
| memory | after an upload over the file was refused or failed, or a cut one was over `MaxPendingUploadsPerUser` |

On local disk and memory everything else appends and edits as before. The refusal ends when the file is next written
whole, after the upload that was lost, or is deleted. It applies to every user of the file, since the temporary file a
killed process leaves does not say whose it was. A custom target that keeps uploads can report its own losses through
`IResumableFileStore.HasLostUploadAsync`.

The server also refuses to add to a file, on every target, while the same user has an upload of it open or suspended:
an upload that was cut may not have been noticed yet, and the file there is still the older one.

What this does not cover:

- A refusal counts on every protocol: an upload over a file that the server refused (quota, file size, the pre-commit hook)
  or dropped for any other reason is recorded, unless it was itself adding to the file. An upload refused before the server
  had opened it is not.
- A client that preserves times sets an old modification time after a whole upload. That leaves earlier losses settled,
  except one on local disk: where a process was killed during an upload, or a kept upload expired, and nothing has yet
  looked at that directory or that file since, the old time brings the refusal back until the file is written again without
  its time being put back.
- A power cut or crash of the machine can lose the temporary file itself.
- FTP and SFTP clients take whatever is at the path for the start of their file. Where another user or program put a
  different file there, resuming joins them.

## The one-line servers

`SftpServer.Listen`, `FtpServer.Listen`, `WebDavServer.Listen`, `S3Server.Listen` and `As2Server.Listen` take the two hooks as plain callbacks:

```csharp
await using var server = SftpServer.Listen(2222, "host_key", auth: users,
    onUpload: async (user, path, stream) => await ImportAsync(user.Name, path, stream),
    preCommit: (user, path, stream) => Task.FromResult(path.Value.EndsWith(".csv", StringComparison.Ordinal)));
await server.RunAsync();
```

- `onUpload` gets the user, the path and the committed file open for reading; the stream is closed when the callback returns, and the client's reply waits for it (the reply to the rename, for a file uploaded under a [temporary name](#uploads-under-a-temporary-name)). A callback that needs nothing to await can be a plain lambda. On cloud storage the stream cannot seek; its `Length` is what the service declared for the response, and `upload.Entry.Length` in the event form always has the size.
- `preCommit` is the [pre-commit hook](#pre-commit-hook) with the same three arguments, over the staged content.
- `onUpload` also accepts the event form, `(upload, cancellationToken) => ...` returning a `ValueTask`, which carries the file entry and the connection and opens nothing by itself. On cloud storage the open stream of the first form costs one read request for each upload.
- Other events, limits and audit records are set on a `TransferHost`, passed to the server's `Start` method.

Every server's `RunAsync(cancellationToken)` completes once the server has stopped. It stops the server on Ctrl+C (`SIGINT`), on `SIGTERM` and when the token is cancelled, giving transfers in progress 10 seconds; a second signal ends the process. It also returns when something else calls `StopAsync` or disposes the server. The signals are taken only while `RunAsync` is awaited: an application with a lifetime of its own that must keep them calls `StopAsync` itself.

## Uploads under a temporary name

Some clients upload a file under a temporary name and rename it once it is complete. So that the application hears of the
file under its own name, the host's `TemporaryUploadSuffixes` lists the endings of such names:

| Default ending | Client |
|---|---|
| `.filepart` | WinSCP, for files over 100 kB |
| `.????????.partial` | rclone over SFTP and FTP (its `--inplace` option turns this off) |

A `?` stands for any one character, and the comparison is case-sensitive. For a file whose name has such an ending:

- Committing it raises no upload event. The pre-commit hook runs as for any upload, and is given the name without the
  ending.
- Renaming it to a name without an ending raises the upload event for the new name, and no rename event. Before the rename
  the pre-commit hook runs again, for the new name and over the stored file; if it refuses, the rename fails and the file
  stays where it was. A hook therefore sees such a file twice and has to give the same answer to be let through. It runs
  both times because nothing is remembered between the two steps: the file may have been renamed or copied to the
  temporary name without the hook ever seeing it.
- Renaming it to another temporary name raises the rename event, and deleting it the delete event.
- A file that is never renamed is never announced, although it is stored, counts against the quota and can be downloaded.

Only names count, so a restart or a new connection between the upload and the rename changes nothing. A file that merely
happens to have such a name is treated the same way. If the file is written again while the hook is reading it, the rename
fails; the check compares length, modification time and ETag, so it rests on what the storage target records.

The endings do not apply to S3 and AS2, which have no rename, or to a user without the Delete permission, who may not
rename: for them the name is an ordinary one and the file is announced under it. Permissions and quota are otherwise as for
any file. In particular, renaming over an existing file needs Overwrite.

An empty list turns this off. It is set on a `TransferHost`, so with the server's `Start` method, or as
`temporaryUploadSuffixes` in [ASP.NET Core](aspnetcore.md) configuration.

Audit records always carry the names the client used.

## Pre-commit hook

Runs once the content is complete and before it is visible, and can read it. Returning false, or failing for any reason, discards the upload. It applies to uploads, including appends, restarts and multipart completion, where it sees the whole resulting file. It does not run for copies of stored files, or for renames other than from a [temporary name](#uploads-under-a-temporary-name), so a rule about names is not enforced by it alone.

## Events

| Event | Raised |
|---|---|
| upload | once, after a commit; for a [temporary name](#uploads-under-a-temporary-name), when the file gets its own |
| download | when the protocol reports the content as delivered |
| delete | once per deletion, also for a recursive one |
| rename | once, however the target performs it; not for the step from a temporary name, which raises upload |
| login | per session; not per request on HTTP protocols |

A download event is raised for each response delivered, not for each file: a client that fetches a large file in ranges, or
resumes one, raises several. Each says which part was read for the peer (`Range`, the span from the first byte to the last),
whether that was every byte of the file (`IsWholeFile`), and how many bytes were read (`BytesRead`).

| Protocol | The event covers |
|---|---|
| FTP | what one `RETR` sent; after `REST`, the rest of the file |
| S3, WebDAV | what one `GET` sent; with a `Range` field, that range. `HEAD` raises nothing |
| SFTP | what was read through one handle, raised when it is closed, and only if the last byte of the file was among it |

An SFTP client reads at any offset, in any order, so `IsWholeFile` means that every byte was asked for at least once, however
the reads were ordered, and `Range` may have gaps inside it. A client that splits a file over several handles raises the event
only for the one that reached the end, which is not the whole file. A handle tracks up to 4096 separate pieces; past that the
download is not reported as whole. Data the server copies for itself for a `copy-data` request is not a download and is not
counted.

A copy raises no event. Handlers are awaited before the peer gets its reply. A handler that fails does not undo or fail the action; the error is reported to the application.

## Errors in callbacks

An exception thrown by an event handler, the pre-commit hook, the authenticator or the audit sink goes to
`TransferEvents.OnHandlerError`; the one-line `Listen` methods take it as `onError`, which also receives storage failures of the
S3, WebDAV and AS2 servers. A failing hook still refuses the upload, and a failing authenticator still refuses the login.

With no handler, the exception's type and stack trace are written to standard error, so that a bug in a callback does not go
unnoticed. The message is left out: it can quote file contents or credentials. A handler given by the application gets the
whole exception and should take the same care. To silence the default, pass one that does nothing. Hosted in ASP.NET Core,
these go to `ILogger` and not to standard error.

## Audit

Separate from events, the audit sink receives a record of logins and refused logins, transfer starts and ends with byte counts and outcome, deletes, renames, copies, directory creation, refused paths, permissions, quotas and limits, sessions the application ended ([ending a user's sessions](storage-and-users.md#ending-a-users-sessions)), and failed handlers. A protocol server records what it refuses itself with `TransferHost.ReportRefusal`; the FTP server does for an active-mode target that is not the client's own address or has a privileged port, and for the first connection to a passive port from another address (both `Connect`, denied).

A TLS handshake that fails on the HTTP or FTP server, control or data connection, is recorded as `Handshake`, failed, with the peer's address and the reason, which includes the platform's error text. Anyone who can connect can cause these, so at most 20 a minute are recorded over all peers, and one a minute for an address (an IPv6 /64 counts as one); the next record says how many were left out. `MaxHandshakeReportsPerMinute` changes the figure. Records never contain passwords, keys, signatures or file content. Peer-supplied text in them has control characters replaced.
