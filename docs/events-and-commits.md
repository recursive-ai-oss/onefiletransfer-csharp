# Uploads, events and audit

## Commit

An upload is written to temporary storage and becomes visible only when it is committed, which happens only after the protocol has seen the transfer complete. Until then the destination keeps its previous state.

- A connection that drops, a source that fails or a body shorter than announced cannot be committed.
- A discarded upload leaves nothing behind.
- Where the protocol can resume and the target can keep partial uploads, an interrupted upload may be suspended instead. A new upload to the same path, or its deletion, drops it.
- Parent directories must exist, except for protocols that address files by key.

Uploads that belong together, such as the attachments of one AS2 message, can be completed as a set: every one passes the pre-commit hook before any is published, a failure to publish one removes the new files already published, and the upload events follow only when all are in place. This is not a transaction of the store, and a replaced file is not brought back.

## The one-line servers

`SftpServer.Listen`, `FtpServer.Listen`, `WebDavServer.Listen`, `S3Server.Listen` and `As2Server.Listen` take the two hooks as plain callbacks:

```csharp
await using var server = SftpServer.Listen(2222, "host_key", auth: users,
    onUpload: async (user, path, stream) => await ImportAsync(user.Name, path, stream),
    preCommit: (user, path, stream) => Task.FromResult(path.Value.EndsWith(".csv", StringComparison.Ordinal)));
await server.RunAsync();
```

- `onUpload` gets the user, the path and the committed file open for reading; the stream is closed when the callback returns, and the client's reply waits for it. A callback that needs nothing to await can be a plain lambda.
- `preCommit` is the [pre-commit hook](#pre-commit-hook) with the same three arguments, over the staged content.
- `onUpload` also accepts the event form, `(upload, cancellationToken) => ...` returning a `ValueTask`, which carries the file entry and the connection and opens nothing by itself. On cloud storage the open stream of the first form costs one read request for each upload.
- Other events, limits and audit records are set on a `TransferHost`, passed to the server's `Start` method.

Every server's `RunAsync(cancellationToken)` completes once the server has stopped. It stops the server on Ctrl+C (`SIGINT`), on `SIGTERM` and when the token is cancelled, giving transfers in progress 10 seconds; a second signal ends the process. It also returns when something else calls `StopAsync` or disposes the server. The signals are taken only while `RunAsync` is awaited: an application with a lifetime of its own that must keep them calls `StopAsync` itself.

## Pre-commit hook

Runs once the content is complete and before it is visible, and can read it. Returning false, or failing for any reason, discards the upload. It applies to uploads, including appends, restarts and multipart completion, where it sees the whole resulting file. It does not run for renames or copies of stored files, so a rule about names is not enforced by it alone.

## Events

| Event | Raised |
|---|---|
| upload | once, after a commit |
| download | when the protocol reports the content as delivered |
| delete | once per deletion, also for a recursive one |
| rename | once, however the target performs it |
| login | per session; not per request on HTTP protocols |

A copy raises no event. Handlers are awaited before the peer gets its reply. A handler that fails does not undo or fail the action; the error is reported to the application.

## Audit

Separate from events, the audit sink receives a record of logins and refused logins, transfer starts and ends with byte counts and outcome, deletes, renames, copies, directory creation, refused paths, permissions, quotas and limits, and failed handlers. Records never contain passwords, keys, signatures or file content. Peer-supplied text in them has control characters replaced.
