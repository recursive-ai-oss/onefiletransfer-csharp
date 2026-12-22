# Uploads, events and audit

## Commit

An upload is written to temporary storage and becomes visible only when it is committed, which happens only after the protocol has seen the transfer complete. Until then the destination keeps its previous state.

- A connection that drops, a source that fails or a body shorter than announced cannot be committed.
- A discarded upload leaves nothing behind.
- Where the protocol can resume and the target can keep partial uploads, an interrupted upload may be suspended instead. A new upload to the same path, or its deletion, drops it.
- Parent directories must exist, except for protocols that address files by key.

Uploads that belong together, such as the attachments of one AS2 message, can be completed as a set: every one passes the pre-commit hook before any is published, a failure to publish one removes the new files already published, and the upload events follow only when all are in place. This is not a transaction of the store, and a replaced file is not brought back.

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
download is not reported as whole. Data the server copies from an open handle for a `copy-data` request is counted like data
sent.

A copy raises no event. Handlers are awaited before the peer gets its reply. A handler that fails does not undo or fail the action; the error is reported to the application.

## Audit

Separate from events, the audit sink receives a record of logins and refused logins, transfer starts and ends with byte counts and outcome, deletes, renames, copies, directory creation, refused paths, permissions, quotas and limits, and failed handlers. A protocol server records what it refuses itself with `TransferHost.ReportRefusal`; the FTP server does for an active-mode target that is not the client's own address or has a privileged port, and for the first connection to a passive port from another address (both `Connect`, denied).

A TLS handshake that fails on the HTTP or FTP server, control or data connection, is recorded as `Handshake`, failed, with the peer's address and the reason, which includes the platform's error text. Anyone who can connect can cause these, so at most 20 a minute are recorded over all peers, and one a minute for an address (an IPv6 /64 counts as one); the next record says how many were left out. `MaxHandshakeReportsPerMinute` changes the figure. Records never contain passwords, keys, signatures or file content. Peer-supplied text in them has control characters replaced.
