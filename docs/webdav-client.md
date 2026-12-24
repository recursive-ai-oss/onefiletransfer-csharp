# WebDAV client

This document describes behaviour, not an API.

`WebDavClient` (in `RecursiveAI.OneFileTransfer.WebDav`) works in one collection, given as an `http` or `https` URL, and
everything below it (RFC 4918). Its local side is the one every client in this library uses
(`RecursiveAI.OneFileTransfer.Clients`): a stream, a local file or a storage target, with the same method names, commit
rules and results as the [FTP client](ftp-client.md) and the [SFTP client](sftp.md).

The three agree on errors (missing is path not found, already there or of the wrong kind is path conflict, refused is
permission denied), replace files on upload and download, and do not replace on rename unless asked. Recursive transfers
read the whole tree first, skip links, stop starting files after a failure and have the same limits. A resumed upload sends
nothing if the server already has all of it (FTP and SFTP still send the empty write that publishes a cut upload) and
everything if the server's file is longer than the source. A file that is already as long as the source is
[compared, or marked as not compared](ftp-client.md#resuming-with-nothing-to-send).

Where it differs:

| | WebDAV client |
|---|---|
| Paths | names below the collection, unescaped; a leading slash changes nothing |
| Connection | HTTP keeps no session: calls run concurrently, a failed call leaves the client usable |
| Rename, copy | `MOVE` and `COPY` on the server; nothing is replaced unless `overwrite` is asked for, and a directory never is |
| Upload | one `PUT`; an upload can refuse to replace a file |
| Resume of an upload | a file cannot be added to: nothing is sent if the server's file has the source's length, otherwise all of it, replacing what is there (`StartOffset` 0) |
| Resume of a download | only the same version of the file, see below |
| Recursive transfers | 4 files at a time by default |
| Extras | locks and quota |

## Connecting and authentication

Connecting asks for the collection's properties, so a bad address, certificate or password fails there.

- The server certificate must chain to a trusted root and be for the host name. Other roots, another expected name,
  accepting any certificate, revocation checks and client certificates are settings, as for the FTP client. TLS 1.2 and 1.3.
- Only Basic authentication (RFC 7617), sent with every request. Over `http` it is refused unless
  `AllowBasicOverPlaintext` is set. Digest is not supported.
- Credentials and data go only to the URL's scheme, host and port. The one redirect followed is to the same resource with or
  without its trailing slash; any other is a protocol error.
- No proxy is used unless one is set.

## What a server says is untrusted

Replies are read with no DTD and no external reference, to at most 32 levels and `MaxListingBytes`. An href is taken apart
without a URL library, and the call fails if one:

- names another scheme, host or port, or is relative;
- lies outside the collection that was asked about, or deeper than its members;
- holds `.` or `..`, an empty name, an encoded slash, a control character, a query, or bytes that are not UTF-8;
- appears twice.

A name going to a storage target or local directory must also pass the [path rules](paths.md), and a recursive download
checks every name before it writes anything.

A server behind a proxy that writes its internal address or another path prefix into hrefs is refused too.

## Downloads

The path is looked at first: a directory is not downloaded as whatever page the server shows for it. A file is committed
when the whole body has arrived, as announced by its length or by chunked framing (by the listed size when there is
neither). A broken download leaves nothing in a storage target and no local file, unless partial downloads are kept.

Resuming asks for the rest with `Range` and `If-Range` and the strong entity tag the file had when the partial copy was
begun, and appends only a `206` reply that carries the same tag. Otherwise the download starts again. The tag is kept in
`<path>.partial.validator` for a local file, and in memory for a stream or storage target, so after a restart of the
program those start again. A server with no strong entity tags cannot be resumed from.

## Uploads

The body is streamed. `Expect: 100-continue` lets a server refuse a login, lock, condition or quota before the file is
sent. If the source fails or changes length, the request is broken off before its last block, so that a server which
follows HTTP stores nothing.

Refusing to overwrite looks for the file first and then sends `If-None-Match: *`. Where a server ignores the condition, a
file created between the two by someone else is replaced.

## Deleting

`DELETE` removes a whole tree, so deleting a file first checks that it is one, and deleting a directory first checks that
it is empty. Something added between the check and the delete goes with it, unless the directory is locked.

## Locks

`LockAsync` takes an exclusive or shared write lock, on a file or on a directory with everything below it. The client
remembers its locks until their timeout and names their tokens in the `If` header of every change they cover, including
changes inside a locked directory and deleting or moving a tree that holds locked files. `RefreshLockAsync` and
`UnlockAsync` follow RFC 4918 sections 9.10.2 and 9.11. A lock the server has dropped makes the next change fail with 412.
Disposing the client does not unlock.

## Errors

The library's typed errors, with the HTTP status as reply code.

| Status | Error |
|---|---|
| 401 | authentication failed |
| 403 | permission denied |
| 404, or 409 for a missing parent | path not found |
| 405 to `MKCOL`, 409, 412, 423 (locked) | path conflict |
| 413, 429 | limit exceeded |
| 507 | quota exceeded |
| other 5xx | remote storage |
| no connection, a cut or silent one | transfer protocol |

## Limits

| Setting of `WebDavClientSettings` | Default |
|---|---|
| `ConnectTimeout`, `ReplyTimeout`, `DataTimeout` | 30 s, 60 s, 60 s |
| `MaxListingEntries`, `MaxListingBytes` | 100 000, 32 MiB |
| Elements, attributes and CDATA sections in one reply (fixed) | 1 500 000 |
| `MaxFileBytes` | 16 GiB |
| `MaxDirectoryDepth` | 32 |
| `MaxConnections` | 4 |

Files are streamed in blocks, so their size is not held in memory.

## Servers checked

This library's server, and `rclone serve webdav` 1.76.1 over TLS (`tools/fetch-webdav-clients.sh` fetches it; set
`ONEFILETRANSFER_RCLONE` to run the tests). Observed with rclone 1.76.1:

- `MKCOL` of an existing directory answers 201, which is why the client looks first.
- `If-None-Match: *` on `PUT` is ignored.
- `Range` with `If-Range` is honoured and entity tags are strong.
- Quota properties are not reported.
- Locks work; the token it gives is a bare number.
