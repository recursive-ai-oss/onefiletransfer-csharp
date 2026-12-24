# The WebDAV server

`RecursiveAI.OneFileTransfer.WebDav` serves RFC 4918 classes 1 and 2 over any storage target. `WebDavServer.Listen` starts
HTTPS with Basic authentication; `WebDavServer.Start` takes `WebDavServerSettings`. The request handling is
`WebDavHandler`, written against `HttpExchange`, so another HTTP server can carry it.

```csharp
await using var server = WebDavServer.Listen(443, tls, auth: users, onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} {path}"));
await server.RunAsync();
```

The callbacks and `RunAsync` are described in [events and commits](events-and-commits.md#the-one-line-servers).

## Methods

| Method | Notes |
|---|---|
| `OPTIONS` | `DAV: 1, 2`, `MS-Author-Via: DAV`, `Allow`. Needs a login like everything else |
| `GET`, `HEAD` | Files only (405 on a collection). One range, conditional requests. `Content-Security-Policy: sandbox` and `nosniff`, so that uploaded pages do not run as the server's own |
| `PUT` | 201 or 204. Committed only when the whole body has arrived. `Content-Range` is refused |
| `DELETE` | Collections with everything below them |
| `MKCOL` | A request body gets 415 |
| `COPY`, `MOVE` | `Destination` on this server, `Overwrite`, `Depth` (0 or infinity for COPY) |
| `PROPFIND` | allprop (with include), propname, named. Depth 0 and 1; infinity is refused with `propfind-finite-depth` unless `AllowInfiniteDepth` is set. The listing is read whole before the reply starts; one over `MaxListEntries` (100 000) gets 507 ([what a reply can cost](#what-a-reply-can-cost)) |
| `PROPPATCH` | All or nothing |
| `LOCK`, `UNLOCK` | Exclusive and shared write locks, depth 0 and infinity, refresh, `Timeout` |

`If` is evaluated as in RFC 4918 section 10.4: 412 when no list holds, at most 64 conditions.

## Authentication

Basic over TLS, with the password check cached as described in [the HTTP server notes](http-server.md). A client
certificate that the TLS settings accept is tried first when there is no `Authorization` field; one the provider does not
know gets the password challenge. A request from a user who already has as many sessions as allowed gets 503 with
`Retry-After`, however it logs in ([limits](limits.md#sessions-and-pending-uploads)). Plaintext needs
`AllowBasicOverPlaintext`. A password that is not valid UTF-8 is read as Windows-1252.

## Paths

The URL path below `PathBase` is the path below the user's root. Nothing is tidied: dot segments, empty segments,
encoded slashes and backslashes, names the [path rules](paths.md) refuse, and an absolute target or `Destination` naming
another host are refused and audited. `Destination` on another host gets 502, the rest 403 (400 when malformed). An href
never names anything above the user's root.

## Permissions

The session checks each operation. `COPY` needs read and write, `MOVE` write and delete, replacing a collection delete,
`LOCK` and `PROPPATCH` write. A user without list can read and write known files but not list a collection.

Replacing a collection, or a file by a collection, removes what is there first (RFC 4918 section 9.8.4), and the two steps
are not atomic. What can refuse the second step is asked before the first: permissions, locks, the pre-commit hook for a
move from a temporary name, and for `COPY` the size of the tree and the quota. A failure of the storage target itself, or
a concurrent change, can still leave the destination removed and nothing in its place.

`PUT` onto an existing file, and `COPY` or `MOVE` onto anything that exists, also need Overwrite. One exception: an empty file
can be filled by a user who holds a lock on it and sends its token, because some desktop clients create a file empty, lock it
and then send the content. A client that fills an empty file without a lock is refused.

## What a reply can cost

A `PROPFIND` writes some things once for every resource it lists, so these are bounded:

- the locks on a resource (16, `MaxLocksPerResource`) and each lock's owner (1024 characters, `MaxLockOwnerCharacters`).
  The desktop and command-line clients tried take one exclusive lock with an owner under 100 characters;
- the property names asked for, namespaces included (4096 characters together, `MaxRequestedPropertyNameCharacters`;
  more gets 400). The longest request seen from those clients has 389;
- the entries themselves (`MaxListEntries`). A longer folder gets 507, never a list that stops short.

- the locks written into one reply altogether, counted once for every entry they cover (256 Mi characters,
  `MaxLockDiscoveryCharacters`; more gets 507 before the reply starts). One lock on a folder of 100 000 entries comes to
  about 50 million. A request that names its properties and leaves `lockdiscovery` out is not held to this.

## Locks

- A user who may write but neither read nor list is answered 201 to a `LOCK` on any name, taken or free, as to a `PUT`:
  200 would say that a file is there.
- Locks are held in memory by the handler, keyed by the storage target and the path in it, so users who share files share
  their locks. A restart forgets them: a client's next request with an old token gets 412 and it locks again.
- **A lock binds WebDAV clients of the same handler only.** Another protocol, the application, or a second server over the
  same files can change a locked file. A client that sends the entity tag in `If` notices.
- A token works only for the user who took the lock. Another user with the token gets 423 on a change and 403 on `UNLOCK`.
- A lock's `owner` element is at most `MaxLockOwnerCharacters` (1024) characters; longer gets 400.
- A lock lasts at most `MaxLockTimeout` (1 hour), also when a client asks for longer or forever. `MaxLocksPerUser` (1000) and
  `MaxLocks` (10 000) bound them; beyond them `LOCK` gets 507.
- At most `MaxLocksPerResource` (16) locks are in force on one resource, those inherited from collections included. Only
  shared locks can stack. Beyond it `LOCK` gets 507.
- While a change is being made (an upload in progress, say), another user cannot take a lock over it: 423.
- `DELETE` or `MOVE` of a collection holding a member locked by someone else changes nothing and reports each in a 207.
- **A lock on a name with no file** makes an empty resource that exists only in the server: it is listed, read as empty
  and guarded, but nothing is written to storage, no hook or event runs for it, and it is gone if unlocked or expired
  before a `PUT`. RFC 4918 section 7.3 asks for an empty resource; this keeps empty placeholders out of storage.
  `COPY` and `MOVE` of one get 404.

## Properties

Live: `resourcetype`, `displayname`, `getlastmodified`, `getetag`, `getcontentlength`, `getcontenttype`, `supportedlock`,
`lockdiscovery`. `creationdate` is not reported: storage does not keep it. `quota-available-bytes` and `quota-used-bytes`
(RFC 4331) are reported on collections, when asked for by name, for users with a quota.

Properties in the `DAV:` namespace cannot be set. **Others are kept in memory**, so that the Windows and Office clients,
which set file times and attributes after saving, succeed without the server claiming what it drops. They follow `COPY`,
`MOVE` and `DELETE` made through WebDAV and are lost on restart. `Win32LastModifiedTime` is also set on the file where the
storage target can set times.

What they may take is bounded:

- At most 32 properties per resource and 4096 characters each (507 beyond).
- `MaxPropertyBytesPerUser` (4 MiB) for one user and `MaxPropertyBytes` (64 MiB) over all. The server counts text as
  UTF-16 plus a fixed cost per property and per resource. A `PROPPATCH` that does not fit changes nothing: every property
  in it gets status 507 in the 207 reply.
- One exception, because the Windows client sets these on every file it copies: resources holding only properties in the
  `urn:schemas-microsoft-com:` namespace are forgotten, oldest first, when their own user needs the room. No user loses
  properties for another, so enough users at their budgets fill the total and others then get 507.
- A copy counts against the user who makes it; a moved resource stays with its holder. What no longer fits is not
  carried along; the `COPY` or `MOVE` itself still succeeds.

## Events

Each completed `PUT` raises `onUpload` once. Desktop clients often send an empty `PUT` first and the content second:
that is two uploads. `MOVE` raises a rename, not an upload, and the pre-commit hook does not run on it; clients that save
by writing a temporary file and renaming it (see below) therefore have the hook see the temporary name. The exception is a
move from a [temporary name](events-and-commits.md#uploads-under-a-temporary-name) such as `name.filepart`. `._` files and
`.DS_Store` from macOS are ordinary files.

## Request limits

Documents: `MaxRequestDocumentBytes` (1 MiB), no DTD, no external reference, 32 levels, 10 000 elements and attributes.
The HTTP limits are in [limits](limits.md).

## Clients checked

`tests/Interop/WebDav` drives curl 8.18.0, cadaver 0.28 (with neon 0.36.0) and rclone 1.76.1 (vendor `other`) over TLS on
loopback, onto local disk and onto an S3 server: upload, list, download, copy, move, delete, make and remove collections,
and with cadaver lock, discover and unlock. `tools/fetch-webdav-clients.sh` fetches the pinned cadaver and rclone.
Observed:

- cadaver asks about a certificate the system does not trust only when it runs on a terminal; otherwise it rejects it.
- cadaver locks with depth 0, exclusive, and its timeout is shortened to `MaxLockTimeout`.
- rclone copies and renames within one server with `COPY` and `MOVE`.

## Memory

Transfers are streamed, and a listing is written as it is read, so neither a file's size nor a reply's size is held in
memory. The local disk target does read a whole directory to produce each page of it: a very large directory costs memory
in proportion to its entries, and time in proportion to entries times pages.

## Desktop clients

### Windows (the WebClient service)

Recorded with Windows 11 build 26300 on loopback: over HTTPS with Basic authentication, and over plain HTTP with the server
logging the client in. `tests/Interop/WebDav/windows.ps1` repeats the file operations (`-Https` for TLS),
`windows-explorer.md` beside it lists the steps in Explorer, and `WebDavClientSequenceTests` replays the request sequences.

- **Set up:** the certificate must chain to a root the machine trusts. With that, `net use` signed in over TLS with a user
  name and password without any change of setting. The address is `\\host@SSL@port\DavWWWRoot`.

- Listing, upload, open, overwrite, rename, move, copy and delete worked for files and a directory, with spaces, letters
  outside ASCII, `#`, `%` and `+` in names, through a mapped drive; and saving, changing part of a file, copying, renaming
  and deleting by the UNC path. In Explorer: listing, paste, rename, copy, copying a file of 45 MB to the local disk,
  delete, making and renaming a folder; Notepad saved in place.
- A new file is an empty `PUT`, `LOCK`, `PROPPATCH`, `HEAD`, `PUT`, `PROPPATCH`, `UNLOCK`, so `onUpload` runs twice.
  Saving over a file has no empty `PUT`. A copy within the share is a `GET` and a new upload, never `COPY`.
- `LOCK` is sent without `Depth`, and `If` without a resource tag.
- A file of 60 MB uploaded. Downloading it failed in the client, which sent no `GET`: "The file size exceeds the limit
  allowed and cannot be saved". `FileSizeLimitInBytes` is 50,000,000 unless an administrator raises it.
- The client opens a new connection for most requests and keeps the old ones open. The HTTP server closes the longest-idle
  one at its connection limit; see [limits](limits.md). A proxy or another host in front of `WebDavHandler` has to allow
  for this too.
- **Passwords that are not ASCII** are sent in the system's ANSI code page, not UTF-8. The server reads Windows-1252, so
  they work from a system with a Western code page. From one with another code page, letters outside ASCII are read
  wrongly and the sign-in is refused.
- Not yet tried: a folder of several thousand files (`FileAttributesLimitInBytes` bounds a listing).

### LibreOffice

Recorded with LibreOffice 26.2.6 (Writer and Calc) on Linux over HTTPS with Basic authentication, opening documents by
their `https://` address, which uses LibreOffice's own WebDAV client. `tests/Interop/WebDav/libreoffice.py` repeats it.

- Open, edit, save, save again, save as and close all worked. The saved file matched what the program showed each time,
  no file of its own was left beside the document, and closing released the lock.
- A second user opening a locked document is told that another user has locked it and can open it read-only. The first
  user's saves and lock are not disturbed.
- It asks for locks of 180 seconds and refreshes them while the document is open. It refreshed in time when the server
  granted only 40.
- A password that is not ASCII is sent as UTF-8.
- **Set up:** the certificate must chain to a root the system trusts. LibreOffice showed no way to accept another, in its
  dialog or its profile, and `SSL_CERT_FILE` made no difference. With a certificate from a public or company authority
  there is nothing to do; a private one has to be added to the system's trust store.

### The macOS WebDAV client

Recorded with macOS 27.0.1 (`WebDAVFS/3.0.0`) over plain HTTP on loopback with Basic authentication, through
`mount_webdav` and ordinary file commands on the mounted volume. `tests/Interop/WebDav/macos.sh` repeats it. This is the
client that Finder's volumes use, but Finder itself has not been tried, nor TLS.

- Creating, copying, overwriting, saving by renaming over a file, renaming and deleting files and folders worked, with
  spaces, letters outside ASCII, `#`, `%` and `+` in names. Nothing was left locked.
- A new file is an empty `PUT`, then `LOCK`, `PUT` and `UNLOCK`, so `onUpload` runs twice.
- Extended attributes are stored as `._` files beside their files. They are uploads like any other, so hooks and events
  see them, and so do the user's other clients.

### Not yet tried

The Office tests replay sequences Office is publicly described as making: by URL (`LOCK`, `GET`, refresh, `PUT`,
`UNLOCK`) and Word on a mapped drive (temporary file and renames). They are reconstructions, not captures.

- **Microsoft Office**: `tests/Interop/WebDav/office.ps1` drives Word and Excel.
- **Finder** itself: connect with Cmd-K; copy files and folders in and out; save from TextEdit and Preview; eject.
