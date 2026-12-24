# Storage and users

This document describes behaviour, not an API. Every protocol package goes through the same model, so these rules hold on all of them.

## Users

A user is a name, a storage location that is the user's root, a set of permissions and an optional quota. The permissions and quota are read once, at login.

Permissions:

| Permission | Allows |
|---|---|
| Read | downloading; reading file details |
| Write | uploading new files, resuming unfinished uploads, multipart uploads, setting modification times |
| Overwrite | with the permission for the operation: replacing, truncating or appending to an existing file, or renaming, moving or copying onto one |
| Delete | deleting files and directories |
| List | listing directories; reading file details |
| CreateDirectory | creating directories |

Rename needs Write and Delete. Copy needs Read and Write, plus CreateDirectory for a directory. Any permission at all allows entering a directory and asking for the space used. A permission is checked before the storage is touched, so such a refusal does not reveal whether a name exists. A user created without saying otherwise has all permissions inside the root.

**A drop box** is a user without Overwrite (in configuration, for instance `read,write,list,mkdir`, or `write` alone): files can be added and never replaced. The check is made again when an upload is published, so a file that arrives meanwhile is kept too. Refusing to replace tells the user that the name is taken, even one who may neither list nor read; the reply says no more than "permission denied". Carrying on an unfinished upload of a new file is not an overwrite. Kept uploads are not tied to a user, so users who share a root can carry on, or drop, each other's.

## Authentication

Nothing is reachable without an authentication provider. A provider receives a password, an SSH public key whose possession the protocol has already verified, or a TLS client certificate, and returns a user or nothing. Schemes that sign requests (SigV4) look up an access key, which returns the secret and the user; the protocol verifies the signature and reports the verdict. An access-key login that ends without a verdict counts as a failure. The built-in providers, password hashes, keys, certificates and file formats are in [Users, passwords, keys and certificates](users-and-passwords.md).

## Ending a user's sessions

A session keeps the `User` it logged in with: removing the user or changing their rights does not touch a connection that
is already open. After changing the provider, call `TransferHost.EndSessionsAsync(userName)`. It ends every session of
that user name on every server that shares the host. Every server has it as `Host`, so for one started with `Listen`:

```csharp
await server.Host.EndSessionsAsync("alice");
```

Each `Listen` makes a host of its own; servers that are to be reached with one call share one (`Start`, or ASP.NET Core).
The library's
providers do not call it, not even when the password file is read again: they are not tied to a host, and do not work out
which users changed.

- Each session refuses further operations, and its `Ended` token is cancelled. The protocol servers then drop the
  connection that carries it: FTP (421 when no transfer is running), the whole SSH connection for SFTP, and the HTTP
  connection of a running WebDAV, S3 or AS2 request. A front end of your own should watch `Ended`.
- Transfers in progress stop as when a connection is lost. Nothing half-written is published; a partial upload is kept or
  discarded as after a lost connection.
- When the call returns, those sessions change nothing more in the storage target: nothing is published, deleted, renamed,
  copied or created. The call waits for a change the target is already making, so it takes as long as that change does
  (the rename of a large directory on an object store, for instance). A target that hangs makes it wait for as long as it
  hangs; cancelling the call's token ends the wait. The sessions are ended all the same, but the change being made may then
  still happen. A recursive
  delete or copy stops where it is and leaves the rest. A request a remote service had not answered when the connection was
  cut may still be carried out by the service.
- A login checked before the call and not yet finished opens no session, and a remembered HTTP login is checked again.
- Nothing stops the user logging in again. A client that retries does so, with what the provider says then.
- Kept uploads, pending multipart uploads and WebDAV locks stay until they expire or are removed.
- Each ended session is audited as `EndSession`; a call that finds none is audited too.

## Stopping a server while the storage target is busy

A client going away does not cancel a delete, a directory creation, a time change or a commit that the target has started.
Forcing a server down does: when the token given to `StopAsync` is cancelled, or the server is disposed, the target's token
is cancelled too, and a change it has not answered is no longer waited for (the audit record says so). Such a change may still
happen, and raises no event. `StopAsync` and `DisposeAsync` then return within a few seconds even if the target ignores its
token. With Kestrel hosting, stopping is bounded by the web server.

## Storage targets

A target is a tree of files. Paths given to it are relative to its own root, already normalised and checked. A user's root is a directory inside a target, usually produced by a template such as `{user}`. A template accepts only a user name that is a single safe path name. Targets given without a template default to one directory per user on a server; sharing one root has to be asked for.

A client is one program fetching and sending, so a target it is handed is used as written: `client.DownloadDirectoryAsync("outbox", Storage.Local("incoming"))` writes into `incoming/`, and `Storage.S3("inbound")` means the top of the bucket. A template that names `{user}` still expands, to the name the client signs in with (for AS2, its own AS2 name).

A target stores and streams files; no operation needs a whole file in memory. It may also:

- keep interrupted uploads for resuming (one per path and user; see [kept uploads](events-and-commits.md#kept-uploads));
- take multipart uploads, numbered parts in any order, assembled at completion;
- set modification times (`CanSetLastModified`, false unless the store says so).

## Local disk

A directory on a local or mounted file system. `Storage.Local("/data/{user}/inbox")` gives each user that directory; a path without `{user}` gives each user a directory of their own under it. The part of the path before the first name containing `{user}` is the target's root. It is trusted, may contain links, and is created on first write.

### Confinement

- Below the root, no symbolic link, junction or other reparse point is followed, wherever it points. A path that names one or goes through one is refused with a permission error, for every operation that looks it up; SFTP `realpath`, `expand-path` and `statvfs` only check how the name is spelled, so they answer without following the link. Links are left out of listings, and a directory holding one is not empty. This includes a user's own directory: point the template at the real directory, or mount it there.
- A name must be spelled exactly as it is on disk. On a case-insensitive or normalising file system, or with Windows short (8.3) names, another spelling is not found when reading or deleting and is a conflict when writing. Two user names that differ only in case therefore never share a directory: whoever is second sees nothing and cannot write. A rename may change only the spelling of a name.
- Names starting `.~oft-`, in any case, are reserved and refused. On Windows the characters `< > " | ? *` are refused too.

### What someone with other access to the directory can still do

The target offers no way to create a link, so none of this is open to a transfer peer.

- Hard links and mount points below the root look like ordinary files and directories and are served.
- A named pipe or device file is taken for a file; opening a pipe can block the request.
- A directory can be swapped for a link between the check of a path and its use. A file that is opened is checked before anything is read from it or written to it: the path is walked again on every system, and on Linux what the system says was opened is compared as well. Before an upload is renamed into place its temporary file is walked to again. On Windows and macOS the second walk is all there is, so a swap made just before the open and undone before the walk can still redirect that one open: for reading, another file's content; for writing, an empty new file can be left elsewhere, and a resumed upload could continue in another file of the temporary file's name. Between the last walk and a rename, and when deleting, renaming, creating a directory, setting a time or listing, there is a short window of this kind on every system.
- A file planted under a reserved name is deleted by cleanup if it is shaped like one of the target's own.

### Uploads

An upload is written to a reserved file in the deepest directory of its destination that already exists, and renamed into place on commit. It is held open without sharing until then. With overwriting off, one of any number of competing uploads or renames wins, across processes too; outside Windows the winner's name exists as an empty file for the instant before its content replaces it, and a crash in that instant leaves the empty file. Renaming or removing the directory of an upload in progress makes that upload fail. An existing file's permissions and owner are not carried to its replacement. Files are not flushed to the device before the rename, so a power failure can lose a recent upload. A mount point below the root makes a rename across it a copy and delete.

A suspended upload is a reserved file beside the destination. It survives a restart, moves with its directory, and is removed after 24 hours by default. An unfinished upload left by a process that died is removed once nobody holds it and it has been untouched for an hour. Both are removed when their directory is listed, leaving an empty reserved file that records the [lost upload](events-and-commits.md#lost-uploads). A quota count lists the whole of a user's directory. A directory holding only these, suspended or abandoned uploads can be deleted.

Content types and metadata are not kept. Entry tags are made from the length and modification time.

### Multipart uploads

An upload's parts are files in a reserved directory in the deepest directory of the destination that exists when the upload is created. It is found only by the destination and the upload id together. Pending uploads survive a restart and move with their directory. Each part is one file named for its number and the MD5 of its content, which is also its tag; a part sent again replaces the earlier one.

Assembling a single part renames it into place. Assembling several copies them in order into a temporary file, because there is no portable way to join files without copying: it reads and writes the whole file once and needs that much free disk on top of the parts. The result then commits like any upload, and the parts are removed.

An upload that has received no part for 7 days (a constructor setting) is removed when its directory is listed. Until then the directory holding it is not empty and cannot be deleted.

After a restart the library learns of a pending upload only when it is next used: until then its parts are not counted against the quota or the limit on pending uploads.

### Listing

A directory is read and sorted once for a paged listing, and the sorted names are kept for the following pages: at most 131072 names from one directory (a larger one is read once per such stretch) and 262144 over all listings in progress, for up to 5 minutes. Each entry is looked at again when its page is produced, so deletions show; a name added to a directory already read may not appear until the next listing. A continuation token stays valid when the kept names are gone or after a restart: the directory is read again.

## Directories over flat keys

For object stores, a directory exists while some key lies under it. Creating a directory writes an empty object whose key ends in `/`, so it survives being empty; a directory that was never created disappears with its last file. A file takes precedence over a directory of the same name, and the library refuses to create such a pair, but cannot prevent two concurrent writers from doing so. Keys that are not valid paths are left out of listings. Renaming is copy then delete: a failure part way can leave both copies, never neither.

Listings are ordered by the UTF-8 bytes of the path, a directory counting with a trailing slash, and are returned in pages. A recursive listing returns every file, and those directories the target records.

## Quota

A quota bounds the bytes of the files under the user's root. Usage is counted by listing them, then follows each change made through the library; it is counted again when older than the recount interval, so changes made by other means show up then. Users whose roots are the same directory share one usage figure. For local disk this holds across targets and hosts in one process, when the targets name the directory the same way; a different spelling of it, or a link to it, is counted separately.

While an upload is arriving it reserves the room by which it grows its destination, and is cut off as soon as that room runs out. Multipart parts and suspended uploads hold reservations too. The quota is checked again, exactly, when the upload is committed.
