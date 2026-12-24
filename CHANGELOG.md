# Changelog

The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- FTPS uploads are faster: what has already arrived is written to storage in one piece, not once for each TLS record.
- SFTP is part of every build and of the ASP.NET Core package, and is built on OneSsh 1.0.0.
- AS2: moved to OneCrypto 1.1.1. As its notes on PKCS #1 v1.5 decryption recommend, an RSA private key that can be exported is loaded by OneCrypto from its bytes.
- FTP: after `SIZE` reported a kept partial upload, a download that follows a transfer or a listing gets the committed file instead of 450.
- WebDAV: listing a large collection stays quick when thousands of locks are held.
- WebDAV: `DELETE` by a user who may not read or list removes a file they hold a lock on, instead of only the lock.
- AS2: a signed message whose content was already accepted from that partner is not delivered again, whatever its Message-ID; the receipt says `duplicate-document`. `IAs2Store` keeps what is needed: implementations add `HasReceivedSignedAsync` and take the signature digests in `AddReceivedAsync`.
- AS2: until a signature has verified, a message may be decompressed to at most 100 times its size or 16 MiB, whichever is more (`As2Limits`), and repeated refusals meet back-off. A message without the encryption its profile requires is refused before it is opened.
- S3: GET and HEAD of objects are sandboxed (`Content-Security-Policy: sandbox`, `X-Content-Type-Options: nosniff`) so that stored pages do not run in the server's origin; `SandboxObjects` turns it off.
- Login back-off counts spellings of a user name that differ in letter case or Unicode composition as one name.

### Fixed

- SFTP and FTP: a client that resumed a cut upload before the server had noticed the cut could add the rest of the new file to the old one. Appending and writing from a position are now refused while the same user has an upload of the file open, and an older upload is not kept once a newer one of the file has started.
- SFTP: an upload whose write to storage was interrupted by the lost connection was discarded; it is now kept for resume.
- SFTP: a security key signature made without a touch no longer leaves a successful login in the audit record, calls `OnLogin` or takes a session before the SSH server refuses it.
- AS2: on Windows and macOS an RSA key from a PKCS#12 file loaded without `X509KeyStorageFlags.Exportable` got no evened decryption timing. `As2KeyPair.FromPkcs12File` and `FromPkcs12` load it so that it does, ASP.NET Core configuration uses them, and `As2KeyPair.HasEvenDecryptionTiming` tells whether it applies.
- Failed logins are no longer all forgotten the moment the longest back-off ends. The time after which they are forgotten counts from the end of the back-off, so the next failure leads straight to another.
- A time too long for a timer, such as a `LoginTimeout` of more than 24 days, is refused with `ArgumentOutOfRangeException` when the limit or setting is made; it used to fail every login that used it and could leave a login place taken.
- With the table of failed logins full, the first failure from a new address is counted; it could be dropped as room was made for the user name.
- Ending a user's sessions now also stops a delete, including a recursive one, the creation of a directory and the other changes: nothing more is changed once `EndSessionsAsync` has returned.
- A request or login from a user who already has as many sessions as allowed is told to try again: S3 answered `400 EntityTooLarge`, and a WebDAV client-certificate login 413. They now get `503 SlowDown` and 503 with `Retry-After`, as does an S3 multipart upload over the number that may be pending.
- WebDAV and AS2 sign-in: a password with characters such as the euro sign, sent by the Windows WebDAV client in its own code page (Windows-1252), is no longer refused.
- A login from an address that already has as many in progress as it may (16 by default) waits for a place instead of being refused as a failed login; if none comes free in time, the client is told that the server is busy (S3 `SlowDown`, HTTP 503, FTP 421).
- `authorized_keys`: a key on a line that is refused, for an option that cannot be honoured for instance, no longer signs in through another line of the file without that restriction.
- AS2: a message whose signature has verified is no longer refused as a failed login because other messages from the same address were still being checked.
- `authorized_keys`: a line ends at LF only, as in sshd. A carriage return used to end a line too, so text after one, in a comment for instance, was read as a key of its own, without the options of the real line.
- macOS: ending a session, stopping the server or aborting a transfer no longer leaves a client that was reading waiting forever. The system can lose the reset, so the FTP and HTTP servers end such a connection in order there; the missing TLS close_notify, HTTP length or final chunk, or FTP reply shows that it was cut short.
- Local disk storage on Windows: a junction put at the name of one of the store's own records, kept uploads or multipart files no longer stops it from writing that file; the junction is removed and not followed.
- S3: on the local disk target, a multipart upload completed after a server restart can be checked against a checksum of the whole object, and ListParts still reports the parts' checksums.
- S3: a request whose head cannot be read, such as one with unencoded non-ASCII bytes in the request line, gets 400 with an S3 error document instead of an empty reply (not behind ASP.NET Core, where Kestrel refuses it).
- AS2: messages sent at once no longer get more signature checks than back-off allows; they wait their turn.
- AS2: a `filename*` that is not UTF-8 is refused as a bad name instead of being kept as written.
- SFTP: connections that have not logged in no longer make the server drop other people's new connections at random; the limits in `TransferLimits` are the ones that apply.
- SFTP names that are not UTF-8, and WebDAV requests to move or copy the root, are audited when refused.
- S3: ListMultipartUploads and ListParts answer with the documented fields, and ListMultipartUploads groups by `Delimiter`. Some clients uploaded nothing while another upload was pending in the bucket.

### Added

- SFTP: host keys may be PEM files (PKCS #1, PKCS #8 or SEC 1, encrypted or not) as well as OpenSSH ones.
- SFTP: the audit record of a successful login names the key exchange, host key algorithm, cipher and MAC.
- `TransferHost.EndSessionsAsync` ends a user's open sessions on every server that shares the host, with the transfers in them; Every server gives its host as `Host`, also one started with `Listen`; `TransferSession.Ended` and the `EndSession` audit action go with it.
- `TransferResult.LengthNotConfirmed` marks an FTP download from a server that gives no size, where nothing shows that the file arrived whole.
- The local storage target checks a file opened for writing on Windows and macOS as it does one opened for reading, and writes its own small records without following what is at their names.
- A cloud storage listing that stops moving on fails with a storage error instead of being followed without end.
- AS2 can remember across restarts: `stateDirectory` on `As2Server.Listen`, `As2FileStore` in the settings, or `as2:stateDirectory` in ASP.NET Core keeps received messages and sent messages awaiting receipts on disk. Without it they are still kept in memory and forgotten on a restart.
- The FTP client no longer loses its TLS session to other connections to the same host name in the process, and a transfer a server refuses for lack of session resumption (425, 522) is repeated after a new login where that is safe.
- A resumed FTP or SFTP download starts again if the remote file's size or modification time changed since the partial copy was begun; with no record of them a small partial copy is fetched again, and a larger one is carried on with `ContentNotCompared` set.
- After an upload over a file is refused (quota, size limit, pre-commit hook), a client that resumes it can no longer add the new file's end to the old one; setting an old modification time after a later whole upload no longer keeps such a refusal alive.
- The SFTP client reuses its packet buffers, so large transfers allocate far less.
- On Windows, finding a file on local disk no longer reads its whole directory; listings on local disk and over FTP do less work for each entry.
- A file uploaded under a temporary name (WinSCP's `.filepart`, rclone's `.partial`) is announced by `onUpload`, and checked by the pre-commit hook, under the name it becomes; `TemporaryUploadSuffixes` sets the endings.
- `SelfSignedCertificate.LoadOrCreate` makes and reuses a self-signed certificate for trying servers out; every sample now starts with one command.
- `Permissions.Overwrite`: replacing a file needs it on every protocol, so a user without it can add files and never replace one.
- Every `Listen` takes `onError`; without a handler, errors in callbacks are written to standard error without their messages.
- The S3 client takes its region from the AWS profile when nothing else names one.
- FTP `APPE` is refused where a cut upload may have been lost, as `REST` and SFTP appends are, and local disk and memory now notice an upload lost to a killed process, expiry or the pending-upload limit.
- A resumed upload with nothing to send compares small files and marks the result `ContentNotCompared` otherwise; the FTP client also finishes a cut upload the server still holds.
- A WebDAV `MOVE` or `COPY` that would be refused no longer removes the directory it was going to replace.
- The S3, Azure Blob and GCS clients can trust a private certificate (`TrustedRoots`).
- SFTP writes that add to a file are refused where a cut upload may have been lost, instead of joining new data to an older file.
- The FTP client resumes uploads with `REST` and `STOR`; when the FTP or SFTP server no longer has the cut upload, the client sends the whole file again where that loses nothing.
- Kept uploads belong to the user who made them. `IResumableFileStore` and `IResumableUpload.SuspendAsync` take the owner.
- An FTP resume is refused where the storage target cannot vouch for the position, so that old data is never joined to new.
- Server safeguards an operator can see and set: failed TLS handshakes and refused FTP data connections in the audit records, a minimum response rate on the HTTP server, and cancellation of HTTP requests whose client has gone.
- The one-line servers take `onUpload` as `(user, path, stream)` and a `preCommit` hook; each server has `RunAsync`, which stops it on Ctrl+C or `SIGTERM`.
- `SftpServer.Listen` can keep its host key in a file, made on first use; AS2 identities and partners load from PEM files, and `As2Server.Listen` can take a storage target in place of users.
- `Storage.S3` takes an endpoint, and the S3 client honours `AWS_ENDPOINT_URL_S3`, `AWS_ENDPOINT_URL` and the shared config file's endpoint settings.
- A client given a storage target uses it as written, with no directory for the login name added.
- Sample programs for each common job: servers for FTPS, SFTP, WebDAV, S3 and AS2, per-user S3 storage, refusing an upload, and pulling files over FTPS or SFTP.
- The HTTP servers close the longest-idle connection of an address at the connection limit, so that the Windows WebDAV client, which opens many, keeps working.
- A WebDAV server (classes 1 and 2, with locks and quota properties) over any storage target.
- Core model: users and authentication providers, permissions, quotas, path confinement, the storage contract with an in-memory target, commit-on-completion uploads with a pre-commit hook, events, audit records, limits with login back-off, typed errors and TLS settings.
- Users from a JSON configuration, code or a password file that is re-read on change, with PBKDF2 password hashes, access keys and a composite provider.
- S3 storage target (`Storage.S3`) and S3 client for AWS and compatible services: SigV4 signing and presigned URLs, multipart upload and copy, the standard credential sources, bounded retries. Tested against MinIO and SeaweedFS, not against live AWS S3 or Cloudflare R2.
- Public-key logins from `authorized_keys` files and lines, and client-certificate logins by fingerprint, by name under a named authority, or by callback.
- Local disk storage target (`Storage.Local`), one directory per user, that follows no links and commits uploads by rename.
- FTP and FTPS server (`FtpServer.Listen`): explicit and implicit TLS, protected data connections, passive and active mode, MLSD, resume (also for clients that take the position from a listing), and uploads that are published only when they arrive complete.
- An HTTP/1.1 server over TCP and TLS with a handler interface for the web protocols, range and conditional request helpers, and Basic authentication that checks a password once rather than on every request.
- Azure Blob storage target (`Storage.AzureBlob`) and client: Shared Key, shared access signatures and Microsoft Entra tokens, block uploads, copy and paged listing, with connection-string, environment, workload identity and managed identity credentials. Tested against the Azurite emulator only.
- Google Cloud Storage target (`Storage.Gcs`) and client: resumable uploads, rewrite and compose, V4 signed URLs, and Application Default Credentials including service account keys and workload identity federation. Tested against the fake-gcs-server emulator only.
- SFTP server and client over any pair of streams: protocol versions 3 to 6 on the server and 3 in the client, the OpenSSH extensions the storage targets can honour, pipelined transfers, and resume of interrupted uploads.
- AS2 messages and receipts: signing, encryption and compression in either order, several attachments, partner profiles, signed receipts with integrity checks. Not Drummond certified.
- FTP and FTPS client: explicit and implicit TLS, passive and active mode, listings, resume, recursive transfers, and downloads that land in a storage target only when complete.
- Multipart uploads on the local disk target, kept across restarts. Paging through a large local directory reads it once.
- AS2 server (`As2Server.Listen`) and client: received files land in the mapped user's storage, synchronous and delayed receipts, bounded resending under the same Message-ID, and detection of messages received twice.
- The SFTP client transfers to and from storage targets, local files and streams with the same methods and results as the FTP client; downloads land only when complete.
- SFTP over SSH on OneSsh: `SftpServer.Listen` with password and public-key logins and nothing but SFTP on offer, and `SftpClient.ConnectAsync` with host-key checking.
- S3-compatible server (`S3Server.Listen`): objects, multipart, copy, listings, ranges and conditional requests over any storage target, with Signature Version 4 headers, presigned URLs, chunked payloads and checksums.
- WebDAV client: the same transfers, results and storage targets as the FTP and SFTP clients, with server-side copy and move, locks, quota, and resume that never joins two versions of a file.
- ASP.NET Core hosting (`RecursiveAI.OneFileTransfer.AspNetCore`): `MapS3`, `MapWebDav` and `MapAs2` on the application's own web server, at the root or under a path, FTP and FTPS as a hosted service, users, storage, limits and servers from configuration, audit events through `ILogger`, ASP.NET Core Identity sign-in, and `S3ServerSettings.PathBase`.
- The FTP, SFTP and WebDAV clients report the same errors for the same refusals; the FTP client no longer replaces a file on rename unless asked to.
- Hosted SFTP in ASP.NET Core applications, in builds with SFTP. Stopping an application now gives FTP, SFTP and AS2 receipts its whole shutdown timeout, a stopping FTP server still answers about a file just sent, and `FEAT` lists `MFMT` only where times can be set.
- Download events say which part of the file was sent and whether that was all of it.
- The S3 server verifies the whole-object checksum of a multipart upload, full-object or composite.
- Audit records of SFTP connections carry the SSH connection id, and a stopping SFTP server waits a moment after an upload so that it can still be renamed.
