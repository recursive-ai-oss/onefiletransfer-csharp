# The S3 server

`RecursiveAI.OneFileTransfer.S3` serves the Amazon S3 REST API over any storage target, so that a tool which can upload to
"an S3 URL" can upload to an application.

```csharp
var users = StaticUserProvider.FromJsonFile("users.json", Storage.Local("files"));
await using var server = S3Server.Listen(9000, tls, auth: users, onUpload: (user, path, stream) => Console.WriteLine($"{user.Name} {path}"));
await server.RunAsync();
```

`Listen` takes TLS settings or `null`. A signature does not reveal the secret key, but over plaintext anyone on the path can
read the data and reuse a presigned URL until it expires. Everything else is set through `S3ServerSettings` and
`S3Server.Start`. `S3RequestHandler` serves the same requests on any other source of `HttpExchange`.

## Users and buckets

A user signs requests with an access key pair; any provider that implements `IAccessKeyProvider` works, the built-in ones
included. An access key is the only way in: there are no anonymous requests.

**A bucket is a directory at the top of the user's root, and an object key is the path below it.** `s3://photos/2030/a.jpg`
is the file `/photos/2030/a.jpg` that the same user sees over every other protocol.

- ListBuckets lists those directories. CreateBucket makes one (permission `mkdir`), under the S3 naming rules. Existing
  directories with other names are listed and can be addressed. Files directly in the root are not visible over S3.
- Writing to a bucket that does not exist is `NoSuchBucket`. Buckets cannot be deleted over S3.
- Each user has their own buckets. Two users share objects only if the application gives them the same storage root.

Path-style addressing always works. With `S3ServerSettings.BaseHostName`, `bucket.<base name>` in the Host field names the
bucket too (virtual-hosted style). Every such name has to resolve to the server, and over TLS the certificate has to cover
`*.<base name>` as well as the base name. A wildcard covers one label, so a bucket with a dot in its name can only be reached
over TLS in path style.

## Operations

| Operation | Permission |
|---|---|
| ListBuckets, ListObjects (v1), ListObjectsV2 | `list` |
| HeadBucket, GetBucketLocation | any |
| CreateBucket | `mkdir` |
| GetObject | `read` |
| HeadObject | `read` or `list` |
| PutObject, CreateMultipartUpload, UploadPart, CompleteMultipartUpload, AbortMultipartUpload, ListParts, ListMultipartUploads | `write` |
| CopyObject, UploadPartCopy | `read` and `write` |

PutObject, CopyObject and the multipart operations also need `overwrite` when the key already holds an object, checked when
the upload is created and again when it is published.
| DeleteObject, DeleteObjects | `delete` |

Ranges and the conditional fields `If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since` and `If-Range`
apply to reads; the `x-amz-copy-source-if-*` fields to copies. Writes take `If-None-Match: *` and `If-Match`. The check and
the publication are serialised against other S3 writes of the same key; a change made by another protocol between the two is
not detected, except that `If-None-Match: *` on a single PUT is enforced by the storage target.

`response-*` query parameters override response fields, as presigned download links use them.

**Stored pages do not run.** Every GET and HEAD answer for an object carries `Content-Security-Policy: sandbox` and
`X-Content-Type-Options: nosniff`, whatever the content type and however the request is signed, `response-content-type`
overrides included. A browser shows a stored HTML page but runs none of its script and does not treat it as part of this
server's origin, which under `MapS3` is the application's own; some browsers also refuse their built-in viewers, such as
for PDF, under this policy. To serve pages on purpose, use a host name that holds nothing else and set
`S3ServerSettings.SandboxObjects` to false.

**Not supported:** versioning, tagging, object lock, lifecycle, bucket policies, ACLs, server-side encryption, reading a
single part (`partNumber` on GET), and browser form uploads (POST). Reading these settings gives the answer of a bucket that
does not use them (an owner-only ACL, an empty versioning state, or the documented "no such configuration" error). Writing
them, or sending an encryption, tagging or object lock field, is `NotImplemented`, so that nothing is silently lost.
`x-amz-acl` and `x-amz-storage-class` are accepted and have no effect.

## Signatures and payloads

AWS Signature Version 4 ("Authenticating requests" in the Amazon S3 API reference):

- the `Authorization` header, or query parameters (presigned URLs, valid from 1 second to 7 days);
- payloads that are hashed, unsigned (`UNSIGNED-PAYLOAD`), signed chunks with or without a signed trailer, and unsigned chunks
  with a trailer;
- `Content-MD5` and the checksums CRC32, CRC32C, CRC64NVME, SHA-1 and SHA-256, as a header or a trailer;
- any region in the credential scope; the service must be `s3`. Session tokens are not issued and are refused.

Every `x-amz-` header must be signed. The request time may differ from the server's by `MaxClockSkew`, 15 minutes by default.
An unknown access key and a wrong secret are answered alike (`SignatureDoesNotMatch`), compared in fixed time, and count
towards the login back-off; a client backing off gets `SlowDown` with `Retry-After`. A request that finds its address full of logins in progress waits its turn, and gets `SlowDown` too if none comes ([limits](limits.md#logins-in-progress)).

**Nothing is stored unless the whole body checks out.** The read that would return the last byte of an object verifies the
chunk signatures, hashes and checksums first, so the storage target never holds a complete object that failed them. An upload
is published only then, and only if the pre-commit hook accepts it. The upload event fires once per object, after
publication: never per part, and not for copies.

Checksum parameters in the query of a presigned URL are ignored.

## Checksums of multipart uploads

Each part's checksum is verified as the part arrives. A checksum of the whole object given with CompleteMultipartUpload
(Amazon S3 User Guide, "Checking object integrity") is verified before the parts are joined:

| Algorithm | `FULL_OBJECT` | `COMPOSITE` |
|---|---|---|
| CRC32, CRC32C | yes | yes |
| CRC64NVME | yes | no |
| SHA-1, SHA-256 | no | yes |

- A value or a type that does not match is `BadDigest`. No object appears, an existing one is left as it was, and the upload
  stays pending, to be completed or aborted.
- The type is the one the completion names, else the one named at creation. An algorithm named at creation without a type is
  composite, except CRC64NVME. With neither named, a value ending in `-<parts>` is composite, and otherwise a CRC is of the
  full object and a SHA is composite.
- The object is never read again for this. The value is worked out from checksums taken as the parts arrived or were copied:
  of the algorithm named at creation and of the one a part was sent with, or CRC64NVME when there was neither. A completion
  with an algorithm that was not computed for every part is `InvalidRequest`: a checksum is never accepted unverified.
  Amazon S3 is laxer for an upload that named no algorithm.
- On the local disk target, what an upload was created with and each part's checksums are kept with the pending upload, so a
  checksum of the whole object can be given after a restart, and ListParts still reports the parts' checksums.
- The memory, S3, Azure Blob and GCS targets forget a pending upload itself on a restart. A custom store that keeps parts
  across a restart has no way to keep their checksums: such an upload can be completed, but not with a checksum of the whole
  object, since the parts are not read again. To give one, upload the parts again.
- In memory, checksums are held for up to 100,000 parts per user and 10,000 uploads. Beyond those limits, targets other than
  local disk behave as the custom store above.
- `x-amz-mp-object-size`, when given, has to be the sum of the parts (`InvalidRequest`). A part checksum listed in the
  completion document has to match the part (`InvalidPart`), where it is known.
- The result repeats a verified checksum and its type.

No checksum is stored with an object, whether it was uploaded whole or in parts: GetObject and HeadObject return none, with
or without `x-amz-checksum-mode: ENABLED`, and CopyObject returns none.

## Keys and paths

A key is a literal name below the bucket, percent-decoded once, and held to the [path rules](paths.md): `..` and `.`
segments, empty segments, backslashes, colons, control characters, Windows device names and names ending in a dot or space
are refused with `AccessDenied` and an audit record. Some of these are legal in Amazon S3; they are refused because one name
must be safe on every storage target and protocol. A `%2F` is a slash.

A key ending in `/` names a directory: putting an empty one creates it (permission `mkdir`), and deleting it removes the
directory if it is empty. Deleting an object that is not there succeeds, as in S3.

## Listings

Keys are listed in the order of their UTF-8 bytes. With the delimiter `/`, one directory is read; with no delimiter or another
one, the tree below the prefix is walked. Continuation tokens and markers name the last key returned, so they stay valid after
a restart; a server resumes a listing without walking it again while it remembers the position.

A file system keeps a directory after its files are deleted. Such a directory appears as a common prefix in a delimiter
listing until it is deleted by its `name/` key or over another protocol. On key-only targets, an empty directory that was
created on purpose is listed as its `name/` object.

## Content tags and metadata

S3 clients take a 32-digit ETag to be the content's MD5. A storage target's own tag is passed on if it is an MD5 or cannot be
taken for one; otherwise it gets a suffix. For an object written through this server the MD5 (or, for multipart, the
`md5-of-md5s-parts` form) is reported while the stored object is unchanged and the server remembers it
(`ContentTagCacheEntries`). After a restart the target's tag is reported again. A tool that compares MD5s to decide what to
copy, such as `s3cmd sync`, may then upload again to a target that does not keep MD5s, such as the local disk.

Content type and `x-amz-meta-` metadata are kept where the target keeps them:

| Target | Content type and metadata |
|---|---|
| S3, Google Cloud Storage, memory | kept |
| Azure Blob | kept; a metadata name that is not an identifier (letters, digits, `_`) is dropped |
| Local disk, custom stores that keep none | dropped; the content type is `binary/octet-stream` |

rclone stores a file's modification time as `x-amz-meta-mtime`. Where the target can set modification times, the object's
time is set to it; on local disk the exact value is also remembered and returned, so that a later `rclone sync` finds nothing
to do.

## Multipart uploads

Parts go to the storage target's multipart support and count against the quota until the upload ends. Completing an upload on
the local disk target copies the parts into the file, which takes time in proportion to its size; a client needs a read
timeout that allows for it. Unfinished uploads are listed by ListMultipartUploads when this process has seen them, with `Delimiter` grouping and paging
by `key-marker` and `upload-id-marker`. The initiator and owner are the user, and the storage class is `STANDARD`.
`Initiated` and each part's `LastModified` are remembered by the server that took the requests, and on local disk kept with
the upload; otherwise a server reports the time it first listed the upload. ListParts returns a part's checksum for the algorithm named when the upload was created.

## Limits

The host's `TransferLimits` apply: connections, sessions per user (each request in progress is one), file size, parts, pending
uploads, listing page size, request header size and login back-off. In addition, an XML request document may be at most
`MaxRequestDocumentBytes` (4 MiB) and `MaxRequestDocumentElements` (100,000; a list of 10,000 parts with checksums has
fewer), user metadata 2 KiB, a DeleteObjects request 1,000 keys and a listing page 1,000 entries.
XML is read without DTDs or external references. Objects stream in both directions without being held in memory.

## Errors

A request head the HTTP server cannot read, such as one with unencoded non-ASCII bytes in the request line, gets 400 with
`InvalidRequest`. Behind ASP.NET Core, Kestrel refuses such a request itself, with no error document.

Refusals carry the S3 error code. Permission and hook refusals are `AccessDenied`, a full quota is `QuotaExceeded`, a file over
the size limit `EntityTooLarge`, and a failure of the storage target `ServiceUnavailable`. A request from a user who already has
as many sessions as allowed, and a multipart upload over the number that may be pending, get `503 SlowDown` with `Retry-After`
([limits](limits.md#sessions-and-pending-uploads)).

## Tested clients

`tests/Interop/S3` drives the AWS CLI, rclone and s3cmd, fetched by `tools/fetch-s3-clients.sh`, and curl with presigned URLs
against this server on the local disk, memory and Azure Blob (emulator) targets. Its `virtual-host` part runs the AWS CLI and
rclone over HTTPS with the bucket in the host name, under `s3.localhost`; `--only` runs one part at a time.

For virtual-hosted style, set `addressing_style = virtual` under `s3` in the AWS CLI's configuration, or
`force_path_style = false` for rclone. A private certificate authority is given with `--ca-bundle` and `--ca-cert`.

Observed with AWS CLI 2.34.44, rclone 1.76.1 and s3cmd 2.4.0:

- all three upload large files in parts on their own (above 8 MiB, 200 MiB and 15 MiB);
- the AWS CLI copies large objects with UploadPartCopy;
- the AWS CLI lists each part's CRC64NVME when it completes an upload, and downloads large objects in ranges; rclone sends no
  checksum on completion;
- rclone sends `x-amz-meta-mtime` and rewrites it with a copy onto itself when the time it reads back differs.
