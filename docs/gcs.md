# Google Cloud Storage and client

`Storage.Gcs(...)` keeps files as objects in a Cloud Storage bucket. `GcsClient` is the client under it, and `GcsFileStore` the storage target.

It is tested against the fake-gcs-server emulator only, not against live Cloud Storage. Try it with your own project before you rely on it.

```csharp
Storage.Gcs("uploads");                    // gs://uploads/<user>/...
Storage.Gcs("files-{user}");               // a bucket per user
Storage.Gcs("uploads", "incoming/{user}"); // a prefix template
```

Buckets must exist. A user name goes into a bucket name only if the result is a valid one; names are never changed to fit, because two users could then share a bucket.

## Why the JSON API

The library uses the JSON API. Its generation preconditions apply to every way of making an object it needs: simple and resumable uploads, `rewrite` and `compose`. The XML API's multipart uploads, the nearest thing to a parts upload there, take no preconditions, so a write that must not overwrite could not be made atomic with them.

## Requests

- **Authorization:** an OAuth 2.0 access token in the `Authorization` header. `https://storage.googleapis.com` by default. `http` is accepted for this host; elsewhere it has to be allowed with `AllowInsecureHttp`, and a token is never sent that way. Redirects are not followed, and an upload session is used only if it is on the same scheme and host.
- **V4 signed URLs:** `SignUrlAsync` signs with a service account's key (`GOOG4-RSA-SHA256`, only the host header signed, unsigned payload), valid from 1 second to 7 days. A signed URL is a credential.
- **Names** are sent as given. A name with a `.` or `..` segment, or longer than 1024 bytes, is refused.

A service behind a private authority, or with a self-signed certificate, is trusted with `TrustedRoots` in the client settings: these roots replace the system's for the service's requests, and the name and dates are still checked (revocation is not). Requests that fetch credentials are not affected.

## Credentials

Application Default Credentials, the first source that is configured:

1. The file named by `GOOGLE_APPLICATION_CREDENTIALS`.
2. `application_default_credentials.json` in `.config/gcloud` in the home directory (`%APPDATA%\gcloud` on Windows).
3. The metadata server, `metadata.google.internal` or `GCE_METADATA_HOST`; its reply must carry `Metadata-Flavor: Google`.

A file may be a service account key (a JWT signed with it is exchanged for a token), the user credential that `gcloud auth application-default login` writes, or a workload identity federation configuration whose subject token comes from a file or a URL, with or without service account impersonation. Executable and AWS subject token sources, workforce pools' own settings and impersonated service account files are not supported. `GoogleCredentialProviders.FromJson` takes the same JSON directly.

A configured source that fails is an error: the chain never falls through to another identity. Keys and tokens from a credential file are sent only to `https` addresses under `googleapis.com` (or to this machine), and a subject token URL must be `https`, this machine or a metadata service. Tokens are replaced five minutes before they expire. The scope asked for is `devstorage.read_write`.

## Mapping files to objects

Directories work as described in [storage-and-users.md](storage-and-users.md). Names that are not valid paths are left out of listings. A file's time is the object's update time; it cannot be set. Renaming is copy then delete.

## Uploads

An upload of up to one chunk (8 MiB by default) is one multipart request, with the content's MD5 for the service to check. A longer one is a resumable upload, sent while it arrives, a chunk at a time, holding about two chunks in memory. After a failed request the library asks how much arrived and sends the rest.

- **Visibility:** an object appears only when its last chunk arrives, which is sent on commit. An aborted or failed upload is cancelled; a session that could not be cancelled expires after a week and never shows.
- **Not overwriting:** the existence check is repeated just before the commit, and the upload was begun with `ifGenerationMatch=0`, which the service applies atomically.
- **Pre-commit hook:** an unfinished upload cannot be read, so a large upload that a hook has to inspect goes to an object under `:staging/`, is read there, and is rewritten into place. Small uploads are inspected in memory.
- **Resume:** a suspended upload keeps its whole 256 KiB blocks, for as long as the store object lives and the session lasts.
- **Multipart pass-through:** each part is stored as an object under `:staging/<id>/`, held in memory while it is sent and at most 128 MiB by default. A part's tag is the MD5 of its content, as S3 clients expect. Completion joins them with `compose`, 32 at a time, and then deletes them. The result is a composite object: it has a CRC32C but no MD5. Pending uploads are remembered by the store object, not across restarts.

Set an object lifecycle rule that deletes objects under `:staging/`, for what a killed process leaves behind. In storage classes with a minimum storage duration, the staged objects are charged for it.

## Copies

Copies use `rewrite`, repeated until the service says it is done, keeping media type and metadata. Every call names the generation of the source, so two versions are never mixed.

## Errors and retries

A missing object is `PathNotFoundException`, a failed precondition `PathConflictException`, and everything about the service, bucket or credentials `RemoteStorageException`. `ErrorCode` holds the service's reason, such as `notFound`, `authError` or `forbidden`. The service answers a missing bucket like a missing object: reading from one looks like a missing file, and the next listing or write reports `notFound` as a storage failure. No text from a response goes into an exception except the reason.

Four attempts by default, with random exponential back-off, honouring `Retry-After`. Connection failures, 408, 429, 500, 502, 503 and 504 are retried; conditional copies and compositions only when the service said it did nothing.

## Testing against fake-gcs-server

```sh
tools/run-cloud-peer.sh fake-gcs fake-gcs <data> 39212
ONEFILETRANSFER_GCS_ENDPOINT=http://127.0.0.1:39212 dotnet test --project tests/OneFileTransfer.Tests
docker rm -f fake-gcs
```

`ONEFILETRANSFER_GCS_LARGE_BYTES` turns on a large streaming upload; start the server with `fake-gcs-files` for it.

Where fake-gcs-server 1.56.1 was seen to differ from the documented service:

- It checks no token and no URL signature, so wrong and expired credentials are only covered with stand-in replies.
- `ifGenerationMatch=0` is ignored by `rewrite` and `compose` (uploads honour it). Against it, a copy or multipart completion that must not overwrite rests on the existence check.
- In a delimited listing every later prefix is repeated on every page and does not count toward `maxResults`, so a directory can be listed more than once across pages.
- A status request on a resumable session (`Content-Range: bytes */*`) finishes the upload, and reports one byte more than it holds.
- Its file backend does not keep names ending in `/` (the records of empty directories), and writes the whole object again for each chunk, so large uploads slow down with their size.

## Listings that do not end

There is no limit on how many objects a listing may hold. One that stops moving on, by handing back the continuation token it was asked with or by sending page after page with no name beyond those already seen, fails with `RemoteStorageException`.
