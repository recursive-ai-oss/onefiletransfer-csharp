# Azure Blob storage and client

`Storage.AzureBlob(...)` keeps files as block blobs in an Azure Blob Storage container. `AzureBlobClient` is the REST client under it, and `AzureBlobFileStore` the storage target.

It is tested against the Azurite emulator only, not against live Azure. Try it with your own account before you rely on it.

```csharp
Storage.AzureBlob("uploads", settings: new() { AccountName = "myaccount" });   // uploads/<user>/...
Storage.AzureBlob("files-{user}");                                             // a container per user
Storage.AzureBlob("uploads", "incoming/{user}");                               // a prefix template
```

Containers must exist. A user name goes into a container name only if the result is a valid one; names are never changed to fit, because two users could then share a container.

## Account and address

`AccountName`, `Endpoint`, `ConnectionString` or `Credentials` in the settings say which account to use. With none of them set, `AZURE_STORAGE_CONNECTION_STRING` and then `AZURE_STORAGE_ACCOUNT` are read. The address is `https://<account>.blob.core.windows.net` unless an endpoint or connection string gives another. `http` is accepted for this host; elsewhere it has to be allowed with `AllowInsecureHttp`, and a Microsoft Entra token is never sent that way. Redirects are not followed.

A connection string may hold `AccountName`, `AccountKey`, `SharedAccessSignature`, `BlobEndpoint`, `DefaultEndpointsProtocol`, `EndpointSuffix` or `UseDevelopmentStorage=true`.

A service behind a private authority, or with a self-signed certificate, is trusted with `TrustedRoots` in the client settings: these roots replace the system's for the service's requests, and the name and dates are still checked (revocation is not). Requests that fetch credentials are not affected.

## Credentials

A credential is an account key (Shared Key), a shared access signature or a Microsoft Entra access token. Without one in the settings or connection string, the first configured source is used:

1. `AZURE_STORAGE_KEY` with `AZURE_STORAGE_ACCOUNT`.
2. `AZURE_STORAGE_SAS_TOKEN`.
3. Workload identity federation: `AZURE_FEDERATED_TOKEN_FILE`, sent to Microsoft Entra ID as a client assertion, with `AZURE_TENANT_ID` and `AZURE_CLIENT_ID`; `AZURE_AUTHORITY_HOST` overrides the authority.
4. A client secret: `AZURE_CLIENT_SECRET` with the same two.
5. A managed identity: `IDENTITY_ENDPOINT` with `IDENTITY_HEADER` (App Service, Container Apps), else the instance metadata service. `AZURE_CLIENT_ID` picks a user-assigned identity.

A source that is configured but incomplete or refused is an error: the chain never falls through to another identity. Tokens are replaced five minutes before they expire. Client certificates, Azure Arc and the Azure CLI's login are not supported.

## Requests

- **Version:** every request is sent with `x-ms-version: 2021-12-02`.
- **Shared Key** signs every request. **Service shared access signatures** can be used as the credential and made with `CreateSasUriAsync`, which needs a shared key. A signature URL is a credential; only changing the account key revokes it.
- **Names** are sent as given. A name with a `.` or `..` segment, or longer than 1024 characters, is refused. Azure advises against names whose segments end in a dot, and limits a name to 254 segments.

## Mapping files to blobs

Directories work as described in [storage-and-users.md](storage-and-users.md). Names that are not valid paths are left out of listings. A file's time is when the blob was written; it cannot be set. Renaming is copy then delete. Accounts with a hierarchical namespace have not been tried.

## Uploads

An upload of up to one block (8 MiB by default) is one `Put Blob`. A longer one is sent as blocks while it arrives, three at a time, and becomes a blob when `Put Block List` commits them. It holds about four blocks in memory. Blocks grow only when the announced length would need more than 50 000.

- **Visibility:** uncommitted blocks are not visible. There is no call to delete them: the service drops them after a week, or when another write to the same name commits. An aborted or failed upload leaves them to that.
- **Writes to one name:** because a commit drops the other uncommitted blocks of the name, an upload overtaken by another write fails with `PathConflictException` and the other file stays. The same holds for multipart uploads.
- **Not overwriting:** the existence check is repeated just before the commit, and `Put Blob` or `Put Block List` sends `If-None-Match: *`, which makes it atomic.
- **Pre-commit hook:** uncommitted blocks cannot be read, so a large upload that a hook has to inspect is committed under `:staging/`, read there, and copied into place. Small uploads are inspected in memory. A signature limited to a directory needs `:staging/` as well.
- **Resume:** a suspended upload keeps everything written, for as long as the store object lives and the service keeps the blocks.
- **Multipart pass-through:** parts from a client are sent as blocks, each held in memory while it is sent and at most 128 MiB by default. The MD5 of a part is its tag. Pending uploads are remembered by the store object, not across restarts.

Set a lifecycle management rule that deletes blobs under `:staging/`, for what a killed process leaves behind.

## Copies

Blobs up to 256 MiB are copied with `Copy Blob From URL`; larger ones block by block with `Put Block From URL`, keeping media type and metadata. Both finish before the call returns and name the entity tag of the source. With a shared key the service reads the source through a read-only signature that lasts an hour; a token is passed on in `x-ms-copy-source-authorization`. The service takes a source address of at most 2 KiB, which a very long name in a non-Latin script can exceed.

## Errors and retries

A missing blob is `PathNotFoundException`, a failed condition `PathConflictException`, and everything about the service, container or credentials `RemoteStorageException`. `ErrorCode` holds the service's code, such as `ContainerNotFound` or `AuthenticationFailed`. No text from a response goes into an exception except the code.

Four attempts by default, with random exponential back-off, honouring `Retry-After`. Connection failures, 408, 429, 500, 502, 503 and 504 are retried; conditional copies only when the service said it did nothing. A conditional write whose earlier reply was lost counts as done only if the blob holds what was sent.

## Testing against Azurite

```sh
tools/run-cloud-peer.sh azurite azurite <data> 39210
tools/run-cloud-peer.sh azurite-oauth azurite-oauth <data2> 39211
ONEFILETRANSFER_AZURE_ENDPOINT=http://127.0.0.1:39210/devstoreaccount1 \
ONEFILETRANSFER_AZURE_OAUTH_ENDPOINT=https://127.0.0.1:39211/devstoreaccount1 dotnet test --project tests/OneFileTransfer.Tests
docker rm -f azurite azurite-oauth
```

`ONEFILETRANSFER_AZURE_LARGE_BYTES` turns on a large streaming upload. The library has not been run against a live Azure account.

Where Azurite 3.38.0 was seen to differ from the documented service:

- A wrong key and an expired shared access signature are answered with `AuthorizationFailure`; the service documents `AuthenticationFailed`.
- Its token mode (`--oauth basic`) checks a token's claims and lifetime, not its signature.

## Listings that do not end

There is no limit on how many objects a listing may hold. One that stops moving on, by handing back the continuation token it was asked with or by sending page after page with no name beyond those already seen, fails with `RemoteStorageException`.
