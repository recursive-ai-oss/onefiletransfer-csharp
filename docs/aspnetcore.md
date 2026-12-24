# ASP.NET Core hosting

`RecursiveAI.OneFileTransfer.AspNetCore` serves the protocols from an ASP.NET Core application: S3, WebDAV and AS2 on
Kestrel, on the application's ports and with its TLS, and FTP/FTPS and [SFTP](#sftp) as hosted services
beside it.

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.Services.AddOneFileTransfer(builder.Configuration.GetSection("FileTransfer"));

var app = builder.Build();
app.MapS3("/s3");
app.MapWebDav("/dav");
app.MapAs2("/as2");
app.Run();
```

`samples/AspNetCoreHost` is this with a complete `appsettings.json`.

`AddOneFileTransfer` registers one `TransferHost`, so limits, quotas, session counts and login back-off count across all
protocols. `StorageTargets` is registered too.
Resolve that service and call `EndSessionsAsync` to [end a user's sessions](storage-and-users.md#ending-a-users-sessions).

## Configuration

The section holds these objects. Keys are not case-sensitive. Everything is read and checked once, when the application
starts; a change needs a restart. A mistake (an unknown name, a value of the wrong kind, a missing certificate) stops
startup with a `FileTransferConfigurationException` naming the setting, such as `FileTransfer:ftp:port`. Messages do not
repeat values. Relative file and directory names start at the content root. Durations are written `00:00:30` or
`1.00:00:00`; a bare number is refused.

| Name | Holds |
|---|---|
| `users`, `certificateAuthorities` | As in the core JSON users file ([users-and-passwords](users-and-passwords.md)), under the same names |
| `usersFile` | Instead of the two above: the path of such a file |
| `storage` | Targets by name; `default` is the one a user without `storage` gets |
| `limits` | The properties of `TransferLimits` ([limits](limits.md)) |
| `temporaryUploadSuffixes` | Endings of [temporary upload names](events-and-commits.md#uploads-under-a-temporary-name); replaces the default, `[]` turns it off |
| `s3` | `region`, `baseHostName`, `maxClockSkew`, `maxRequestDocumentBytes`, `maxRequestDocumentElements`, `contentTagCacheEntries`, `sandboxObjects` |
| `webDav` | `realm`, `allowBasicOverPlaintext`, `credentialCacheLifetime`, `allowInfiniteDepth`, `maxLockTimeout`, `maxLocksPerUser`, `maxLocks`, `maxLocksPerResource`, `maxLockOwnerCharacters`, `maxRequestedPropertyNameCharacters`, `maxLockDiscoveryCharacters`, `maxPropertyBytesPerUser`, `maxPropertyBytes` |
| `ftp` | `address`, `port`, `certificate`, `implicitTls`, `allowPlaintextLogin`, `allowClearDataConnections`, `allowAnonymous`, `allowActiveMode`, `passivePorts` (`50000-50100`), `publicAddress`, `dataConnectionTimeout`. Its presence starts the server |
| `sftp` | `address`, `port` (22), `hostKeys` (a list of `{ "path", "passphrase" }`), `idleTimeout`, `maxVersion`, `maxDataBytes`, `maxOpenHandles`, `maxPendingRequests`, `maxPendingBytes`, `reorderWindowBytes`, `maxReorderBytes`, `resumeInterruptedUploads` ([sftp](sftp.md)). Its presence starts the server. |
| `as2` | `identity` (`name`, `certificates`, `mailAddress`), `partners`, `inboundDirectory`, `overwriteExisting`, `receiptDeliveryAttempts`, `receiptRetryDelay`, `receiptDeliveryTimeout`, `maxPendingReceipts`, `spoolDirectory`, `stateDirectory`, `maxMessageBytes`, `maxUnverifiedBytes`, `maxUnverifiedBytesPerAddress`, `maxReceiveTime` |

A permissions list written `[]` gives no permissions. `null` or `{}` in its place is refused, so that a mistake cannot
give a user everything.

Storage targets:

| `type` | Settings |
|---|---|
| `local` | `directory` (may contain `{user}`), `prefix` |
| `memory` | `prefix`, `capacityBytes` |
| `s3` | `bucket`, `prefix`, `endpoint`, `region`, `addressing`, `allowInsecureHttp`, `accessKeyId`, `secretAccessKey`, `sessionToken` |
| `azureBlob` | `container`, `prefix`, `accountName`, `connectionString`, `endpoint`, `allowInsecureHttp` |
| `gcs` | `bucket`, `prefix`, `endpoint`, `allowInsecureHttp`, `credentialsFile` |

Without credentials a cloud target uses that cloud's usual credential sources.

A server certificate (`ftp:certificate`, and each of `as2:identity:certificates`) is `{ "path", "password" }` for a
PKCS #12 file, `{ "path", "keyPath" }` for PEM files, or `{ "thumbprint", "storeName", "storeLocation" }`. A partner's
`signingCertificates` and `encryptionCertificates` are lists of PEM or DER files; its other settings are the properties of
`As2Partner`.

Secrets (access keys, storage credentials, certificate passwords) belong in the application's secret store or environment,
which configuration reads like any other source.

## Code

`AddOneFileTransfer` returns a builder: `AddStorage` (a custom `IFileStore`), `AddAuthenticator`, `AddIdentityUsers`,
`ConfigureHost` (events, the pre-commit hook, an audit sink, access keys), `ConfigureFtpServer` and
`ConfigureSftpServer`. Each `Map` method takes
a function that changes the settings read from configuration:

```csharp
app.MapAs2("/as2", settings => settings with { Store = myDurableStore, OnReceipt = Received });
```

The default AS2 store keeps receipts and message ids in memory, so a restart forgets them. Set `as2:stateDirectory`
(relative to the content root) to keep them on disk ([as2](as2.md#messages-received-twice-and-what-is-remembered)). One
process uses the folder at a time: where a new process starts before the old one has stopped, as in an overlapping
recycle or a rolling deployment on one machine, the new one is refused at start-up.

## Mapping and paths

The path given to a `Map` method is `/` or literal segments of letters, digits and `-._~`. The handlers receive the request
target exactly as sent, not `HttpRequest.Path`: signatures cover it, and path rules apply to it
([paths](paths.md)). A request that routing matched by a normalized path (`/dav/../s3/x`, `/DAV/x`) but whose path as sent
is not under the mapping is answered 404.

- **S3 under a path:** clients put it in the endpoint URL (`--endpoint-url https://host/s3`). The AWS CLI and rclone do;
  s3cmd 2.4.0 cannot (observed: it signs the path as part of the host name), so map S3 at `/` for it. With `baseHostName`,
  `bucket.s3.example.com/s3/key` is key `key` in bucket `bucket`.
- **An application under a path base** (`UsePathBase`): set `PathBase` to the whole path clients use, for S3 and WebDAV:
  `app.MapWebDav("/dav", s => s with { PathBase = "/base/dav" })`. Otherwise requests are refused and the reason logged.
  AS2 needs nothing.
- Routes of the application that are more specific than a mapping take precedence, so with S3 at `/` a bucket named like
  one of them cannot be reached.

## Authentication, TLS and proxies

The protocols authenticate requests themselves. The application's authentication and authorization are not consulted; a
fallback authorization policy blocks the protocols' clients unless lifted with `AllowAnonymous()` on the mapping.

Basic authentication is accepted when `HttpRequest.IsHttps` is true. A client cannot make it true on a plaintext
connection: headers such as `X-Forwarded-Proto` are ignored unless the application's forwarded headers middleware trusts
the sender.

Behind a proxy that ends TLS, configure that middleware and name the proxy:

```csharp
var forwarded = new ForwardedHeadersOptions
{
    ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost,
};
forwarded.KnownProxies.Add(IPAddress.Parse("10.0.0.2"));
app.UseForwardedHeaders(forwarded);
```

The client's address for back-off, limits and audit is then the one the proxy reports, and the host is the one the client
signed. Without it every client has the proxy's address: a few wrong passwords from one locks all of them out, and they
share one address's connection limit. Never clear the known proxy lists to trust every sender: a client could then choose
its own address and claim TLS. A proxy must pass the path through unchanged; one that removes or rewrites a prefix breaks
S3 signatures.

On Windows the web server cannot serve a certificate whose key exists only in memory, as
`CertificateRequest.CreateSelfSigned` and `X509Certificate2.CreateFromPem` make. Certificates loaded by Kestrel's own
configuration, as in the sample, are fine; for one made in code, `new TlsSettings(certificate).Certificate` is a copy
that can be served.

## Limits

The mappings remove Kestrel's request body limit (30 MB) for their requests; storage limits file sizes (`maxFileBytes`) and
the handlers limit documents. On HTTP/1.1 the minimum request body rate is the one in `limits`; HTTP/2 keeps Kestrel's
server-wide rate. Header size and count, keep-alive, the response data rate and concurrent connections are Kestrel's
settings (its header defaults equal ours).

Each request being served counts as a connection against `maxConnections` and `maxConnectionsPerAddress` (64); one over
the limit is answered 503. HTTP/2 clients that run many requests at once count each.

## Differences from our own listener

The handlers are the same. Kestrel differs where it decides for itself:

- Response trailers are sent over HTTP/2 only.
- Request header bytes are read as UTF-8 (Kestrel's `RequestHeaderEncodingSelector`), and a request with other bytes is
  refused.
- `x-amz-meta-*` and `Content-Disposition` response fields are written as Latin-1, which returns a client's bytes;
  `AddOneFileTransfer` sets Kestrel's `ResponseHeaderEncodingSelector` for those two and leaves the rest.
- Response compression middleware should not cover the mapped paths.

## Stopping

When the application stops, the FTP and SFTP listeners close at once and transfers under way may finish, as Kestrel's
requests do, until `HostOptions.ShutdownTimeout` (30 s by default) passes; then they are cut off and their uploads are not
committed. An idle FTP connection is told 421; one whose transfer has just finished may first ask after the file
([ftp-server](ftp-server.md#limits-and-stopping)). An SFTP session ends once it has no file or directory open. AS2
receipts still being delivered have until the same timeout; those left are given up, reported and logged (1202).

## Logging

Category `RecursiveAI.OneFileTransfer.Audit` has one entry per audit event, with the fields `Action`, `Outcome`,
`Protocol`, `RemoteAddress`, `UserName`, `Path`, `TargetPath`, `Bytes`, `Detail` and
`ConnectionId` (SFTP only; the same value as in the SSH records below). Denied, failed and aborted are
warnings, started is debug, the rest information.

| Event id | Name |
|---|---|
| 1000–1010 | `Login`, `Upload`, `Download`, `Delete`, `Rename`, `Copy`, `CreateDirectory`, `Access`, `ResolvePath`, `Connect`, `Handler` |

Category `RecursiveAI.OneFileTransfer`:

| Event id | Name | Level |
|---|---|---|
| 1100 | `RequestFailed` | Error |
| 1101 | `EventHandlerFailed` | Error |
| 1102 | `ProtocolError` (S3 and AS2) | Error |
| 1103 | `PathBaseMismatch` | Error |
| 1200, 1201 | `FtpServerStarted`, `FtpServerStopped` | Information |
| 1203, 1204 | `SftpServerStarted`, `SftpServerStopped` | Information |
| 1202 | `ReceiptsAbandoned` | Warning |
| 1300 | `IdentitySignInRefused` | Information |

These entries carry no passwords, keys, signatures or query strings. ASP.NET Core's own request log
(`Microsoft.AspNetCore.Hosting.Diagnostics`, at Information) records whole request URLs, and **a presigned S3 URL is a
credential** until it expires: keep `Microsoft.AspNetCore` at `Warning`, as the templates do, or filter that category, and
check what access logs and proxies record.

Category `RecursiveAI.OneFileTransfer.Ssh` has what the SSH layer of a hosted SFTP server records. Logins and file
operations are in the audit category as well, with the same fields as for every protocol.

| Event id | Name | Level | Fields |
|---|---|---|---|
| 1400 | `SshAuthentication` | Debug when accepted, Information when rejected | `Result`, `RemoteAddress`, `UserName`, `Method`, `KeyFingerprint`, `Query`, `Reason`, `ConnectionId` |
| 1401 | `SshPolicy` | Debug | `UserName`, `RemoteAddress`, `ConnectionId` |
| 1402 | `SshSession` | Information | `Kind`, `State`, `UserName`, `RemoteAddress`, `Subsystem`, `ExitStatus`, `Failure`, `ConnectionId` |
| 1403 | `SshForward` | Information (forwarding is refused, so none is expected) | `ChannelType`, `Target`, `UserName`, `RemoteAddress`, `ConnectionId` |
| 1404 | `SshRefusal` | Information before login, Warning after | `Subject`, `Subsystem`, `RemoteAddress`, `UserName`, `Reason`, `ConnectionId` |

No record holds a password or a private key, and the command lines a client asks to run are not logged. Text a client
sent is cut to 256 characters, with control characters replaced. A sink set as `SftpServerSettings.SshAudit` receives the
SSH layer's records as they are.

## ASP.NET Core Identity

```csharp
builder.Services.AddIdentity<IdentityUser, IdentityRole>().AddEntityFrameworkStores<AppDb>();   // the application's own
builder.Services.AddOneFileTransfer(builder.Configuration.GetSection("FileTransfer"))
    .AddIdentityUsers<IdentityUser>((user, services, cancellationToken) =>
        new(new User(user.UserName!, services.GetRequiredService<StorageTargets>()["default"])));
```

Identity and its `SignInManager` are set up by the application (`AddSignInManager()` after `AddIdentityCore`). The
function gives a signed-in user a storage target, permissions and quota, or null to refuse. Configured users are asked
first, then Identity. Name the `User` after `user.UserName`: Identity matches names without regard to case, and quotas and
session limits go by name.

- A password sign-in goes through `SignInManager.CheckPasswordSignInAsync` with lockout on failure: lockout and the
  confirmation requirements of the sign-in options apply.
- **A user with two-factor authentication on is refused**, whether or not a second factor is set up. These protocols carry
  a user name and a password only; accepting the password alone would bypass the second factor.
- An AS2 partner proves itself by its signature; its Identity user must be allowed to sign in and not be locked out.
- WebDAV remembers an accepted password for `credentialCacheLifetime` (30 s), so a lockout or password change takes that
  long to apply there.
- Public keys and client certificates are not looked up in Identity.
- S3 signs with a secret the server must know, which Identity does not store. To give Identity users access keys, keep
  them in the application and add a source:
  `AddAuthenticator(_ => new CallbackAuthenticator((_, _, _) => new((User?)null), FindAccessKey))`. Such a key is a separate
  credential: Identity's lockout and two-factor settings do not apply to it unless `FindAccessKey` checks them.

## Trimming and NativeAOT

The package reads configuration by hand and uses no reflection of its own, and builds with the trim and AOT analyzers.
Whether an application with Identity can be published trimmed depends on Identity's managers and the store it uses;
Entity Framework has its own limits there.

## SFTP

An `sftp` object in the configuration starts an SFTP server ([sftp](sftp.md)).

```json
"sftp": { "port": 2222, "hostKeys": [ { "path": "keys/ssh_host_ed25519_key" } ] }
```

A host key is never generated for you: clients remember it, so it has to last. Make one once and keep it:

```sh
ssh-keygen -t ed25519 -N "" -f ssh_host_ed25519_key
```

A key with a passphrase takes it from `passphrase`, which belongs with the other secrets. Ed25519, ECDSA and RSA keys are
accepted, one of each type, in OpenSSH's format or PEM (see [sftp.md](sftp.md) for the one PEM form that is not read). Startup stops, naming the setting and nothing of the file, when a key file is missing, cannot
be read, is not a private key, needs another passphrase, or on Unix gives its group or others any permission. On Windows
the file's access list is not checked.

SFTP logins use the same users as every other protocol: configured passwords and `authorizedKeys`, added authenticators,
and Identity passwords, with the same lockout and two-factor rules. Limits, quotas, session counts and login back-off are
the shared ones. `SftpServerService.LocalEndPoint` says where the server listens.

`samples/AspNetCoreHost` also reads `appsettings.Sftp.json`; make its host key first, as above, at
`data/ssh_host_ed25519_key`.
