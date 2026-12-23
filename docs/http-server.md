# The HTTP server and the handler seam

WebDAV, S3 and AS2 are written once, as handlers of an `HttpExchange`. The server in `RecursiveAI.OneFileTransfer.Http`
carries them on its own listener; `RecursiveAI.OneFileTransfer.AspNetCore` carries the same handlers on ASP.NET Core's
Kestrel ([aspnetcore.md](aspnetcore.md)). Bodies are streams on both, so neither copies them.

## The seam

`HttpHandler` is `Task (HttpExchange exchange)`. The Kestrel adapter derives from `HttpExchange` around an `HttpContext` and
calls the handler from a request delegate. The ASP.NET Core column names the API each member uses (.NET 10 API reference).

| Member | Meaning | Supplied on Kestrel by |
|---|---|---|
| `Method` | The method token, any method | `HttpRequest.Method` |
| `Target` | Raw target and once-decoded path | `HttpRequestTarget.Parse(IHttpRequestFeature.RawTarget)`; not `HttpRequest.Path`, which Kestrel decodes by its own rules |
| `RequestHeaders` | Fields as sent | Copied from `HttpRequest.Headers` |
| `RequestContentLength` | 0 for none, null for chunked | `HttpRequest.ContentLength`; 0 when the request has neither a length nor a transfer coding |
| `RequestBody` | Returns 0 only for a whole body; first read sends `100 Continue` | `HttpRequest.Body`. Kestrel also sends `100 Continue` on the first read. Its read failures must be rethrown as `TransferProtocolException` |
| `RequestTrailers` | Filled once the body has ended | Built on access from `HttpRequest.SupportsTrailers()`, `CheckTrailersAvailable()` and `GetTrailer(name)` |
| `StatusCode` | Status, fixed once started | `HttpResponse.StatusCode` |
| `ResponseHeaders` | Fields, fixed once started | Copied to `HttpResponse.Headers` in an `HttpResponse.OnStarting` callback |
| `ResponseContentLength` | Null for chunked | `HttpResponse.ContentLength` |
| `ResponseBody` | Asynchronous writes; flush sends | `HttpResponse.Body` (synchronous writes are off by default there too) |
| `ResponseStarted` | Status and fields are fixed | `HttpResponse.HasStarted` |
| `SupportsResponseTrailers` | Whether trailers will go out | `HttpResponse.SupportsTrailers()`. The ASP.NET Core documentation describes response trailers for HTTP/2 and HTTP/3, so expect false for HTTP/1.1 requests there |
| `ResponseTrailers` | Fields after the body | `HttpResponse.AppendTrailer(name, value)` when the handler returns |
| `RemoteEndPoint` | Peer | `HttpContext.Connection.RemoteIpAddress` and `RemotePort` |
| `LocalEndPoint` | Arrival address | `HttpContext.Connection.LocalIpAddress` and `LocalPort` |
| `IsEncrypted` | TLS | `HttpRequest.IsHttps` |
| `ClientCertificate` | Accepted client certificate | `HttpContext.Connection.ClientCertificate` |
| `Aborted` | The exchange is over | `HttpContext.RequestAborted` |
| `Host` | Derived from `Target` and `RequestHeaders` | Nothing to supply |
| `CreateTransferConnection` | Derived from the facts above | Nothing to supply |
| `ReadRequestDocumentAsync` | Bounded read of an XML or similar body | Nothing to supply |

Limits on headers, body rate and unread bodies belong to the carrying server: under Kestrel its own settings apply.

`Range`, conditional requests, dates, entity tags and Basic authentication are helpers over the seam (`HttpRange`,
`HttpPreconditions`, `HttpDate`, `HttpEntityTag`, `HttpBasicAuthentication`) and work the same on both.

## What the server does

- HTTP/1.1 and HTTP/1.0, persistent connections, pipelined requests served in turn, any method except `CONNECT`.
- Bodies by `Content-Length` or chunked, both ways, with trailers. Response trailers are sent whether or not the request
  carried `TE: trailers`.
- A request target in origin, absolute or (for `OPTIONS`) asterisk form. It must be visible ASCII. The path is
  percent-decoded once, as strict UTF-8, with `%00` refused; dot segments are left for path resolution to refuse.
- `Expect: 100-continue` is answered when the handler first reads. A response sent without reading closes the connection,
  so the body is never needed.
- A body the handler did not read is dropped, up to 1 MiB, to keep the connection; a longer one closes it.
- Closing while the peer may still be sending stops sending first and reads on for up to 2 seconds, so the reply is not
  lost to a reset.
- A response cut short (a handler failure after the start, fewer bytes than declared, or a peer too slow to take it) resets the connection.
  On macOS, which can lose a reset and leave the peer waiting, the connection is closed in order instead, and the missing
  length or final chunk shows the cut; a response to HTTP/1.0 without a length, which nothing else marks, is still reset.
- `Aborted` is cancelled when the peer leaves while a handler is busy and the whole request has been read: the server
  reads ahead, and what arrives is kept for the next request. A peer that closes only its sending side cannot be told
  from one that has gone, so it gets no response from a handler that had to wait for something. It is not noticed while
  part of the request body is unread (the next read finds out), or after the peer has already sent a further request.
- Stopping closes idle connections, lets requests in progress finish and closes each after its response; cancelling the
  stop cuts them off.

## Refusals

Each of these is answered and the connection closed, so that no later bytes are taken for a request.

| Request | Status |
|---|---|
| `Content-Length` repeated, a list, not plain digits or over 18 digits | 400 |
| `Transfer-Encoding` with `Content-Length`, repeated, on HTTP/1.0, or not ending in a single `chunked` | 400 |
| A coding before `chunked` | 501 |
| A line ended by a bare LF, a bare CR, a folded line, white space before the colon, a control character in a field | 400 |
| A bad chunk size, chunk extension or chunk ending, a body cut short | 400 |
| Missing, repeated or malformed `Host` on HTTP/1.1; a malformed request line or target, which includes unencoded non-ASCII bytes | 400 |
| A host outside `AllowedHosts` | 421 |
| Request line too long / fields too large or too many | 414 / 431 |
| A header or body that is too slow | 408 |
| Another `Expect` value / HTTP version / `CONNECT` | 417 / 505 / 501 |

## Failed TLS handshakes

A handshake that fails, or does not finish within the login timeout, is recorded as a `Handshake` audit event with the
peer and the platform's reason (see [events](events-and-commits.md#audit)). A client that rejects the server's certificate
shows up only if it does so during the handshake. Clients that check afterwards, curl 8.18.0 and .NET's `SslStream` on
Linux among them, finish the handshake and close, which the server cannot tell from a client with nothing to ask.

## A certificate for trying things out

```csharp
using var tls = new TlsSettings(SelfSignedCertificate.LoadOrCreate("server.pem", "server.key"));
```

`SelfSignedCertificate.LoadOrCreate` reads the two PEM files, and makes them first if neither is there: a self-signed RSA 2048 certificate for `localhost`, `127.0.0.1` and `::1` (or for the names given), valid for a year, with a key file only its owner can read. It never writes to a file that exists. One file without the other, files that are not a pair, and on Unix a key others can get at, are errors. After a year, delete both.

It is for trying things out and for private networks whose clients you set up. No client trusts the certificate until it is given `server.pem`, never the key:

| Client | How |
|---|---|
| curl | `--cacert server.pem` |
| aws cli | `--ca-bundle server.pem` |
| the FTP client here | `FtpClientSettings.TrustedRoots` |
| a desktop | add `server.pem` to the system's trusted certificates, or accept it when asked |

Telling a client to accept any certificate instead lets anyone on the path impersonate the server.

## TLS certificates on Windows

This applies to every protocol that uses `TlsSettings`.

- Windows cannot use a private key that exists only in memory, as `X509Certificate2.CreateFromPem` and `CertificateRequest.CreateSelfSigned` make. `TlsSettings` reloads such a server certificate through PKCS#12, which keeps the key in the user's key storage until the settings are disposed.
- The same limit holds for a certificate a .NET client presents. The FTP and WebDAV clients reload an in-memory one by
  themselves (`TlsCertificates.ForClient` does the same for your own `SslStream` or `HttpClient`).
- Client certificates work with a curl built on LibreSSL (8.24.0, PEM or PKCS#12 files). The curl that comes with Windows (8.23.0) and with Git for Windows (8.11.0) use the Windows TLS stack, which refused a certificate given as a PKCS#12 file (`SEC_E_UNKNOWN_CREDENTIALS`) before connecting. A certificate from the Windows certificate store was not tried.

## Limits

From `TransferLimits`: connections in all and per address, header bytes (32 KiB) and count (100), header time (30 s, also
the wait for a connection's first request), idle time between requests and for a stalled write (5 min), body rate (240
bytes per second after 30 s of grace, counting only time spent waiting), response rate (the same figures), unread body (1 MiB) and the TLS handshake (the
login timeout, 1 min). The server does not cap body size: storage limits files, and `ReadRequestDocumentAsync` limits
documents.

## Basic authentication and the password cost

Clients send the password with every request and checking it is deliberately slow. `HttpBasicAuthentication` therefore
remembers an accepted login:

- The key is an HMAC-SHA-256, under a random key held only in memory, of the protocol, the transport, the peer address, the
  user name and the password. Neither the password nor a plain hash of it is kept. Someone who can read the process's
  memory could test guesses against these entries quickly while they last.
- It lasts 30 seconds from the check, however often it is used. A changed password, a removed user or changed permissions
  therefore take effect within 30 seconds, plus the provider's own delay (a password file is read once it has been left
  alone for one second). `ForgetCredentials` applies them at once; a lifetime of zero turns the memory off.
- [Ending a user's sessions](storage-and-users.md#ending-a-users-sessions) forgets their remembered logins at once.
- Refusals are never remembered. A remembered login is refused while its address or user name is backing off, exactly as a
  new attempt would be, so it gives a blocked peer nothing to test guesses against.
- Requests arriving together with the same credentials share one check.

Without TLS, Basic is refused with 403 and no challenge unless `AllowBasicOverPlaintext` is set.
