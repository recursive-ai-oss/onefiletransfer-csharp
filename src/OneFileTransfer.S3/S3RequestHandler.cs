using System.Globalization;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;

namespace RecursiveAI.OneFileTransfer.S3;

/// <summary>
/// Answers S3 requests. <see cref="S3Server"/> runs it on its own HTTP server; it can serve any other source of
/// <see cref="HttpExchange"/> as well. Keep one instance per server: it remembers content tags and listing positions.
/// </summary>
public sealed partial class S3RequestHandler
{
    internal const string Protocol = "s3";

    private const string XmlContentType = "application/xml";

    // Signs for keys that do not exist, so that refusing them takes the same work as refusing a wrong secret.
    private static readonly string NoSecret = RandomNumberGenerator.GetHexString(40);

    private readonly S3ServerSettings _settings;
    private readonly ContentTags _tags;
    private readonly string _pathBase;
    private readonly KeyLocks _keyLocks = new();

    /// <summary>Creates a handler.</summary>
    /// <exception cref="ArgumentException">The settings contradict each other.</exception>
    public S3RequestHandler(S3ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Host);
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxClockSkew, TimeSpan.Zero, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxRequestDocumentBytes, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxRequestDocumentElements, nameof(settings));
        ArgumentException.ThrowIfNullOrEmpty(settings.Region, nameof(settings));
        ArgumentNullException.ThrowIfNull(settings.PathBase, nameof(settings));
        _pathBase = settings.PathBase.TrimEnd('/');
        if (_pathBase.Length != 0 && _pathBase[0] != '/')
        {
            throw new ArgumentException("PathBase starts with a slash.", nameof(settings));
        }

        _settings = settings;
        _tags = new ContentTags(settings.ContentTagCacheEntries);
    }

    /// <summary>Serves one request. Refusals are answered with the S3 error document.</summary>
    public async Task HandleAsync(HttpExchange exchange)
    {
        ArgumentNullException.ThrowIfNull(exchange);
        string requestId = RandomNumberGenerator.GetHexString(16);
        exchange.ResponseHeaders["x-amz-request-id"] = requestId;
        try
        {
            await ServeAsync(exchange).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OperationCanceledException && !exchange.ResponseStarted)
        {
            await WriteErrorAsync(exchange, error, requestId).ConfigureAwait(false);
        }
    }

    private async Task ServeAsync(HttpExchange exchange)
    {
        CancellationToken cancellationToken = exchange.Aborted;
        (string bucket, string key) = Address(exchange);
        S3Query query = S3Query.Parse(exchange.Target.RawQuery);
        TransferConnection connection = exchange.CreateTransferConnection(Protocol);
        SigV4Request signature = SigV4Request.Parse(exchange, query, _settings.TimeProvider.GetUtcNow(), _settings.MaxClockSkew);

        AccessKeyLogin login;
        try
        {
            login = await _settings.Host.BeginAccessKeyLoginAsync(signature.AccessKeyId, connection, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationFailedException e) when (e.RetryAfter is null)
        {
            _ = signature.Verify(NoSecret);
            throw S3Error.SignatureDoesNotMatch();
        }

        TransferSession session;
        string secret;
        using (login)
        {
            secret = login.SecretAccessKey;
            if (!signature.Verify(secret))
            {
                login.Reject();
                throw S3Error.SignatureDoesNotMatch();
            }

            session = await login.AcceptAsync().ConfigureAwait(false);
        }

        await using (session.ConfigureAwait(false))
        {
            var request = new S3Request(exchange, query, session, signature, secret, bucket, key);
            await DispatchAsync(request).ConfigureAwait(false);
        }
    }

    private (string Bucket, string Key) Address(HttpExchange exchange)
    {
        string path = exchange.Target.Path;
        if (path.Length == 0 || path[0] != '/')
        {
            throw S3Error.InvalidRequest("The request target must be a path.");
        }

        if (_pathBase.Length != 0)
        {
            // The signature covers the whole path, so only the addressing below sees it without the base.
            if (!path.StartsWith(_pathBase, StringComparison.Ordinal) || (path.Length > _pathBase.Length && path[_pathBase.Length] != '/'))
            {
                throw S3Error.InvalidRequest("The request is outside the path this server is mounted under.");
            }

            path = path.Length == _pathBase.Length ? "/" : path[_pathBase.Length..];
        }

        path = path[1..];
        if (_settings.BaseHostName is { Length: > 0 } baseName && exchange.Host is { } host)
        {
            int colon = host.LastIndexOf(':');
            if (colon > host.LastIndexOf(']'))
            {
                host = host[..colon];
            }

            if (host.Length > baseName.Length + 1 && host.EndsWith("." + baseName, StringComparison.OrdinalIgnoreCase))
            {
                return (host[..^(baseName.Length + 1)], path);
            }
        }

        int slash = path.IndexOf('/', StringComparison.Ordinal);
        string bucket = slash < 0 ? path : path[..slash];
        string key = slash < 0 ? "" : path[(slash + 1)..];
        return bucket.Length == 0 && key.Length != 0
            ? throw S3Error.Of("InvalidBucketName", 400, "The specified bucket is not valid.")
            : (bucket, key);
    }

    private async Task DispatchAsync(S3Request request)
    {
        S3Query query = request.Query;
        string method = request.Exchange.Method;
        RefuseUnsupportedHeaders(request.Exchange.RequestHeaders);

        if (request.Bucket.Length == 0)
        {
            Allow(query);
            await (method == "GET" ? ListBucketsAsync(request) : throw MethodNotAllowed()).ConfigureAwait(false);
        }
        else if (request.Key.Length == 0)
        {
            await BucketAsync(request, method).ConfigureAwait(false);
        }
        else
        {
            await ObjectAsync(request, method).ConfigureAwait(false);
        }
    }

    private async Task BucketAsync(S3Request request, string method)
    {
        S3Query query = request.Query;
        switch (method)
        {
            case "GET" when query.Has("location"):
                Allow(query, "location");
                await RequireBucketAsync(request).ConfigureAwait(false);
                await ReplyAsync(request.Exchange, S3Xml.Write("LocationConstraint", writer =>
                {
                    // The first region is reported as an empty value.
                    if (_settings.Region != "us-east-1")
                    {
                        writer.WriteString(_settings.Region);
                    }
                })).ConfigureAwait(false);
                break;
            case "GET" when query.Has("uploads"):
                Allow(query, "uploads", "prefix", "delimiter", "key-marker", "upload-id-marker", "max-uploads", "encoding-type");
                await ListUploadsAsync(request).ConfigureAwait(false);
                break;
            case "GET" when BucketProbe(query) is { } probe:
                await RequireBucketAsync(request).ConfigureAwait(false);
                await ProbeAsync(request, probe).ConfigureAwait(false);
                break;
            case "GET":
                Allow(query, "list-type", "prefix", "delimiter", "max-keys", "marker", "continuation-token", "start-after", "fetch-owner", "encoding-type");
                await ListObjectsAsync(request).ConfigureAwait(false);
                break;
            case "HEAD":
                Allow(query);
                await RequireBucketAsync(request).ConfigureAwait(false);
                request.Exchange.ResponseHeaders["x-amz-bucket-region"] = _settings.Region;
                break;
            case "PUT":
                Allow(query);
                await CreateBucketAsync(request).ConfigureAwait(false);
                break;
            case "POST" when query.Has("delete"):
                Allow(query, "delete");
                await DeleteObjectsAsync(request).ConfigureAwait(false);
                break;
            case "DELETE" or "POST":
                throw S3Error.NotImplemented();
            default:
                throw MethodNotAllowed();
        }
    }

    private async Task ObjectAsync(S3Request request, string method)
    {
        S3Query query = request.Query;
        switch (method)
        {
            case "GET" when query.Has("uploadId"):
                Allow(query, "uploadId", "max-parts", "part-number-marker", "encoding-type");
                await ListPartsAsync(request).ConfigureAwait(false);
                break;
            case "GET" when query.Has("acl") || query.Has("tagging"):
                string probe = query.Has("acl") ? "acl" : "object-tagging";
                Allow(query, query.Has("acl") ? "acl" : "tagging");
                await RequireObjectAsync(request).ConfigureAwait(false);
                await ProbeAsync(request, probe).ConfigureAwait(false);
                break;
            case "GET" or "HEAD":
                Allow(query, "response-content-type", "response-content-disposition", "response-content-encoding",
                    "response-content-language", "response-cache-control", "response-expires");
                await GetObjectAsync(request).ConfigureAwait(false);
                break;
            case "PUT" when query.Has("partNumber") || query.Has("uploadId"):
                Allow(query, "partNumber", "uploadId");
                await UploadPartAsync(request).ConfigureAwait(false);
                break;
            case "PUT":
                Allow(query);
                await (request.Exchange.RequestHeaders["x-amz-copy-source"] is null ? PutObjectAsync(request) : CopyObjectAsync(request))
                    .ConfigureAwait(false);
                break;
            case "POST" when query.Has("uploads"):
                Allow(query, "uploads");
                await CreateMultipartUploadAsync(request).ConfigureAwait(false);
                break;
            case "POST" when query.Has("uploadId"):
                Allow(query, "uploadId");
                await CompleteMultipartUploadAsync(request).ConfigureAwait(false);
                break;
            case "DELETE" when query.Has("uploadId"):
                Allow(query, "uploadId");
                await AbortMultipartUploadAsync(request).ConfigureAwait(false);
                break;
            case "DELETE":
                Allow(query);
                await DeleteObjectAsync(request).ConfigureAwait(false);
                break;
            case "POST":
                throw S3Error.NotImplemented();
            default:
                throw MethodNotAllowed();
        }
    }

    // Parameters that SDKs add to presigned URLs besides the authentication ones.
    private static bool IsSdkParameter(string name) =>
        name is "x-id" or "x-amz-sdk-checksum-algorithm" or "x-amz-user-agent"
        || name.StartsWith("X-Amz-", StringComparison.Ordinal)
        || name.StartsWith(Checksum.HeaderPrefix, StringComparison.Ordinal);

    // A parameter the operation does not know could ask for something else entirely, such as ?tagging on a PUT, so it is
    // refused rather than ignored.
    private static void Allow(S3Query query, params ReadOnlySpan<string> names)
    {
        foreach ((string name, _) in query.All)
        {
            if (!IsSdkParameter(name) && !names.Contains(name))
            {
                throw S3Error.NotImplemented("A query parameter of this request is not supported.");
            }
        }
    }

    // Features that would be silently lost if the header were ignored.
    private static void RefuseUnsupportedHeaders(HttpFields headers)
    {
        foreach ((string name, _) in headers)
        {
            if (name.StartsWith("x-amz-server-side-encryption", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("x-amz-copy-source-server-side-encryption", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("x-amz-object-lock-", StringComparison.OrdinalIgnoreCase)
                || name.Equals("x-amz-tagging", StringComparison.OrdinalIgnoreCase))
            {
                throw S3Error.NotImplemented("Encryption, tagging and object lock are not supported.");
            }
        }
    }

    private static string? BucketProbe(S3Query query)
    {
        foreach (string name in (ReadOnlySpan<string>)["acl", "versioning", "policy", "cors", "lifecycle", "tagging", "object-lock", "encryption"])
        {
            if (query.Has(name))
            {
                Allow(query, name);
                return name;
            }
        }

        return null;
    }

    // Clients ask about features this server does not have; each gets the answer of a bucket that does not use them.
    private static Task ProbeAsync(S3Request request, string probe)
    {
        HttpExchange exchange = request.Exchange;
        return probe switch
        {
            "acl" => ReplyAsync(exchange, S3Xml.Write("AccessControlPolicy", writer =>
            {
                writer.Group("Owner", () => writer.Element("ID", request.Session.User.Name));
                writer.Group("AccessControlList", () => writer.Group("Grant", () =>
                {
                    writer.Group("Grantee", () =>
                    {
                        writer.WriteAttributeString("xsi", "type", "http://www.w3.org/2001/XMLSchema-instance", "CanonicalUser");
                        writer.Element("ID", request.Session.User.Name);
                    });
                    writer.Element("Permission", "FULL_CONTROL");
                }));
            })),
            "versioning" => ReplyAsync(exchange, S3Xml.Write("VersioningConfiguration", static _ => { })),
            "object-tagging" => ReplyAsync(exchange, S3Xml.Write("Tagging", static writer => writer.Group("TagSet", static () => { }))),
            "policy" => throw S3Error.Of("NoSuchBucketPolicy", 404, "The bucket policy does not exist."),
            "cors" => throw S3Error.Of("NoSuchCORSConfiguration", 404, "The CORS configuration does not exist."),
            "lifecycle" => throw S3Error.Of("NoSuchLifecycleConfiguration", 404, "The lifecycle configuration does not exist."),
            "tagging" => throw S3Error.Of("NoSuchTagSet", 404, "The TagSet does not exist."),
            "object-lock" => throw S3Error.Of("ObjectLockConfigurationNotFoundError", 404, "Object Lock configuration does not exist."),
            _ => throw S3Error.Of("ServerSideEncryptionConfigurationNotFoundError", 404, "The server side encryption configuration was not found."),
        };
    }

    private static TransferProtocolException MethodNotAllowed() =>
        S3Error.Of("MethodNotAllowed", 405, "The specified method is not allowed against this resource.");

    private static async Task ReplyAsync(HttpExchange exchange, byte[] document)
    {
        exchange.ResponseHeaders["Content-Type"] = XmlContentType;
        exchange.ResponseContentLength = document.Length;
        await exchange.ResponseBody.WriteAsync(document, exchange.Aborted).ConfigureAwait(false);
    }

    // The status and code for a failure, per the Amazon S3 error responses.
    private static (int Status, string Code, string Message) Describe(Exception error)
    {
        if (error is TransferProtocolException { ErrorCode: { } code, ReplyCode: { } status })
        {
            return (status, code, error.Message);
        }

        return error switch
        {
            AuthenticationFailedException => (503, "SlowDown", "Please reduce your request rate."),
            PermissionDeniedException or UploadRejectedException => (403, "AccessDenied", error.Message),
            QuotaExceededException => (403, "QuotaExceeded", error.Message),
            PathNotFoundException => (404, "NoSuchKey", error.Message),
            PathConflictException => (400, "InvalidRequest", error.Message),
            LimitExceededException when TransferHost.IsTryLater(error) => (503, "SlowDown", "Please reduce your request rate."),
            LimitExceededException { ReplyCode: 413 } => (413, "MaxMessageLengthExceeded", error.Message),
            LimitExceededException => (400, "EntityTooLarge", error.Message),
            OperationNotSupportedException => (501, "NotImplemented", error.Message),
            TransferProtocolException { ReplyCode: 416 } => (416, "InvalidRange", error.Message),
            TransferProtocolException { ReplyCode: 408 } => (400, "RequestTimeout", error.Message),
            TransferProtocolException => (400, "InvalidRequest", error.Message),
            RemoteStorageException => (503, "ServiceUnavailable", error.Message),
            _ => (500, "InternalError", "We encountered an internal error. Please try again."),
        };
    }

    private async Task WriteErrorAsync(HttpExchange exchange, Exception error, string requestId)
    {
        (int status, string code, string message) = Describe(error);
        if (error is RemoteStorageException || error is not FileTransferException)
        {
            Report(error);
        }

        exchange.StatusCode = status;
        if (error is AuthenticationFailedException { RetryAfter: { } wait })
        {
            exchange.ResponseHeaders["Retry-After"] = Math.Max(1, (long)Math.Ceiling(wait.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        }
        else if (TransferHost.IsTryLater(error))
        {
            exchange.ResponseHeaders["Retry-After"] = "1";
        }

        if (status == 304 || exchange.Method == "HEAD")
        {
            exchange.ResponseContentLength = 0;
            return;
        }

        await ReplyAsync(exchange, S3Xml.Write(
            "Error",
            writer =>
            {
                writer.Element("Code", code);
                writer.Element("Message", message);
                writer.Element("RequestId", requestId);
            },
            inNamespace: false)).ConfigureAwait(false);
    }

    // The error document for a request whose head the HTTP server could not read, such as one with unencoded bytes in the
    // request line.
    internal static byte[] Refusal(string message) => S3Xml.Write(
        "Error",
        writer =>
        {
            writer.Element("Code", "InvalidRequest");
            writer.Element("Message", message);
            writer.Element("RequestId", RandomNumberGenerator.GetHexString(16));
        },
        inNamespace: false);

    private void Report(Exception error)
    {
        try
        {
            _settings.OnError?.Invoke(error);
        }
        catch (Exception)
        {
            // There is nowhere left to report to.
        }
    }

    // One authenticated request.
    private sealed record S3Request(
        HttpExchange Exchange, S3Query Query, TransferSession Session, SigV4Request Signature, string Secret, string Bucket, string Key)
    {
        public CancellationToken Aborted => Exchange.Aborted;

        // The bucket as a path in the user's root; a name the path rules refuse is audited.
        public VirtualPath BucketPath() => Session.ResolveName(Bucket);

        // The key as a path. A trailing slash is dropped here, so callers check for it.
        public VirtualPath ObjectPath() => Session.ResolveName(Bucket + "/" + Key);

        public S3RequestBody OpenBody(bool checksumHeaders = true) => S3RequestBody.Open(Exchange, Signature, Secret, checksumHeaders);
    }

    // Holds one key while its precondition is checked and its new content published.
    private sealed class KeyLocks
    {
        private readonly Dictionary<(string, string), (SemaphoreSlim Gate, int Users)> _gates = [];

        public async Task<IDisposable> EnterAsync(TransferSession session, VirtualPath path, CancellationToken cancellationToken)
        {
            (string, string) key = (session.User.Name, path.Value);
            SemaphoreSlim gate;
            lock (_gates)
            {
                (gate, int users) = _gates.TryGetValue(key, out var found) ? found : (new SemaphoreSlim(1, 1), 0);
                _gates[key] = (gate, users + 1);
            }

            try
            {
                await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                Leave(key);
                throw;
            }

            return new Held(() =>
            {
                gate.Release();
                Leave(key);
            });
        }

        private void Leave((string, string) key)
        {
            lock (_gates)
            {
                (SemaphoreSlim gate, int users) = _gates[key];
                if (users == 1)
                {
                    _gates.Remove(key);
                    gate.Dispose();
                }
                else
                {
                    _gates[key] = (gate, users - 1);
                }
            }
        }

        private sealed class Held(Action release) : IDisposable
        {
            public void Dispose() => release();
        }
    }
}
