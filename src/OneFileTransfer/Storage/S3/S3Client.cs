using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// The Amazon S3 REST API, for AWS and compatible services. Keys are sent exactly as given; a key with a <c>.</c> or <c>..</c>
/// segment is refused, because it could be resolved to another object on the way. Failures are
/// <see cref="FileTransferException"/> types carrying the S3 code in <see cref="FileTransferException.ErrorCode"/>:
/// a missing object or upload is <see cref="PathNotFoundException"/>, a failed condition <see cref="PathConflictException"/>,
/// and everything about the service, bucket or credentials <see cref="RemoteStorageException"/>. Safe for concurrent use.
/// </summary>
public sealed class S3Client
{
    private const int MaxDocumentBytes = 8 * 1024 * 1024;
    private const int MaxMetadataBytes = 2 * 1024;
    private const int MaxKeyBytes = 1024;
    private const int MaxParts = 10_000;

    private readonly CloudHttp _http;
    private readonly IAwsCredentialProvider _credentials;
    private readonly Uri _endpoint;
    private readonly bool _isAws;

    /// <summary>Creates a client. Nothing is sent until an operation is called.</summary>
    public S3Client(S3ClientSettings? settings = null)
    {
        Settings = settings ?? new S3ClientSettings();
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.PartSize, 5 * 1024 * 1024, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Settings.PartSize, 1024 * 1024 * 1024, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.UploadConcurrency, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.CopyPartSize, 5 * 1024 * 1024, nameof(settings));
        AwsCredentialChainSettings configuration = Settings.SharedConfiguration ?? new AwsCredentialChainSettings();
        Region = Settings.Region ?? Variable("AWS_REGION") ?? Variable("AWS_DEFAULT_REGION")
            ?? AwsEndpoints.ProfileRegion(configuration) ?? "us-east-1";

        string? Variable(string name) => configuration.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;
        if (!Region.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
        {
            throw new ArgumentException("The region is not a region name.", nameof(settings));
        }

        Uri? endpoint = Settings.Endpoint ?? AwsEndpoints.Configured(configuration, "s3");
        _isAws = endpoint is null;
        _endpoint = endpoint
            ?? new Uri($"https://s3.{Region}.amazonaws.com{(Region.StartsWith("cn-", StringComparison.Ordinal) ? ".cn" : "")}");
        if (_endpoint.Scheme != Uri.UriSchemeHttps
            && !(_endpoint.Scheme == Uri.UriSchemeHttp && (_endpoint.IsLoopback || Settings.AllowInsecureHttp)))
        {
            throw new ArgumentException("The endpoint must be https. Set AllowInsecureHttp to use http across a network.", nameof(settings));
        }

        if (_endpoint.Query.Length > 0 || _endpoint.UserInfo.Length > 0)
        {
            throw new ArgumentException("The endpoint may not carry a query or credentials.", nameof(settings));
        }

        _credentials = Settings.Credentials ?? AwsCredentialProviders.Default(configuration);
        _http = new CloudHttp(CloudHttp.Trusting(Settings.TrustedRoots, Settings.HttpHandler), Settings.Retry, Settings.TimeProvider);
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.MaxBufferedUploadBytes, 1, nameof(settings));
        UploadBudget = new UploadBudget(Settings.MaxBufferedUploadBytes, Settings.Retry.AttemptTimeout, Settings.TimeProvider);
    }

    internal UploadBudget UploadBudget { get; }

    /// <summary>The settings.</summary>
    public S3ClientSettings Settings { get; }

    /// <summary>The signing region in use.</summary>
    public string Region { get; }

    /// <summary>Stores an object in one request, replacing any there. Returns its entity tag.</summary>
    public async ValueTask<string?> PutObjectAsync(
        string bucket,
        string key,
        ReadOnlyMemory<byte> content,
        S3PutOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var buffer = new SegmentBuffer();
        buffer.Append(content.Span);
        return await PutAsync(bucket, key, buffer, options ?? new S3PutOptions(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Opens an object, or part of it, for reading. Dispose the stream.</summary>
    /// <returns>The bytes of the range that exist, possibly none.</returns>
    /// <exception cref="PathNotFoundException">There is no such object.</exception>
    public async ValueTask<Stream> GetObjectAsync(string bucket, string key, ByteRange range = default, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(range.Offset, nameof(range));
        ArgumentOutOfRangeException.ThrowIfNegative(range.Length ?? 0, nameof(range));
        if (range.Length == 0)
        {
            _ = await HeadObjectAsync(bucket, key, cancellationToken).ConfigureAwait(false) ?? throw new PathNotFoundException();
            return new MemoryStream([], writable: false);
        }

        List<(string, string)> headers = [];
        if (range.Offset > 0 || range.Length is not null)
        {
            string last = range.Length is { } length && length <= long.MaxValue - range.Offset ? CloudHttp.Number(range.Offset + length - 1) : "";
            headers.Add(("Range", $"bytes={CloudHttp.Number(range.Offset)}-{last}"));
        }

        return await SendAsync<Stream>(
            "GetObject",
            HttpMethod.Get,
            bucket,
            RequireKey(key),
            [],
            headers,
            null,
            RetryMode.Idempotent,
            async (response, credentials, _, token) =>
            {
                if (response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
                {
                    response.Dispose();
                    return new(new MemoryStream([], writable: false));
                }

                if (!response.IsSuccessStatusCode)
                {
                    return await S3Errors.FromResponseAsync("GetObject", response, credentials, Region, token).ConfigureAwait(false);
                }

                if (range.Offset > 0 && response.StatusCode != HttpStatusCode.PartialContent)
                {
                    return new CloudFailure(new RemoteStorageException("S3 GetObject failed: the service ignored the range."), Transient: false);
                }

                Stream body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
                return new(new DownloadStream(response, body, Settings.Retry.AttemptTimeout, range.Length));
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// What is known about an object, or null if there is none. A HEAD reply carries no error code, so a missing bucket also
    /// gives null. Without permission to list the bucket, AWS answers "access denied" rather than "not found".
    /// </summary>
    public async ValueTask<S3ObjectInfo?> HeadObjectAsync(string bucket, string key, CancellationToken cancellationToken = default) =>
        await SendAsync<S3ObjectInfo?>(
            "HeadObject",
            HttpMethod.Head,
            bucket,
            RequireKey(key),
            [],
            [],
            null,
            RetryMode.Idempotent,
            async (response, credentials, _, token) =>
            {
                using (response)
                {
                    if (response.StatusCode == HttpStatusCode.NotFound)
                    {
                        return new((S3ObjectInfo?)null);
                    }

                    if (!response.IsSuccessStatusCode)
                    {
                        return await S3Errors.FromResponseAsync("HeadObject", response, credentials, Region, token).ConfigureAwait(false);
                    }

                    Dictionary<string, string> metadata = new(StringComparer.OrdinalIgnoreCase);
                    foreach ((string name, IEnumerable<string> values) in response.Headers)
                    {
                        if (name.StartsWith("x-amz-meta-", StringComparison.OrdinalIgnoreCase))
                        {
                            metadata[name["x-amz-meta-".Length..]] = string.Join(',', values);
                        }
                    }

                    return new(new S3ObjectInfo(
                        response.Content.Headers.ContentLength ?? 0,
                        ETagOf(response),
                        response.Content.Headers.LastModified,
                        response.Content.Headers.ContentType?.ToString(),
                        metadata));
                }
            },
            cancellationToken).ConfigureAwait(false);

    /// <summary>Deletes an object. S3 reports success also when there was none.</summary>
    public async ValueTask DeleteObjectAsync(string bucket, string key, CancellationToken cancellationToken = default) =>
        await SendNoContentAsync("DeleteObject", HttpMethod.Delete, bucket, RequireKey(key), [], cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Copies an object, in parts when it is larger than <see cref="S3ClientSettings.MaxSingleCopyBytes"/>, keeping its media type
    /// and metadata.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no source object.</exception>
    /// <exception cref="PathConflictException">The destination exists and <paramref name="ifNoneExists"/> was asked for.</exception>
    public async ValueTask CopyObjectAsync(
        string sourceBucket,
        string sourceKey,
        string bucket,
        string key,
        bool ifNoneExists = false,
        CancellationToken cancellationToken = default)
    {
        S3ObjectInfo source = await HeadObjectAsync(sourceBucket, sourceKey, cancellationToken).ConfigureAwait(false)
            ?? throw new PathNotFoundException();
        string from = $"/{RequireBucket(sourceBucket)}/{AwsSignatureV4.UriEncode(RequireKey(sourceKey), encodeSlash: false)}";

        // Every request names the version that was looked at, so parts of two versions are never joined.
        List<(string, string)> headers = [("x-amz-copy-source", from)];
        if (source.ETag is { } tag)
        {
            headers.Add(("x-amz-copy-source-if-match", $"\"{tag}\""));
        }

        if (source.Length <= Settings.MaxSingleCopyBytes)
        {
            if (ifNoneExists && Settings.ConditionalWrites)
            {
                headers.Add(("If-None-Match", "*"));
            }

            await CopyRequestAsync(
                "CopyObject", bucket, RequireKey(key), [], headers, ifNoneExists ? RetryMode.ThrottledOnly : RetryMode.Idempotent, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        var options = new S3PutOptions { ContentType = source.ContentType, Metadata = source.Metadata };
        string uploadId = await CreateMultipartUploadAsync(bucket, key, options, cancellationToken).ConfigureAwait(false);
        try
        {
            long partSize = Math.Max(Settings.CopyPartSize, (source.Length + MaxParts - 1) / MaxParts);
            List<UploadPart> parts = [];
            for (long offset = 0; offset < source.Length; offset += partSize)
            {
                long length = Math.Min(partSize, source.Length - offset);
                int number = parts.Count + 1;
                string etag = await CopyRequestAsync(
                    "UploadPartCopy",
                    bucket,
                    key,
                    [new("partNumber", CloudHttp.Number(number)), new("uploadId", uploadId)],
                    [.. headers, ("x-amz-copy-source-range", $"bytes={CloudHttp.Number(offset)}-{CloudHttp.Number(offset + length - 1)}")],
                    RetryMode.Idempotent,
                    cancellationToken).ConfigureAwait(false);
                parts.Add(new UploadPart(number, length, etag));
            }

            await CompleteMultipartUploadAsync(bucket, key, uploadId, parts, ifNoneExists, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await TryAbortAsync(bucket, key, uploadId).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// One page of a listing (ListObjectsV2), objects and common prefixes together in UTF-8 byte order. A page may be empty and
    /// still have a next one.
    /// </summary>
    /// <param name="bucket">The bucket.</param>
    /// <param name="prefix">Only keys starting with this.</param>
    /// <param name="delimiter">Groups keys sharing a part up to the next delimiter into one prefix.</param>
    /// <param name="continuationToken">From the previous page.</param>
    /// <param name="maxKeys">From 1 to 1000.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    public async ValueTask<ObjectPage> ListObjectsAsync(
        string bucket,
        string prefix = "",
        string? delimiter = null,
        string? continuationToken = null,
        int maxKeys = 1000,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxKeys, 1);
        List<KeyValuePair<string, string>> query =
        [
            new("list-type", "2"),
            new("encoding-type", "url"),
            new("max-keys", CloudHttp.Number(Math.Min(maxKeys, 1000))),
        ];
        if (prefix.Length > 0)
        {
            query.Add(new("prefix", prefix));
        }

        if (delimiter is not null)
        {
            query.Add(new("delimiter", delimiter));
        }

        if (continuationToken is not null)
        {
            query.Add(new("continuation-token", continuationToken));
        }

        XmlElement root = await DocumentAsync("ListObjectsV2", HttpMethod.Get, bucket, null, query, cancellationToken).ConfigureAwait(false);
        bool encoded = Text(root, "EncodingType") == "url";
        List<ObjectItem> items = [];
        foreach (XmlElement element in Children(root, "Contents"))
        {
            items.Add(new ObjectItem(
                Decode(Required(element, "Key"), encoded),
                false,
                Number(element, "Size"),
                Time(Text(element, "LastModified")),
                Text(element, "ETag")?.Trim('"')));
        }

        foreach (XmlElement element in Children(root, "CommonPrefixes"))
        {
            items.Add(new ObjectItem(Decode(Required(element, "Prefix"), encoded), IsPrefix: true));
        }

        items.Sort(static (a, b) => S3FileStore.Utf8Order.Compare(a.Key, b.Key));
        return new ObjectPage(items, NextToken(root, "NextContinuationToken"));
    }

    /// <summary>Starts a multipart upload and returns its id.</summary>
    public async ValueTask<string> CreateMultipartUploadAsync(
        string bucket,
        string key,
        S3PutOptions? options = null,
        CancellationToken cancellationToken = default) =>
        await SendAsync<string>(
            "CreateMultipartUpload",
            HttpMethod.Post,
            bucket,
            RequireKey(key),
            [new("uploads", "")],
            ObjectHeaders(options ?? new S3PutOptions()),
            null,
            RetryMode.ThrottledOnly,
            async (response, credentials, _, token) =>
            {
                (XmlElement? root, CloudFailure? failure) = await ReadDocumentAsync("CreateMultipartUpload", response, credentials, token).ConfigureAwait(false);
                return failure is not null ? failure : CloudReply.Ok(Required(root!, "UploadId"));
            },
            cancellationToken).ConfigureAwait(false);

    /// <summary>Uploads part <paramref name="partNumber"/> (1 to 10 000). Every part but the last must be at least 5 MiB.</summary>
    public async ValueTask<UploadPart> UploadPartAsync(
        string bucket,
        string key,
        string uploadId,
        int partNumber,
        ReadOnlyMemory<byte> content,
        CancellationToken cancellationToken = default)
    {
        var buffer = new SegmentBuffer();
        buffer.Append(content.Span);
        UploadPart part = await UploadPartAsync(bucket, key, uploadId, partNumber, buffer, cancellationToken).ConfigureAwait(false);
        buffer.Release();
        return part;
    }

    /// <summary>All parts received for an upload, by ascending number.</summary>
    public async ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(string bucket, string key, string uploadId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(uploadId);
        List<UploadPart> parts = [];
        string? marker = null;
        int highest = 0;
        do
        {
            List<KeyValuePair<string, string>> query = [new("uploadId", uploadId)];
            if (marker is not null)
            {
                query.Add(new("part-number-marker", marker));
            }

            XmlElement root = await DocumentAsync("ListParts", HttpMethod.Get, bucket, RequireKey(key), query, cancellationToken).ConfigureAwait(false);
            foreach (XmlElement element in Children(root, "Part"))
            {
                parts.Add(new UploadPart((int)Number(element, "PartNumber"), Number(element, "Size"), Required(element, "ETag").Trim('"')));
            }

            // Parts come in ascending order, so a page that promises more must have brought a higher number.
            string? next = NextToken(root, "NextPartNumberMarker");
            int reached = parts.Count == 0 ? 0 : parts.Max(part => part.Number);
            if (parts.Count > MaxParts || (next is not null && (next == marker || reached <= highest)))
            {
                throw new RemoteStorageException("The service sent an endless part list.");
            }

            highest = reached;
            marker = next;
        }
        while (marker is not null);

        return parts;
    }

    /// <summary>Unfinished multipart uploads under a prefix (the first 1000).</summary>
    public async ValueTask<IReadOnlyList<S3PendingUpload>> ListMultipartUploadsAsync(string bucket, string prefix = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        List<KeyValuePair<string, string>> query = [new("uploads", ""), new("encoding-type", "url")];
        if (prefix.Length > 0)
        {
            query.Add(new("prefix", prefix));
        }

        XmlElement root = await DocumentAsync("ListMultipartUploads", HttpMethod.Get, bucket, null, query, cancellationToken).ConfigureAwait(false);
        bool encoded = Text(root, "EncodingType") == "url";
        return [.. Children(root, "Upload").Select(u => new S3PendingUpload(Decode(Required(u, "Key"), encoded), Required(u, "UploadId")))];
    }

    /// <summary>Joins the parts into the object and returns its entity tag.</summary>
    /// <exception cref="TransferProtocolException">A part is missing, changed, too small or out of order.</exception>
    /// <exception cref="PathConflictException">The object exists and <paramref name="ifNoneExists"/> was asked for.</exception>
    public async ValueTask<string?> CompleteMultipartUploadAsync(
        string bucket,
        string key,
        string uploadId,
        IReadOnlyList<UploadPart> parts,
        bool ifNoneExists = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(uploadId);
        ArgumentNullException.ThrowIfNull(parts);
        var xml = new StringBuilder("<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">");
        foreach (UploadPart part in parts)
        {
            xml.Append("<Part><PartNumber>").Append(CloudHttp.Number(part.Number))
                .Append("</PartNumber><ETag>&quot;").Append(System.Security.SecurityElement.Escape(part.ETag))
                .Append("&quot;</ETag></Part>");
        }

        var body = new SegmentBuffer();
        body.Append(Encoding.UTF8.GetBytes(xml.Append("</CompleteMultipartUpload>").ToString()));
        List<(string, string)> headers = [("Content-Type", "application/xml")];
        if (ifNoneExists && Settings.ConditionalWrites)
        {
            headers.Add(("If-None-Match", "*"));
        }

        string? expected = MultipartETag(parts);
        return await SendAsync<string?>(
            "CompleteMultipartUpload",
            HttpMethod.Post,
            bucket,
            RequireKey(key),
            [new("uploadId", uploadId)],
            headers,
            body,
            RetryMode.Idempotent,
            async (response, credentials, mayHaveHappened, token) =>
            {
                (XmlElement? root, CloudFailure? failure) = await ReadDocumentAsync("CompleteMultipartUpload", response, credentials, token).ConfigureAwait(false);
                if (failure is null)
                {
                    return new(Text(root!, "ETag")?.Trim('"'));
                }

                // An earlier attempt may have succeeded and its reply been lost.
                if (mayHaveHappened && failure.Error.ErrorCode is "NoSuchUpload" or "PreconditionFailed"
                    && expected is not null
                    && await HeadObjectAsync(bucket, key, token).ConfigureAwait(false) is { } now
                    && now.ETag == expected)
                {
                    return new(expected);
                }

                return failure;
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Discards a multipart upload and its parts.</summary>
    /// <exception cref="PathNotFoundException">There is no such upload.</exception>
    public async ValueTask AbortMultipartUploadAsync(string bucket, string key, string uploadId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(uploadId);
        await SendNoContentAsync("AbortMultipartUpload", HttpMethod.Delete, bucket, RequireKey(key), [new("uploadId", uploadId)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// A URL that lets whoever holds it GET, PUT, HEAD or DELETE one object until it expires (SigV4 query parameters). It is a
    /// credential: do not log it. Temporary credentials that expire sooner end it sooner.
    /// </summary>
    /// <param name="method">The method the URL is for.</param>
    /// <param name="bucket">The bucket.</param>
    /// <param name="key">The object key.</param>
    /// <param name="expires">From 1 second to 7 days.</param>
    /// <param name="cancellationToken">Cancels fetching credentials.</param>
    public async ValueTask<Uri> PresignAsync(HttpMethod method, string bucket, string key, TimeSpan expires, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(method);
        AwsCredentials credentials = await _credentials.GetCredentialsAsync(cancellationToken).ConfigureAwait(false);
        (string authority, string path) = Address(bucket, RequireKey(key));
        string query = AwsSignatureV4.PresignedQuery(
            credentials, Scope(), method.Method, path, [], [new("host", authority)], expires);
        return Exact($"{_endpoint.Scheme}://{authority}{AwsSignatureV4.UriEncode(path, encodeSlash: false)}?{query}");
    }

    internal async ValueTask<string?> PutAsync(string bucket, string key, SegmentBuffer content, S3PutOptions options, CancellationToken cancellationToken)
    {
        List<(string, string)> headers = ObjectHeaders(options);
        if (options.IfNoneExists && Settings.ConditionalWrites)
        {
            headers.Add(("If-None-Match", "*"));
        }

        // The entity tag of a plain single-request object is its MD5. It protects nothing here.
#pragma warning disable CA5351
        string md5 = content.Hash(HashAlgorithmName.MD5);
#pragma warning restore CA5351
        // S3 refuses an upload that gets a retention period from Object Lock unless it carries a checksum.
        headers.Add(("Content-MD5", Convert.ToBase64String(Convert.FromHexString(md5))));
        return await SendAsync<string?>(
            "PutObject",
            HttpMethod.Put,
            bucket,
            RequireKey(key),
            [],
            headers,
            content,
            RetryMode.Idempotent,
            async (response, credentials, mayHaveHappened, token) =>
            {
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return new(ETagOf(response));
                    }

                    CloudFailure failure = await S3Errors.FromResponseAsync("PutObject", response, credentials, Region, token).ConfigureAwait(false);
                    if (mayHaveHappened && failure.Error.ErrorCode == "PreconditionFailed"
                        && await HeadObjectAsync(bucket, key, token).ConfigureAwait(false) is { } now
                        && now.ETag == md5)
                    {
                        return new(md5);
                    }

                    return failure;
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    internal async ValueTask<UploadPart> UploadPartAsync(
        string bucket,
        string key,
        string uploadId,
        int partNumber,
        SegmentBuffer content,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(uploadId);
        ArgumentOutOfRangeException.ThrowIfLessThan(partNumber, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(partNumber, MaxParts);
        long length = content.Length;
        // Object Lock, as for PutObject.
#pragma warning disable CA5351
        string md5 = Convert.ToBase64String(Convert.FromHexString(content.Hash(HashAlgorithmName.MD5)));
#pragma warning restore CA5351
        return await SendAsync<UploadPart>(
            "UploadPart",
            HttpMethod.Put,
            bucket,
            RequireKey(key),
            [new("partNumber", CloudHttp.Number(partNumber)), new("uploadId", uploadId)],
            [("Content-MD5", md5)],
            content,
            RetryMode.Idempotent,
            async (response, credentials, _, token) =>
            {
                using (response)
                {
                    if (!response.IsSuccessStatusCode)
                    {
                        return await S3Errors.FromResponseAsync("UploadPart", response, credentials, Region, token).ConfigureAwait(false);
                    }

                    return ETagOf(response) is { } etag
                        ? CloudReply.Ok(new UploadPart(partNumber, length, etag))
                        : new CloudFailure(new RemoteStorageException("S3 UploadPart returned no ETag."), Transient: false);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Aborts with its own deadline, for clean-up after a failure or cancellation. A failure to abort is not reported.</summary>
    internal async ValueTask TryAbortAsync(string bucket, string key, string uploadId)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            await AbortMultipartUploadAsync(bucket, key, uploadId, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is FileTransferException or OperationCanceledException)
        {
            // The first failure is the one to report; a lifecycle rule collects what is left.
        }
    }

    // The entity tag S3 gives an object made of parts: the MD5 of the parts' MD5s, and their number.
    private static string? MultipartETag(IReadOnlyList<UploadPart> parts)
    {
#pragma warning disable CA5351
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
#pragma warning restore CA5351
        foreach (UploadPart part in parts)
        {
            if (part.ETag.Length != 32 || !part.ETag.All(char.IsAsciiHexDigit))
            {
                return null;
            }

            hash.AppendData(Convert.FromHexString(part.ETag));
        }

        return $"{Convert.ToHexStringLower(hash.GetHashAndReset())}-{CloudHttp.Number(parts.Count)}";
    }

    private async ValueTask<string> CopyRequestAsync(
        string operation,
        string bucket,
        string key,
        List<KeyValuePair<string, string>> query,
        List<(string, string)> headers,
        RetryMode mode,
        CancellationToken cancellationToken) =>
        await SendAsync<string>(
            operation,
            HttpMethod.Put,
            bucket,
            key,
            query,
            headers,
            null,
            mode,
            async (response, credentials, _, token) =>
            {
                (XmlElement? root, CloudFailure? failure) = await ReadDocumentAsync(operation, response, credentials, token).ConfigureAwait(false);
                return failure is not null ? failure : CloudReply.Ok(Required(root!, "ETag").Trim('"'));
            },
            cancellationToken).ConfigureAwait(false);

    private async ValueTask SendNoContentAsync(
        string operation,
        HttpMethod method,
        string bucket,
        string key,
        List<KeyValuePair<string, string>> query,
        CancellationToken cancellationToken) =>
        await SendAsync<bool>(
            operation,
            method,
            bucket,
            key,
            query,
            [],
            null,
            RetryMode.Idempotent,
            async (response, credentials, mayHaveHappened, token) =>
            {
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return new(true);
                    }

                    CloudFailure failure = await S3Errors.FromResponseAsync(operation, response, credentials, Region, token).ConfigureAwait(false);
                    return mayHaveHappened && failure.Error.ErrorCode == "NoSuchUpload" ? CloudReply.Ok(true) : failure;
                }
            },
            cancellationToken).ConfigureAwait(false);

    private async ValueTask<XmlElement> DocumentAsync(
        string operation,
        HttpMethod method,
        string bucket,
        string? key,
        List<KeyValuePair<string, string>> query,
        CancellationToken cancellationToken) =>
        await SendAsync<XmlElement>(
            operation,
            method,
            bucket,
            key,
            query,
            [],
            null,
            RetryMode.Idempotent,
            async (response, credentials, _, token) =>
            {
                (XmlElement? root, CloudFailure? failure) = await ReadDocumentAsync(operation, response, credentials, token).ConfigureAwait(false);
                return failure is not null ? failure : CloudReply.Ok(root!);
            },
            cancellationToken).ConfigureAwait(false);

    // Reads an XML reply. Copy and completion can report an error inside a 200.
    private async ValueTask<(XmlElement? Root, CloudFailure? Failure)> ReadDocumentAsync(
        string operation,
        HttpResponseMessage response,
        AwsCredentials credentials,
        CancellationToken cancellationToken)
    {
        using (response)
        {
            if (!response.IsSuccessStatusCode)
            {
                return (null, await S3Errors.FromResponseAsync(operation, response, credentials, Region, cancellationToken).ConfigureAwait(false));
            }

            XmlElement root = CloudHttp.ParseXml(await CloudHttp.ReadBodyAsync(response.Content, MaxDocumentBytes, cancellationToken).ConfigureAwait(false));
            return root.LocalName == "Error"
                ? (null, S3Errors.From(operation, S3Errors.SafeCode(Text(root, "Code")) ?? "Unknown", response.StatusCode, null, credentials))
                : (root, null);
        }
    }

    // Signs and sends. The reader takes over the response.
    private ValueTask<T> SendAsync<T>(
        string operation,
        HttpMethod method,
        string bucket,
        string? key,
        List<KeyValuePair<string, string>> query,
        List<(string Name, string Value)> headers,
        SegmentBuffer? body,
        RetryMode mode,
        Func<HttpResponseMessage, AwsCredentials, bool, CancellationToken, ValueTask<CloudReply<T>>> read,
        CancellationToken cancellationToken)
    {
        (string authority, string path) = Address(bucket, key);
        string hash = body is null ? CanonicalRequest.EmptyPayloadHash : body.Hash(HashAlgorithmName.SHA256);
        AwsCredentials? used = null;
        return _http.SendAsync(
            "S3 " + operation,
            mode,
            async token =>
            {
                used = await _credentials.GetCredentialsAsync(token).ConfigureAwait(false);
                CredentialScope scope = Scope();
                List<KeyValuePair<string, string>> signed =
                [
                    new("host", authority),
                    new("x-amz-content-sha256", hash),
                    new("x-amz-date", scope.AmzDate),
                ];
                if (used.SessionToken is { } session)
                {
                    signed.Add(new("x-amz-security-token", session));
                }

                foreach ((string name, string value) in headers)
                {
                    signed.Add(new(name, value));
                }

                var canonical = new CanonicalRequest(method.Method, path, query, signed, hash);
                string url = $"{_endpoint.Scheme}://{authority}{canonical.CanonicalUri}";
                var request = new HttpRequestMessage(method, Exact(query.Count == 0 ? url : $"{url}?{canonical.CanonicalQueryString}"))
                {
                    Content = body?.ToContent() ?? (method == HttpMethod.Put || method == HttpMethod.Post ? new ByteArrayContent([]) : null),
                };
                foreach ((string name, string value) in signed)
                {
                    if (!request.Headers.TryAddWithoutValidation(name, value))
                    {
                        request.Content?.Headers.TryAddWithoutValidation(name, value);
                    }
                }

                request.Headers.TryAddWithoutValidation("Authorization", AwsSignatureV4.AuthorizationHeader(used, scope, canonical));
                return request;
            },
            async (response, mayHaveHappened, token) =>
            {
                CloudReply<T> reply = await read(response, used!, mayHaveHappened, token).ConfigureAwait(false);
                if (reply.Failure?.Error.ErrorCode == "ExpiredToken")
                {
                    _credentials.Invalidate();
                }

                return reply;
            },
            cancellationToken);
    }

    private CredentialScope Scope() => new(Settings.TimeProvider.GetUtcNow(), Region);

    // The Host value and the unencoded path of a request.
    private (string Authority, string Path) Address(string bucket, string? key)
    {
        RequireBucket(bucket);
        bool virtualHost = Settings.Addressing == S3AddressingStyle.VirtualHost
            || (Settings.Addressing == S3AddressingStyle.Auto && _isAws && !bucket.Contains('.', StringComparison.Ordinal));
        string root = Uri.UnescapeDataString(_endpoint.AbsolutePath).TrimEnd('/');
        if (virtualHost)
        {
            return ($"{bucket}.{_endpoint.Authority}", key is null ? root + "/" : $"{root}/{key}");
        }

        return (_endpoint.Authority, key is null ? $"{root}/{bucket}" : $"{root}/{bucket}/{key}");
    }

    // Sends exactly the bytes that were signed, without .NET rewriting escapes or dot segments.
    private static Uri Exact(string url) => new(url, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });

    internal static string RequireBucket(string bucket)
    {
        ArgumentException.ThrowIfNullOrEmpty(bucket);

        // Looser than AWS's naming rules, which other services do not all share, but enough to stay one host label or path segment.
        return bucket.Length <= 255 && bucket is not ("." or "..") && bucket.All(static c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')
            ? bucket
            : throw new ArgumentException("The bucket name is not valid.", nameof(bucket));
    }

    private static string RequireKey(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        if (Encoding.UTF8.GetByteCount(key) > MaxKeyBytes)
        {
            throw new OperationNotSupportedException("The object key is longer than S3 allows.");
        }

        foreach (string segment in key.Split('/'))
        {
            if (segment is "." or "..")
            {
                throw new PermissionDeniedException("An object key may not have . or .. segments.");
            }
        }

        return key;
    }

    private static List<(string, string)> ObjectHeaders(S3PutOptions options)
    {
        List<(string, string)> headers = [];
        if (options.ContentType is { } type)
        {
            headers.Add(("Content-Type", Printable(type)));
        }

        int size = 0;
        foreach ((string name, string value) in options.Metadata ?? (IReadOnlyDictionary<string, string>)new Dictionary<string, string>())
        {
            if (name.Length == 0 || !name.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            {
                throw new OperationNotSupportedException("A metadata name is not a valid header token.");
            }

            size += name.Length + value.Length;
            if (size > MaxMetadataBytes)
            {
                throw new LimitExceededException("The metadata is larger than S3 allows.");
            }

#pragma warning disable CA1308 // S3 stores metadata names in lower case.
            headers.Add(("x-amz-meta-" + name.ToLowerInvariant(), Printable(value)));
#pragma warning restore CA1308
        }

        return headers;
    }

    private static string Printable(string value) =>
        value.AsSpan().IndexOfAnyExceptInRange(' ', '~') < 0
            ? value
            : throw new OperationNotSupportedException("A media type or metadata value has characters that cannot be sent in a header.");

    private static string? ETagOf(HttpResponseMessage response) =>
        response.Headers.TryGetValues("ETag", out IEnumerable<string>? values) ? values.First().Trim('"') : null;

    private static IEnumerable<XmlElement> Children(XmlElement parent, string name) =>
        parent.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == name);

    private static string? Text(XmlElement parent, string name) => Children(parent, name).FirstOrDefault()?.InnerText;

    private static string Required(XmlElement parent, string name) =>
        Text(parent, name) is { Length: > 0 } text ? text : throw Malformed();

    private static long Number(XmlElement parent, string name) =>
        long.TryParse(Text(parent, name), NumberStyles.None, CultureInfo.InvariantCulture, out long value) ? value : throw Malformed();

    private static DateTimeOffset? Time(string? text) =>
        DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset value) ? value : null;

    private static string? NextToken(XmlElement root, string name) =>
        Text(root, "IsTruncated") == "true" ? Required(root, name) : null;

    // With encoding-type=url keys come percent-encoded, and a space may come as "+" (a literal plus is then %2B).
    private static string Decode(string value, bool encoded) =>
        encoded ? Uri.UnescapeDataString(value.Replace('+', ' ')) : value;

    private static RemoteStorageException Malformed() => new("The service sent a malformed response.");

    // Reports a cut-off or stalled download as a storage failure.
    private sealed class DownloadStream(HttpResponseMessage response, Stream body, TimeSpan stallTimeout, long? limit) : Stream
    {
        private CancellationTokenSource _stall = new();
        private long _left = limit ?? long.MaxValue;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        // What the service declared this response to hold, cut where reading stops. Some responses declare nothing.
        public override long Length => response.Content.Headers.ContentLength is { } declared
            ? Math.Min(declared, limit ?? declared)
            : throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_left == 0)
            {
                return 0;
            }

            if (buffer.Length > _left)
            {
                buffer = buffer[..(int)_left];
            }

            _stall.CancelAfter(stallTimeout);
            using CancellationTokenRegistration caller = cancellationToken.UnsafeRegister(static s => ((CancellationTokenSource)s!).Cancel(), _stall);
            try
            {
                int read = await body.ReadAsync(buffer, _stall.Token).ConfigureAwait(false);
                _left -= read;
                return read;
            }
            catch (Exception e) when (e is IOException or HttpRequestException or OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw new RemoteStorageException($"The download from S3 broke off ({e.GetType().Name}).");
            }
            finally
            {
                if (!_stall.TryReset())
                {
                    _stall.Dispose();
                    _stall = new CancellationTokenSource();
                }
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _stall.Dispose();
                body.Dispose();
                response.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
