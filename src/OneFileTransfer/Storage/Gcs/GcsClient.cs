using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// The Google Cloud Storage JSON API, and V4 signed URLs. Names are sent exactly as given. Failures are
/// <see cref="FileTransferException"/> types carrying the service's reason in <see cref="FileTransferException.ErrorCode"/>: a
/// missing object is <see cref="PathNotFoundException"/> where an object is asked for, a failed precondition
/// <see cref="PathConflictException"/>, and everything about the service, bucket or credentials
/// <see cref="RemoteStorageException"/>. The service answers a missing bucket and a missing object alike, so reading from a
/// missing bucket looks like a missing object, while listing and writing report it as <c>notFound</c>. Safe for concurrent use.
/// </summary>
public sealed class GcsClient
{
    internal const int ChunkAlignment = 256 * 1024;

    // A document costs some fifteen times its size once parsed. A full page of 1000 names of the longest kind, escaped, fits.
    private const int MaxDocumentBytes = 8 * 1024 * 1024;
    private const int MaxMetadataBytes = 8 * 1024;
    private const int MaxNameBytes = 1024;
    private const string JsonType = "application/json; charset=utf-8";

    private readonly CloudHttp _http;
    private readonly IGoogleCredentialProvider _credentials;
    private readonly string _root;

    /// <summary>Creates a client. Nothing is sent until an operation is called.</summary>
    /// <exception cref="ArgumentException">The settings are not usable.</exception>
    public GcsClient(GcsClientSettings? settings = null)
    {
        Settings = settings ?? new GcsClientSettings();
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.ChunkSize, ChunkAlignment, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Settings.ChunkSize, 1024 * 1024 * 1024, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfNotEqual(Settings.ChunkSize % ChunkAlignment, 0, nameof(settings));
        Endpoint = Settings.Endpoint ?? new Uri("https://storage.googleapis.com");
        if (Endpoint.Scheme != Uri.UriSchemeHttps
            && !(Endpoint.Scheme == Uri.UriSchemeHttp && (Endpoint.IsLoopback || Settings.AllowInsecureHttp)))
        {
            throw new ArgumentException("The endpoint must be https. Set AllowInsecureHttp to use http across a network.", nameof(settings));
        }

        if (Endpoint.Query.Length > 0 || Endpoint.UserInfo.Length > 0)
        {
            throw new ArgumentException("The endpoint may not carry a query or credentials.", nameof(settings));
        }

        _root = $"{Endpoint.Scheme}://{Endpoint.Authority}{Endpoint.AbsolutePath.TrimEnd('/')}";
        _credentials = Settings.Credentials
            ?? GoogleCredentialProviders.Default(new GoogleCredentialChainSettings { TimeProvider = Settings.TimeProvider });
        _http = new CloudHttp(CloudHttp.Trusting(Settings.TrustedRoots, Settings.HttpHandler), Settings.Retry, Settings.TimeProvider);
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.MaxBufferedUploadBytes, 1, nameof(settings));
        UploadBudget = new UploadBudget(Settings.MaxBufferedUploadBytes, Settings.Retry.AttemptTimeout, Settings.TimeProvider);
    }

    internal UploadBudget UploadBudget { get; }

    /// <summary>The settings.</summary>
    public GcsClientSettings Settings { get; }

    /// <summary>The service address in use.</summary>
    public Uri Endpoint { get; }

    /// <summary>Stores an object in one request, replacing any there.</summary>
    public async ValueTask<GcsObjectInfo> PutObjectAsync(
        string bucket,
        string name,
        ReadOnlyMemory<byte> content,
        GcsPutOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var buffer = new SegmentBuffer();
        buffer.Append(content.Span);
        return await PutAsync(bucket, name, buffer, options ?? new GcsPutOptions(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Opens an object, or part of it, for reading, as stored. Dispose the stream.</summary>
    /// <returns>The bytes of the range that exist, possibly none.</returns>
    /// <exception cref="PathNotFoundException">There is no such object.</exception>
    public async ValueTask<Stream> GetObjectAsync(string bucket, string name, ByteRange range = default, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(range.Offset, nameof(range));
        ArgumentOutOfRangeException.ThrowIfNegative(range.Length ?? 0, nameof(range));
        if (range.Length == 0)
        {
            _ = await GetMetadataAsync(bucket, name, cancellationToken).ConfigureAwait(false) ?? throw new PathNotFoundException();
            return new MemoryStream([], writable: false);
        }

        string url = ObjectUrl(bucket, name) + "?alt=media";
        return await SendAsync<Stream>(
            "get",
            RetryMode.Idempotent,
            () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Get, Exact(url));

                // Without this an object stored compressed is expanded on the way and the range is ignored.
                request.Headers.TryAddWithoutValidation("Accept-Encoding", "gzip");
                if (range.Offset > 0 || range.Length is not null)
                {
                    string last = range.Length is { } length && length <= long.MaxValue - range.Offset ? CloudHttp.Number(range.Offset + length - 1) : "";
                    request.Headers.TryAddWithoutValidation("Range", $"bytes={CloudHttp.Number(range.Offset)}-{last}");
                }

                return request;
            },
            async (response, _, token) =>
            {
                if (response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
                {
                    response.Dispose();
                    return new(new MemoryStream([], writable: false));
                }

                if (!response.IsSuccessStatusCode)
                {
                    CloudFailure failure = await GcsErrors.FromResponseAsync("get", response, token).ConfigureAwait(false);
                    return response.StatusCode == HttpStatusCode.NotFound
                        ? failure with { Error = new PathNotFoundException() { ErrorCode = failure.Error.ErrorCode } }
                        : failure;
                }

                if (range.Offset > 0 && response.StatusCode != HttpStatusCode.PartialContent)
                {
                    return new CloudFailure(new RemoteStorageException("GCS get failed: the service ignored the range."), Transient: false);
                }

                Stream body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
                return new(new CloudDownloadStream("GCS", response, body, Settings.Retry.AttemptTimeout, range.Length));
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>What is known about an object, or null if there is none. A missing bucket also gives null.</summary>
    public async ValueTask<GcsObjectInfo?> GetMetadataAsync(string bucket, string name, CancellationToken cancellationToken = default)
    {
        string url = ObjectUrl(bucket, name);
        return await SendAsync<GcsObjectInfo?>(
            "get metadata",
            RetryMode.Idempotent,
            () => new HttpRequestMessage(HttpMethod.Get, Exact(url)),
            async (response, _, token) =>
            {
                using (response)
                {
                    if (response.StatusCode == HttpStatusCode.NotFound)
                    {
                        return new((GcsObjectInfo?)null);
                    }

                    return response.IsSuccessStatusCode
                        ? CloudReply.Ok<GcsObjectInfo?>(Info(await DocumentAsync(response, token).ConfigureAwait(false)))
                        : await GcsErrors.FromResponseAsync("get metadata", response, token).ConfigureAwait(false);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes an object. A missing object is not an error.</summary>
    public async ValueTask DeleteObjectAsync(string bucket, string name, CancellationToken cancellationToken = default)
    {
        string url = ObjectUrl(bucket, name);
        await SendAsync<bool>(
            "delete",
            RetryMode.Idempotent,
            () => new HttpRequestMessage(HttpMethod.Delete, Exact(url)),
            async (response, _, token) =>
            {
                using (response)
                {
                    return response.IsSuccessStatusCode || response.StatusCode == HttpStatusCode.NotFound
                        ? CloudReply.Ok(true)
                        : await GcsErrors.FromResponseAsync("delete", response, token).ConfigureAwait(false);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>One page of a listing, objects and common prefixes together in UTF-8 byte order.</summary>
    /// <param name="bucket">The bucket.</param>
    /// <param name="prefix">Only names starting with this.</param>
    /// <param name="delimiter">Groups names sharing a part up to the next delimiter into one prefix.</param>
    /// <param name="pageToken">From the previous page.</param>
    /// <param name="maxResults">From 1 to 1000.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    public async ValueTask<ObjectPage> ListObjectsAsync(
        string bucket,
        string prefix = "",
        string? delimiter = null,
        string? pageToken = null,
        int maxResults = 1000,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxResults, 1);
        var url = new StringBuilder($"{_root}/storage/v1/b/{RequireBucket(bucket)}/o?maxResults={CloudHttp.Number(Math.Min(maxResults, 1000))}");

        // Only what is read, so that custom metadata, up to 8 KiB an object, does not make a page too large.
        url.Append("&fields=items(name,size,generation,updated,md5Hash),prefixes,nextPageToken");
        if (prefix.Length > 0)
        {
            url.Append("&prefix=").Append(Uri.EscapeDataString(prefix));
        }

        if (delimiter is not null)
        {
            url.Append("&delimiter=").Append(Uri.EscapeDataString(delimiter));
        }

        if (pageToken is not null)
        {
            url.Append("&pageToken=").Append(Uri.EscapeDataString(pageToken));
        }

        JsonElement root = await JsonAsync("list", RetryMode.Idempotent, HttpMethod.Get, url.ToString(), null, cancellationToken).ConfigureAwait(false);
        List<ObjectItem> items = [];
        foreach (JsonElement item in root.Items("items"))
        {
            GcsObjectInfo info = Info(item);
            items.Add(new ObjectItem(info.Name, false, info.Length, info.Updated, Generation(info.Generation)) { ContentMd5 = info.Md5Hash });
        }

        foreach (JsonElement item in root.Items("prefixes"))
        {
            items.Add(new ObjectItem(item.GetString() ?? throw Malformed(), IsPrefix: true));
        }

        items.Sort(static (a, b) => GcsFileStore.Utf8Order.Compare(a.Key, b.Key));
        return new ObjectPage(items, root.Text("nextPageToken") is { Length: > 0 } next ? next : null);
    }

    /// <summary>Copies an object with as many <c>rewrite</c> calls as the service asks for, keeping media type and metadata.</summary>
    /// <exception cref="PathNotFoundException">There is no source object.</exception>
    /// <exception cref="PathConflictException">
    /// The destination exists and <paramref name="ifNoneExists"/> was asked for, or the source changed during the copy.
    /// </exception>
    public async ValueTask<GcsObjectInfo> RewriteObjectAsync(
        string sourceBucket,
        string sourceName,
        string bucket,
        string name,
        bool ifNoneExists = false,
        CancellationToken cancellationToken = default)
    {
        GcsObjectInfo source = await GetMetadataAsync(sourceBucket, sourceName, cancellationToken).ConfigureAwait(false)
            ?? throw new PathNotFoundException();

        // Every call names the version looked at, so two versions are never mixed.
        string url = $"{ObjectUrl(sourceBucket, sourceName)}/rewriteTo/b/{RequireBucket(bucket)}/o/{Encode(RequireName(name))}"
            + $"?ifSourceGenerationMatch={Generation(source.Generation)}" + (ifNoneExists ? "&ifGenerationMatch=0" : "");
        string? rewriteToken = null;
        for (int calls = 0; ; calls++)
        {
            string next = rewriteToken is null ? url : $"{url}&rewriteToken={Uri.EscapeDataString(rewriteToken)}";
            JsonElement reply = await JsonAsync(
                "rewrite", ifNoneExists ? RetryMode.ThrottledOnly : RetryMode.Idempotent, HttpMethod.Post, next, [], cancellationToken).ConfigureAwait(false);
            if (reply.Child("done") is { ValueKind: JsonValueKind.True })
            {
                return Info(reply.Child("resource") ?? throw Malformed());
            }

            string token = reply.Text("rewriteToken") ?? throw Malformed();
            if (calls > 100_000)
            {
                throw new RemoteStorageException("The service never finished a copy.");
            }

            rewriteToken = token;
        }
    }

    /// <summary>Joins up to 32 objects of a bucket into one (<c>compose</c>). The sources stay.</summary>
    /// <param name="bucket">The bucket.</param>
    /// <param name="sources">The names, each with the generation it must still have.</param>
    /// <param name="name">The object to make.</param>
    /// <param name="options">Media type, metadata and whether it may replace an object.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <exception cref="PathConflictException">A precondition failed.</exception>
    public async ValueTask<GcsObjectInfo> ComposeObjectAsync(
        string bucket,
        IReadOnlyList<(string Name, long Generation)> sources,
        string name,
        GcsPutOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentOutOfRangeException.ThrowIfZero(sources.Count);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(sources.Count, 32);
        options ??= new GcsPutOptions();
        string url = ObjectUrl(bucket, name) + "/compose" + (options.IfNoneExists ? "?ifGenerationMatch=0" : "");
        byte[] body = CloudJson.Write(w =>
        {
            w.WriteStartObject();
            w.WriteStartArray("sourceObjects");
            foreach ((string source, long generation) in sources)
            {
                w.WriteStartObject();
                w.WriteString("name", source);
                w.WriteString("generation", Generation(generation));
                w.WriteStartObject("objectPreconditions");
                w.WriteString("ifGenerationMatch", Generation(generation));
                w.WriteEndObject();
                w.WriteEndObject();
            }

            w.WriteEndArray();
            w.WritePropertyName("destination");
            WriteResource(w, null, options, null);
            w.WriteEndObject();
        });
        return Info(await JsonAsync(
            "compose", options.IfNoneExists ? RetryMode.ThrottledOnly : RetryMode.Idempotent, HttpMethod.Post, url, body, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// A V4 signed URL that lets whoever holds it use one object until it expires. It is a credential: do not log it. It needs a
    /// service account key.
    /// </summary>
    /// <param name="method">The method the URL is for.</param>
    /// <param name="bucket">The bucket.</param>
    /// <param name="name">The object name.</param>
    /// <param name="expires">From 1 second to 7 days.</param>
    /// <param name="cancellationToken">Cancels reading the credential.</param>
    /// <exception cref="OperationNotSupportedException">The credential holds no signing key.</exception>
    public async ValueTask<Uri> SignUrlAsync(HttpMethod method, string bucket, string name, TimeSpan expires, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentOutOfRangeException.ThrowIfLessThan(expires, TimeSpan.FromSeconds(1));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(expires, TimeSpan.FromDays(7));
        GoogleSigner signer = await _credentials.GetSignerAsync(cancellationToken).ConfigureAwait(false)
            ?? throw new OperationNotSupportedException("A signed URL needs a service account key.");
        string path = $"{Endpoint.AbsolutePath.TrimEnd('/')}/{RequireBucket(bucket)}/{RequireName(name)}";
        string query = SignedQuery(signer, Settings.TimeProvider.GetUtcNow(), method.Method, path, Endpoint.Authority, expires);
        return Exact($"{Endpoint.Scheme}://{Endpoint.Authority}{AwsSignatureV4.UriEncode(path, encodeSlash: false)}?{query}");
    }

    // "V4 signing process": the query of a signed URL with the host as the only signed header.
    internal static string SignedQuery(GoogleSigner signer, DateTimeOffset now, string method, string path, string host, TimeSpan expires)
    {
        var time = new CredentialScope(now, "auto");
        string scope = $"{time.Date}/auto/storage/goog4_request";
        List<KeyValuePair<string, string>> query =
        [
            new("X-Goog-Algorithm", "GOOG4-RSA-SHA256"),
            new("X-Goog-Credential", $"{signer.ClientEmail}/{scope}"),
            new("X-Goog-Date", time.AmzDate),
            new("X-Goog-Expires", CloudHttp.Number((long)expires.TotalSeconds)),
            new("X-Goog-SignedHeaders", "host"),
        ];
        var canonical = new CanonicalRequest(method, path, query, [new("host", host)], CanonicalRequest.UnsignedPayload);
        string stringToSign = StringToSign(time.AmzDate, scope, canonical);
        return $"{canonical.CanonicalQueryString}&X-Goog-Signature={Convert.ToHexStringLower(signer.Sign(Encoding.UTF8.GetBytes(stringToSign)))}";
    }

    internal static string StringToSign(string time, string scope, CanonicalRequest canonical) =>
        $"GOOG4-RSA-SHA256\n{time}\n{scope}\n{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString())))}";

    internal async ValueTask<GcsObjectInfo> PutAsync(string bucket, string name, SegmentBuffer content, GcsPutOptions options, CancellationToken cancellationToken)
    {
        // The service checks the content against this, and it tells a repeated write apart from somebody else's.
#pragma warning disable CA5351
        string md5 = Convert.ToBase64String(Convert.FromHexString(content.Hash(HashAlgorithmName.MD5)));
#pragma warning restore CA5351
        string boundary = "ofx-" + RandomNumberGenerator.GetHexString(32, lowercase: true);
        var body = new SegmentBuffer();
        body.Append(Encoding.UTF8.GetBytes($"--{boundary}\r\nContent-Type: {JsonType}\r\n\r\n"));
        body.Append(CloudJson.Write(w => WriteResource(w, RequireName(name), options, md5)));
        body.Append(Encoding.UTF8.GetBytes($"\r\n--{boundary}\r\nContent-Type: {Printable(options.ContentType ?? "application/octet-stream")}\r\n\r\n"));
        await content.OpenRead().CopyToAsync(new Appender(body), cancellationToken).ConfigureAwait(false);
        body.Append(Encoding.UTF8.GetBytes($"\r\n--{boundary}--\r\n"));
        string url = $"{_root}/upload/storage/v1/b/{RequireBucket(bucket)}/o?uploadType=multipart" + (options.IfNoneExists ? "&ifGenerationMatch=0" : "");
        GcsObjectInfo stored = await SendAsync<GcsObjectInfo>(
            "insert",
            RetryMode.Idempotent,
            () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, Exact(url)) { Content = body.ToContent() };
                request.Content.Headers.TryAddWithoutValidation("Content-Type", $"multipart/related; boundary={boundary}");
                return request;
            },
            async (response, mayHaveHappened, token) =>
            {
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return new(Info(await DocumentAsync(response, token).ConfigureAwait(false)));
                    }

                    CloudFailure failure = await GcsErrors.FromResponseAsync("insert", response, token).ConfigureAwait(false);

                    // An earlier attempt may have succeeded and its reply been lost.
                    if (mayHaveHappened && failure.Error is PathConflictException
                        && await GetMetadataAsync(bucket, name, token).ConfigureAwait(false) is { } now && now.Md5Hash == md5)
                    {
                        return new(now);
                    }

                    return failure;
                }
            },
            cancellationToken).ConfigureAwait(false);
        body.Release();
        return stored;
    }

    /// <summary>Starts a resumable upload and returns its session URI, which by itself authorizes the upload.</summary>
    internal async ValueTask<Uri> StartResumableAsync(string bucket, string name, GcsPutOptions options, CancellationToken cancellationToken)
    {
        byte[] metadata = CloudJson.Write(w => WriteResource(w, RequireName(name), options, null));
        string url = $"{_root}/upload/storage/v1/b/{RequireBucket(bucket)}/o?uploadType=resumable" + (options.IfNoneExists ? "&ifGenerationMatch=0" : "");
        return await SendAsync<Uri>(
            "start upload",
            RetryMode.Idempotent,
            () =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, Exact(url)) { Content = new ByteArrayContent(metadata) };
                request.Content.Headers.TryAddWithoutValidation("Content-Type", JsonType);
                request.Headers.TryAddWithoutValidation("X-Upload-Content-Type", Printable(options.ContentType ?? "application/octet-stream"));
                return request;
            },
            async (response, _, token) =>
            {
                using (response)
                {
                    if (!response.IsSuccessStatusCode)
                    {
                        return await GcsErrors.FromResponseAsync("start upload", response, token).ConfigureAwait(false);
                    }

                    // The session receives the file, so it must be on the service that was asked.
                    return response.Headers.Location is { IsAbsoluteUri: true } session
                        && session.Scheme == Endpoint.Scheme && session.Authority == Endpoint.Authority
                        ? CloudReply.Ok(session)
                        : new CloudFailure(new RemoteStorageException("GCS gave no upload session on its own address."), Transient: false);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>How far a session has come: the bytes persisted, or the finished object.</summary>
    internal async ValueTask<(long Persisted, GcsObjectInfo? Done)> QuerySessionAsync(Uri session, long? total, CancellationToken cancellationToken) =>
        await _http.SendAsync<(long, GcsObjectInfo?)>(
            "GCS upload status",
            RetryMode.Idempotent,
            _ => new(StatusRequest(session, total)),
            (response, _, token) => ReadSessionAsync(response, token),
            cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Sends the buffer, which holds the file from <paramref name="start"/>, until the service has all of it. With
    /// <paramref name="final"/> the upload is finished and the object returned; otherwise the buffer must end on a 256 KiB
    /// boundary.
    /// </summary>
    internal async ValueTask<GcsObjectInfo?> SendChunkAsync(Uri session, SegmentBuffer buffer, long start, bool final, CancellationToken cancellationToken)
    {
        long end = start + buffer.Length;
        long? total = final ? end : null;
        long persisted = start;
        for (int stalled = 0; ;)
        {
            int attempt = 0;
            (long now, GcsObjectInfo? done) = await _http.SendAsync<(long, GcsObjectInfo?)>(
                "GCS upload",
                RetryMode.Idempotent,
                async token =>
                {
                    // After a failed attempt the service says how much of it arrived.
                    if (attempt++ > 0)
                    {
                        (long known, GcsObjectInfo? finished) = await QuerySessionAsync(session, total, token).ConfigureAwait(false);
                        persisted = finished is not null ? end : Within(known);
                    }

                    if (persisted == end)
                    {
                        return StatusRequest(session, total);
                    }

                    var request = new HttpRequestMessage(HttpMethod.Put, session) { Content = buffer.ToContent(persisted - start, end - persisted) };
                    request.Content.Headers.TryAddWithoutValidation(
                        "Content-Range", $"bytes {CloudHttp.Number(persisted)}-{CloudHttp.Number(end - 1)}/{(total is { } t ? CloudHttp.Number(t) : "*")}");
                    return request;
                },
                (response, _, token) => ReadSessionAsync(response, token),
                cancellationToken).ConfigureAwait(false);

            if (done is not null)
            {
                return final && done.Length == end ? done : throw new RemoteStorageException("GCS finished the upload at the wrong length.");
            }

            now = Within(now);
            if (!final && now == end)
            {
                return null;
            }

            stalled = now > persisted ? 0 : stalled + 1;
            if (stalled >= Settings.Retry.MaxAttempts)
            {
                throw new RemoteStorageException("GCS stopped taking the upload.");
            }

            persisted = now;
        }

        // Bytes before the buffer are gone, and there are none after it.
        long Within(long offset) =>
            offset >= start && offset <= end ? offset : throw new RemoteStorageException("GCS lost part of the upload.");
    }

    /// <summary>Cancels a session, for clean-up. Failures are not reported: an unfinished session holds nothing visible.</summary>
    internal async ValueTask TryCancelSessionAsync(Uri session)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await _http.SendAsync<bool>(
                "GCS cancel upload",
                RetryMode.Idempotent,
                _ => new(new HttpRequestMessage(HttpMethod.Delete, session) { Content = new ByteArrayContent([]) }),
                (response, _, _) =>
                {
                    response.Dispose();
                    return new(CloudReply.Ok(true));
                },
                deadline.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is FileTransferException or OperationCanceledException)
        {
            // The service expires it after a week.
        }
    }

    // Only tests create buckets; an application's buckets are made by whoever runs the project.
    internal async ValueTask CreateBucketAsync(string bucket, string project, CancellationToken cancellationToken = default)
    {
        byte[] body = CloudJson.Write(w =>
        {
            w.WriteStartObject();
            w.WriteString("name", RequireBucket(bucket));
            w.WriteEndObject();
        });
        await JsonAsync("create bucket", RetryMode.ThrottledOnly, HttpMethod.Post, $"{_root}/storage/v1/b?project={Uri.EscapeDataString(project)}", body, cancellationToken)
            .ConfigureAwait(false);
    }

    internal static string Generation(long value) => CloudHttp.Number(value);

    internal static string RequireBucket(string bucket)
    {
        ArgumentException.ThrowIfNullOrEmpty(bucket);
        return bucket.Length <= 222 && bucket is not ("." or "..") && bucket.All(static c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')
            ? bucket
            : throw new ArgumentException("The bucket name is not valid.", nameof(bucket));
    }

    private static string RequireName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (Encoding.UTF8.GetByteCount(name) > MaxNameBytes)
        {
            throw new OperationNotSupportedException("The object name is longer than GCS allows.");
        }

        foreach (string segment in name.Split('/'))
        {
            if (segment is "." or "..")
            {
                throw new PermissionDeniedException("An object name may not have . or .. segments.");
            }
        }

        return name;
    }

    private static string Encode(string name) => AwsSignatureV4.UriEncode(name, encodeSlash: true);

    // Sends the escapes exactly as written.
    private static Uri Exact(string url) => new(url, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });

    private string ObjectUrl(string bucket, string name) => $"{_root}/storage/v1/b/{RequireBucket(bucket)}/o/{Encode(RequireName(name))}";

    private static HttpRequestMessage StatusRequest(Uri session, long? total)
    {
        var request = new HttpRequestMessage(HttpMethod.Put, session) { Content = new ByteArrayContent([]) };
        request.Content.Headers.TryAddWithoutValidation("Content-Range", $"bytes */{(total is { } t ? CloudHttp.Number(t) : "*")}");
        return request;
    }

    private static async ValueTask<CloudReply<(long, GcsObjectInfo?)>> ReadSessionAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        using (response)
        {
            if (response.IsSuccessStatusCode)
            {
                GcsObjectInfo info = Info(await DocumentAsync(response, cancellationToken).ConfigureAwait(false));
                return CloudReply.Ok((info.Length, (GcsObjectInfo?)info));
            }

            // 308 Resume Incomplete: Range names the bytes held, and is absent when there are none.
            if ((int)response.StatusCode == 308)
            {
                long held = 0;
                if (response.Headers.TryGetValues("Range", out IEnumerable<string>? values))
                {
                    string range = values.First();
                    held = range.StartsWith("bytes=0-", StringComparison.Ordinal)
                        && long.TryParse(range.AsSpan(8), NumberStyles.None, CultureInfo.InvariantCulture, out long last) && last < long.MaxValue
                        ? last + 1
                        : throw Malformed();
                }

                return CloudReply.Ok((held, (GcsObjectInfo?)null));
            }

            return await GcsErrors.FromResponseAsync("upload", response, cancellationToken).ConfigureAwait(false);
        }
    }

    private static void WriteResource(Utf8JsonWriter writer, string? name, GcsPutOptions options, string? md5)
    {
        writer.WriteStartObject();
        if (name is not null)
        {
            writer.WriteString("name", name);
        }

        if (options.ContentType is { } type)
        {
            writer.WriteString("contentType", Printable(type));
        }

        if (md5 is not null)
        {
            writer.WriteString("md5Hash", md5);
        }

        if (options.Metadata is { Count: > 0 } metadata)
        {
            if (metadata.Sum(static m => Encoding.UTF8.GetByteCount(m.Key) + Encoding.UTF8.GetByteCount(m.Value)) > MaxMetadataBytes)
            {
                throw new LimitExceededException("The metadata is larger than GCS allows.");
            }

            writer.WriteStartObject("metadata");
            foreach ((string key, string value) in metadata)
            {
                writer.WriteString(key, value);
            }

            writer.WriteEndObject();
        }

        writer.WriteEndObject();
    }

    private static string Printable(string value) =>
        value.AsSpan().IndexOfAnyExceptInRange(' ', '~') < 0
            ? value
            : throw new OperationNotSupportedException("A media type has characters that cannot be sent in a header.");

    private static GcsObjectInfo Info(JsonElement item)
    {
        Dictionary<string, string> metadata = new(StringComparer.Ordinal);
        if (item.Child("metadata") is { ValueKind: JsonValueKind.Object } custom)
        {
            foreach (JsonProperty property in custom.EnumerateObject())
            {
                if (property.Value.ValueKind == JsonValueKind.String)
                {
                    metadata[property.Name] = property.Value.GetString()!;
                }
            }
        }

        return new GcsObjectInfo(
            item.Text("name") ?? throw Malformed(),
            item.Integer("size") ?? throw Malformed(),
            item.Integer("generation") ?? throw Malformed(),
            DateTimeOffset.TryParse(item.Text("updated"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset updated) ? updated : null,
            item.Text("contentType"),
            item.Text("md5Hash"),
            metadata);
    }

    private static async ValueTask<JsonElement> DocumentAsync(HttpResponseMessage response, CancellationToken cancellationToken) =>
        CloudJson.Parse(await CloudHttp.ReadBodyAsync(response.Content, MaxDocumentBytes, cancellationToken).ConfigureAwait(false)) ?? throw Malformed();

    private static RemoteStorageException Malformed() => new("The service sent a malformed response.");

    // A request with an optional JSON body and a JSON reply.
    private ValueTask<JsonElement> JsonAsync(
        string operation,
        RetryMode mode,
        HttpMethod method,
        string url,
        byte[]? body,
        CancellationToken cancellationToken) =>
        SendAsync<JsonElement>(
            operation,
            mode,
            () =>
            {
                var request = new HttpRequestMessage(method, Exact(url));
                if (body is not null)
                {
                    request.Content = new ByteArrayContent(body);
                    if (body.Length > 0)
                    {
                        request.Content.Headers.TryAddWithoutValidation("Content-Type", JsonType);
                    }
                }

                return request;
            },
            async (response, _, token) =>
            {
                using (response)
                {
                    return response.IsSuccessStatusCode
                        ? CloudReply.Ok(await DocumentAsync(response, token).ConfigureAwait(false))
                        : await GcsErrors.FromResponseAsync(operation, response, token).ConfigureAwait(false);
                }
            },
            cancellationToken);

    // Authorizes and sends. The reader takes over the response.
    private ValueTask<T> SendAsync<T>(
        string operation,
        RetryMode mode,
        Func<HttpRequestMessage> create,
        Func<HttpResponseMessage, bool, CancellationToken, ValueTask<CloudReply<T>>> read,
        CancellationToken cancellationToken)
    {
        GoogleAccessToken? used = null;
        return _http.SendAsync(
            "GCS " + operation,
            mode,
            async token =>
            {
                used = await _credentials.GetTokenAsync(token).ConfigureAwait(false);
                HttpRequestMessage request = create();
                if (used.Value.Length > 0)
                {
                    if (Endpoint.Scheme != Uri.UriSchemeHttps && !Endpoint.IsLoopback)
                    {
                        throw new RemoteStorageException("An access token is not sent over plain http.");
                    }

                    request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + used.Value);
                }

                return request;
            },
            async (response, mayHaveHappened, token) =>
            {
                HttpStatusCode status = response.StatusCode;
                CloudReply<T> reply = await read(response, mayHaveHappened, token).ConfigureAwait(false);
                if (status == HttpStatusCode.Unauthorized && used?.Expiration is not null)
                {
                    _credentials.Invalidate();
                }

                return reply;
            },
            cancellationToken);
    }

    private sealed class Appender(SegmentBuffer buffer) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => buffer.Length;

        public override long Position
        {
            get => buffer.Length;
            set => throw new NotSupportedException();
        }

        public override void Write(ReadOnlySpan<byte> data) => buffer.Append(data);

        public override void Write(byte[] data, int offset, int count) => buffer.Append(data.AsSpan(offset, count));

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            buffer.Append(data.Span);
            return default;
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] data, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
