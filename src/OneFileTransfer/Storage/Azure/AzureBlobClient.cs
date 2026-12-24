using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Xml;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// The Azure Blob Storage REST API, for block blobs. Names are sent exactly as given; a name with a <c>.</c> or <c>..</c>
/// segment is refused, because it could be resolved to another blob on the way. Failures are
/// <see cref="FileTransferException"/> types carrying the service's code in <see cref="FileTransferException.ErrorCode"/>: a
/// missing blob is <see cref="PathNotFoundException"/>, a failed condition <see cref="PathConflictException"/>, and everything
/// about the service, container or credentials <see cref="RemoteStorageException"/>. Safe for concurrent use.
/// </summary>
public sealed class AzureBlobClient
{
    internal const string ServiceVersion = "2021-12-02";
    internal const int MaxBlocks = 50_000;

    // A document costs some fifteen times its size once parsed. A listing is asked for in pages that fit; a block list comes
    // whole, and the longest, of 100 000 uncommitted blocks, needs more.
    private const int MaxDocumentBytes = 8 * 1024 * 1024;

    private const int MaxBlockListBytes = 16 * 1024 * 1024;

    private const int MaxPageSize = 1000;
    private const int MaxMetadataBytes = 8 * 1024;
    private const int MaxNameLength = 1024;

    // The account every local emulator ships with, published in the Azurite documentation. It protects nothing.
    private const string DevelopmentAccount = "devstoreaccount1";
    private const string DevelopmentKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

    private readonly CloudHttp _http;
    private readonly IAzureCredentialProvider _credentials;
    private readonly Uri _endpoint;

    /// <summary>Creates a client. Nothing is sent until an operation is called.</summary>
    /// <exception cref="ArgumentException">The settings or the connection string are not usable.</exception>
    public AzureBlobClient(AzureBlobClientSettings? settings = null)
    {
        Settings = settings ?? new AzureBlobClientSettings();
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.BlockSize, 64 * 1024, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Settings.BlockSize, 1024 * 1024 * 1024, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.UploadConcurrency, 1, nameof(settings));
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.CopyBlockSize, 64 * 1024, nameof(settings));

        string? Variable(string name) => Settings.EnvironmentVariables(name) is { Length: > 0 } value ? value : null;

        // The environment is read only when the settings name no account at all, so two identities are never mixed.
        bool configured = Settings.ConnectionString is not null || Settings.AccountName is not null
            || Settings.Endpoint is not null || Settings.Credentials is not null;
        string? connection = Settings.ConnectionString ?? (configured ? null : Variable("AZURE_STORAGE_CONNECTION_STRING"));
        Dictionary<string, string> parts = connection is null ? [] : ParseConnectionString(connection);

        AzureCredential? given = null;
        if (parts.TryGetValue("AccountKey", out string? accountKey))
        {
            given = AzureCredential.SharedKey(
                parts.GetValueOrDefault("AccountName") ?? throw new ArgumentException("The connection string has a key without an account.", nameof(settings)),
                accountKey);
        }
        else if (parts.TryGetValue("SharedAccessSignature", out string? sas))
        {
            given = AzureCredential.Sas(sas);
        }

        if (connection is not null && given is null && Settings.Credentials is null)
        {
            throw new ArgumentException("The connection string has no credential.", nameof(settings));
        }

        _credentials = Settings.Credentials
            ?? (given is not null
                ? AzureCredentialProviders.Static(given)
                : AzureCredentialProviders.Default(new AzureCredentialChainSettings
                {
                    EnvironmentVariables = Settings.EnvironmentVariables,
                    TimeProvider = Settings.TimeProvider,
                }));

        string? account = Settings.AccountName ?? parts.GetValueOrDefault("AccountName") ?? (configured ? null : Variable("AZURE_STORAGE_ACCOUNT"));
        Uri? endpoint = Settings.Endpoint;
        if (endpoint is null && parts.TryGetValue("BlobEndpoint", out string? blobEndpoint))
        {
            endpoint = Uri.TryCreate(blobEndpoint, UriKind.Absolute, out Uri? parsed)
                ? parsed
                : throw new ArgumentException("BlobEndpoint is not a URL.", nameof(settings));
        }

        if (endpoint is null)
        {
            if (account is null || !account.All(char.IsAsciiLetterOrDigit))
            {
                throw new ArgumentException("No storage account is configured.", nameof(settings));
            }

            string suffix = parts.GetValueOrDefault("EndpointSuffix") ?? "core.windows.net";
            string protocol = parts.GetValueOrDefault("DefaultEndpointsProtocol") ?? "https";
            endpoint = Uri.TryCreate($"{protocol}://{account}.blob.{suffix}", UriKind.Absolute, out Uri? made)
                ? made
                : throw new ArgumentException("The connection string does not give a service address.", nameof(settings));
        }

        _endpoint = endpoint;
        if (_endpoint.Scheme != Uri.UriSchemeHttps
            && !(_endpoint.Scheme == Uri.UriSchemeHttp && (_endpoint.IsLoopback || Settings.AllowInsecureHttp)))
        {
            throw new ArgumentException("The endpoint must be https. Set AllowInsecureHttp to use http across a network.", nameof(settings));
        }

        if (_endpoint.Query.Length > 0 || _endpoint.UserInfo.Length > 0)
        {
            throw new ArgumentException("The endpoint may not carry a query or credentials.", nameof(settings));
        }

        _http = new CloudHttp(CloudHttp.Trusting(Settings.TrustedRoots, Settings.HttpHandler), Settings.Retry, Settings.TimeProvider);
        ArgumentOutOfRangeException.ThrowIfLessThan(Settings.MaxBufferedUploadBytes, 1, nameof(settings));
        UploadBudget = new UploadBudget(Settings.MaxBufferedUploadBytes, Settings.Retry.AttemptTimeout, Settings.TimeProvider);
    }

    internal UploadBudget UploadBudget { get; }

    /// <summary>The settings.</summary>
    public AzureBlobClientSettings Settings { get; }

    /// <summary>The Blob service address in use.</summary>
    public Uri Endpoint => _endpoint;

    /// <summary>Stores a blob in one request (Put Blob), replacing any there. Returns its entity tag.</summary>
    public async ValueTask<string?> PutBlobAsync(
        string container,
        string name,
        ReadOnlyMemory<byte> content,
        AzureBlobPutOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        var buffer = new SegmentBuffer();
        buffer.Append(content.Span);
        return await PutAsync(container, name, buffer, options ?? new AzureBlobPutOptions(), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Opens a blob, or part of it, for reading. Dispose the stream.</summary>
    /// <returns>The bytes of the range that exist, possibly none.</returns>
    /// <exception cref="PathNotFoundException">There is no such blob.</exception>
    public async ValueTask<Stream> GetBlobAsync(string container, string name, ByteRange range = default, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(range.Offset, nameof(range));
        ArgumentOutOfRangeException.ThrowIfNegative(range.Length ?? 0, nameof(range));
        if (range.Length == 0)
        {
            _ = await GetPropertiesAsync(container, name, cancellationToken).ConfigureAwait(false) ?? throw new PathNotFoundException();
            return new MemoryStream([], writable: false);
        }

        List<(string, string)> headers = [];
        if (range.Offset > 0 || range.Length is not null)
        {
            string last = range.Length is { } length && length <= long.MaxValue - range.Offset ? CloudHttp.Number(range.Offset + length - 1) : "";
            headers.Add(("x-ms-range", $"bytes={CloudHttp.Number(range.Offset)}-{last}"));
        }

        return await SendAsync<Stream>(
            "Get Blob",
            HttpMethod.Get,
            container,
            RequireName(name),
            [],
            headers,
            null,
            RetryMode.Idempotent,
            async (response, _, token) =>
            {
                if (response.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
                {
                    response.Dispose();
                    return new(new MemoryStream([], writable: false));
                }

                if (!response.IsSuccessStatusCode)
                {
                    return await AzureBlobErrors.FromResponseAsync("Get Blob", response, token).ConfigureAwait(false);
                }

                if (range.Offset > 0 && response.StatusCode != HttpStatusCode.PartialContent)
                {
                    return new CloudFailure(new RemoteStorageException("Azure Blob Get Blob failed: the service ignored the range."), Transient: false);
                }

                Stream body = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
                return new(new CloudDownloadStream("Azure Blob", response, body, Settings.Retry.AttemptTimeout, range.Length));
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// What is known about a blob, or null if there is none or only uncommitted blocks. A missing container also gives null.
    /// </summary>
    public async ValueTask<AzureBlobInfo?> GetPropertiesAsync(string container, string name, CancellationToken cancellationToken = default) =>
        await SendAsync<AzureBlobInfo?>(
            "Get Blob Properties",
            HttpMethod.Head,
            container,
            RequireName(name),
            [],
            [],
            null,
            RetryMode.Idempotent,
            async (response, _, token) =>
            {
                using (response)
                {
                    if (response.StatusCode == HttpStatusCode.NotFound)
                    {
                        return new((AzureBlobInfo?)null);
                    }

                    if (!response.IsSuccessStatusCode)
                    {
                        return await AzureBlobErrors.FromResponseAsync("Get Blob Properties", response, token).ConfigureAwait(false);
                    }

                    Dictionary<string, string> metadata = new(StringComparer.OrdinalIgnoreCase);
                    foreach ((string header, IEnumerable<string> values) in response.Headers)
                    {
                        if (header.StartsWith("x-ms-meta-", StringComparison.OrdinalIgnoreCase))
                        {
                            metadata[header["x-ms-meta-".Length..]] = string.Join(',', values);
                        }
                    }

                    return new(new AzureBlobInfo(
                        response.Content.Headers.ContentLength ?? 0,
                        ETagOf(response),
                        response.Content.Headers.LastModified,
                        response.Content.Headers.ContentType?.ToString(),
                        response.Content.Headers.ContentMD5 is { } md5 ? Convert.ToBase64String(md5) : null,
                        metadata));
                }
            },
            cancellationToken).ConfigureAwait(false);

    /// <summary>Deletes a blob and its snapshots. A missing blob is not an error.</summary>
    public async ValueTask DeleteBlobAsync(string container, string name, CancellationToken cancellationToken = default) =>
        await SendAsync<bool>(
            "Delete Blob",
            HttpMethod.Delete,
            container,
            RequireName(name),
            [],
            [("x-ms-delete-snapshots", "include")],
            null,
            RetryMode.Idempotent,
            async (response, _, token) =>
            {
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return new(true);
                    }

                    CloudFailure failure = await AzureBlobErrors.FromResponseAsync("Delete Blob", response, token).ConfigureAwait(false);
                    return failure.Error.ErrorCode == "BlobNotFound" ? CloudReply.Ok(true) : failure;
                }
            },
            cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Stages a block (Put Block). It becomes part of the blob only when a block list naming it is committed; the service drops
    /// blocks not committed within a week, and also when another write to the name commits.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="name">The blob.</param>
    /// <param name="blockId">Base64 of at most 64 bytes; all ids of one blob have the same length.</param>
    /// <param name="content">The block.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    public async ValueTask PutBlockAsync(string container, string name, string blockId, ReadOnlyMemory<byte> content, CancellationToken cancellationToken = default)
    {
        var buffer = new SegmentBuffer();
        buffer.Append(content.Span);
        await PutBlockAsync(container, name, blockId, buffer, cancellationToken).ConfigureAwait(false);
        buffer.Release();
    }

    /// <summary>The ids and sizes of the uncommitted blocks of a blob, or of its committed blocks.</summary>
    public async ValueTask<IReadOnlyList<(string Id, long Length)>> GetBlockListAsync(
        string container,
        string name,
        bool committed,
        CancellationToken cancellationToken = default)
    {
        List<KeyValuePair<string, string>> query = [new("comp", "blocklist"), new("blocklisttype", committed ? "committed" : "uncommitted")];
        XmlElement? root = await DocumentAsync("Get Block List", container, RequireName(name), query, missingIsNull: true, cancellationToken, MaxBlockListBytes).ConfigureAwait(false);
        if (root is null)
        {
            return [];
        }

        XmlElement? list = root[committed ? "CommittedBlocks" : "UncommittedBlocks"];
        return list is null ? [] : [.. Children(list, "Block").Select(b => (Required(b, "Name"), Number(b, "Size")))];
    }

    /// <summary>Makes the blob from the listed blocks (Put Block List) and returns its entity tag.</summary>
    /// <exception cref="PathConflictException">
    /// The blob exists and <see cref="AzureBlobPutOptions.IfNoneExists"/> was asked for, or a block is gone.
    /// </exception>
    public async ValueTask<string?> PutBlockListAsync(
        string container,
        string name,
        IReadOnlyList<string> blockIds,
        AzureBlobPutOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(blockIds);
        options ??= new AzureBlobPutOptions();
        var xml = new StringBuilder("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>");
        foreach (string id in blockIds)
        {
            xml.Append("<Latest>").Append(System.Security.SecurityElement.Escape(id)).Append("</Latest>");
        }

        var body = new SegmentBuffer();
        body.Append(Encoding.UTF8.GetBytes(xml.Append("</BlockList>").ToString()));
        List<(string, string)> headers = [("Content-Type", "application/xml")];
        AddBlobHeaders(headers, options);
        return await SendAsync<string?>(
            "Put Block List",
            HttpMethod.Put,
            container,
            RequireName(name),
            [new("comp", "blocklist")],
            headers,
            body,
            RetryMode.Idempotent,
            async (response, mayHaveHappened, token) =>
            {
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return new(ETagOf(response));
                    }

                    CloudFailure failure = await AzureBlobErrors.FromResponseAsync("Put Block List", response, token).ConfigureAwait(false);

                    // An earlier attempt may have succeeded and its reply been lost. Block ids are unique to an upload.
                    if (mayHaveHappened && failure.Error is PathConflictException && blockIds.Count > 0
                        && (await GetBlockListAsync(container, name, committed: true, token).ConfigureAwait(false)).Select(b => b.Id).SequenceEqual(blockIds))
                    {
                        return new((await GetPropertiesAsync(container, name, token).ConfigureAwait(false))?.ETag);
                    }

                    return failure;
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Copies a blob within the account, synchronously: <c>Copy Blob From URL</c>, or block by block when the source is larger
    /// than <see cref="AzureBlobClientSettings.MaxSingleCopyBytes"/>, keeping media type and metadata. With a shared key the
    /// service reads the source through a signature that lasts an hour.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no source blob.</exception>
    /// <exception cref="PathConflictException">The destination exists and <paramref name="ifNoneExists"/> was asked for.</exception>
    public async ValueTask CopyBlobAsync(
        string sourceContainer,
        string sourceName,
        string container,
        string name,
        bool ifNoneExists = false,
        CancellationToken cancellationToken = default)
    {
        AzureBlobInfo source = await GetPropertiesAsync(sourceContainer, sourceName, cancellationToken).ConfigureAwait(false)
            ?? throw new PathNotFoundException();

        // Read for every attempt, so that the signature is fresh. Every request names the version that was looked at.
        async ValueTask<List<(string, string)>> SourceHeadersAsync(CancellationToken token)
        {
            AzureCredential credential = await _credentials.GetCredentialAsync(token).ConfigureAwait(false);
            string url = Url(sourceContainer, RequireName(sourceName));
            List<(string, string)> headers = [];
            if (credential.Key is not null)
            {
                url += "?" + AzureSignature.SasQuery(
                    credential, ServiceVersion, sourceContainer, sourceName, "r",
                    Settings.TimeProvider.GetUtcNow().AddHours(1), _endpoint.Scheme == Uri.UriSchemeHttps);
            }
            else if (credential.SasToken is { } sas)
            {
                url += "?" + sas;
            }
            else
            {
                headers.Add(("x-ms-copy-source-authorization", "Bearer " + credential.BearerToken));
            }

            headers.Add(("x-ms-copy-source", url));
            if (source.ETag is { } tag)
            {
                headers.Add(("x-ms-source-if-match", $"\"{tag}\""));
            }

            return headers;
        }

        if (source.Length <= Settings.MaxSingleCopyBytes)
        {
            List<(string, string)> headers = await SourceHeadersAsync(cancellationToken).ConfigureAwait(false);
            headers.Add(("x-ms-requires-sync", "true"));
            if (ifNoneExists)
            {
                headers.Add(("If-None-Match", "*"));
            }

            await CopyRequestAsync(
                "Copy Blob From URL", container, name, [], headers, ifNoneExists ? RetryMode.ThrottledOnly : RetryMode.Idempotent, cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        long blockSize = Math.Max(Settings.CopyBlockSize, (source.Length + MaxBlocks - 1) / MaxBlocks);
        byte[] upload = RandomNumberGenerator.GetBytes(16);
        List<string> ids = [];
        for (long offset = 0; offset < source.Length; offset += blockSize)
        {
            long length = Math.Min(blockSize, source.Length - offset);
            string id = BlockId(upload, ids.Count + 1, []);
            List<(string, string)> headers = await SourceHeadersAsync(cancellationToken).ConfigureAwait(false);
            headers.Add(("x-ms-source-range", $"bytes={CloudHttp.Number(offset)}-{CloudHttp.Number(offset + length - 1)}"));
            await CopyRequestAsync(
                "Put Block From URL", container, name, [new("comp", "block"), new("blockid", id)], headers, RetryMode.Idempotent, cancellationToken)
                .ConfigureAwait(false);
            ids.Add(id);
        }

        var options = new AzureBlobPutOptions { ContentType = source.ContentType, Metadata = source.Metadata, IfNoneExists = ifNoneExists };
        await PutBlockListAsync(container, name, ids, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>One page of a listing (List Blobs), blobs and common prefixes together in UTF-8 byte order.</summary>
    /// <param name="container">The container.</param>
    /// <param name="prefix">Only names starting with this.</param>
    /// <param name="delimiter">Groups names sharing a part up to the next delimiter into one prefix.</param>
    /// <param name="marker">From the previous page.</param>
    /// <param name="maxResults">From 1; a page holds at most 1000.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    public async ValueTask<ObjectPage> ListBlobsAsync(
        string container,
        string prefix = "",
        string? delimiter = null,
        string? marker = null,
        int maxResults = 1000,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(prefix);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxResults, 1);
        List<KeyValuePair<string, string>> query =
        [
            new("restype", "container"),
            new("comp", "list"),
            new("maxresults", CloudHttp.Number(Math.Min(maxResults, MaxPageSize))),
        ];
        if (prefix.Length > 0)
        {
            query.Add(new("prefix", prefix));
        }

        if (delimiter is not null)
        {
            query.Add(new("delimiter", delimiter));
        }

        if (marker is not null)
        {
            query.Add(new("marker", marker));
        }

        XmlElement root = (await DocumentAsync("List Blobs", container, null, query, missingIsNull: false, cancellationToken).ConfigureAwait(false))!;
        XmlElement blobs = root["Blobs"] ?? throw Malformed();
        List<ObjectItem> items = [];
        foreach (XmlElement blob in Children(blobs, "Blob"))
        {
            XmlElement properties = blob["Properties"] ?? throw Malformed();
            items.Add(new ObjectItem(
                NameOf(blob),
                false,
                Number(properties, "Content-Length"),
                DateTimeOffset.TryParse(properties["Last-Modified"]?.InnerText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset time) ? time : null,
                properties["Etag"]?.InnerText.Trim('"')));
        }

        foreach (XmlElement blobPrefix in Children(blobs, "BlobPrefix"))
        {
            items.Add(new ObjectItem(NameOf(blobPrefix), IsPrefix: true));
        }

        items.Sort(static (a, b) => AzureBlobFileStore.Utf8Order.Compare(a.Key, b.Key));
        string? next = root["NextMarker"]?.InnerText;
        return new ObjectPage(items, string.IsNullOrEmpty(next) ? null : next);
    }

    /// <summary>
    /// A URL with a service shared access signature that lets whoever holds it use one blob, or a whole container when
    /// <paramref name="name"/> is null, until it expires. It is a credential: do not log it. It needs a shared key, and only
    /// changing that key revokes it.
    /// </summary>
    /// <param name="container">The container.</param>
    /// <param name="name">The blob, or null for the container.</param>
    /// <param name="permissions">Letters in the documented order, such as <c>r</c> (read), <c>cw</c> (create and write), <c>d</c> or <c>rl</c>.</param>
    /// <param name="expires">How long from now.</param>
    /// <param name="cancellationToken">Cancels fetching the credential.</param>
    /// <exception cref="OperationNotSupportedException">The credential is not a shared key.</exception>
    public async ValueTask<Uri> CreateSasUriAsync(
        string container,
        string? name,
        string permissions,
        TimeSpan expires,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(permissions);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(expires, TimeSpan.Zero);
        AzureCredential credential = await _credentials.GetCredentialAsync(cancellationToken).ConfigureAwait(false);
        if (credential.Key is null)
        {
            throw new OperationNotSupportedException("A service shared access signature needs a shared key credential.");
        }

        string url = Url(RequireContainer(container), name is null ? null : RequireName(name));
        string query = AzureSignature.SasQuery(
            credential, ServiceVersion, container, name, permissions, Settings.TimeProvider.GetUtcNow() + expires, _endpoint.Scheme == Uri.UriSchemeHttps);
        return Exact($"{url}?{query}");
    }

    // Only tests create containers; an application's containers are made by whoever runs the account.
    internal async ValueTask CreateContainerAsync(string container, CancellationToken cancellationToken = default) =>
        await SendAsync<bool>(
            "Create Container",
            HttpMethod.Put,
            container,
            null,
            [new("restype", "container")],
            [],
            null,
            RetryMode.ThrottledOnly,
            async (response, _, token) =>
            {
                using (response)
                {
                    return response.IsSuccessStatusCode
                        ? CloudReply.Ok(true)
                        : await AzureBlobErrors.FromResponseAsync("Create Container", response, token).ConfigureAwait(false);
                }
            },
            cancellationToken).ConfigureAwait(false);

    // 16 bytes of the upload, the block number and 16 bytes of content hash (zero when unused): one length for every block of
    // every upload, which the service requires of one blob.
    internal static string BlockId(ReadOnlySpan<byte> upload, int number, ReadOnlySpan<byte> contentHash)
    {
        byte[] id = new byte[36];
        upload.CopyTo(id);
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(id.AsSpan(16), number);
        contentHash.CopyTo(id.AsSpan(20));
        return Convert.ToBase64String(id);
    }

    internal async ValueTask<string?> PutAsync(string container, string name, SegmentBuffer content, AzureBlobPutOptions options, CancellationToken cancellationToken)
    {
        // Sent so that the service checks the body on arrival and keeps the value with the blob. It protects nothing here.
#pragma warning disable CA5351
        string md5 = Convert.ToBase64String(Convert.FromHexString(content.Hash(HashAlgorithmName.MD5)));
#pragma warning restore CA5351
        List<(string, string)> headers = [("x-ms-blob-type", "BlockBlob"), ("Content-MD5", md5)];
        AddBlobHeaders(headers, options);
        return await SendAsync<string?>(
            "Put Blob",
            HttpMethod.Put,
            container,
            RequireName(name),
            [],
            headers,
            content,
            RetryMode.Idempotent,
            async (response, mayHaveHappened, token) =>
            {
                using (response)
                {
                    if (response.IsSuccessStatusCode)
                    {
                        return new(ETagOf(response));
                    }

                    CloudFailure failure = await AzureBlobErrors.FromResponseAsync("Put Blob", response, token).ConfigureAwait(false);
                    if (mayHaveHappened && failure.Error is PathConflictException
                        && await GetPropertiesAsync(container, name, token).ConfigureAwait(false) is { } now
                        && now.ContentMd5 == md5)
                    {
                        return new(now.ETag);
                    }

                    return failure;
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    internal async ValueTask PutBlockAsync(string container, string name, string blockId, SegmentBuffer content, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(blockId);
#pragma warning disable CA5351
        string md5 = Convert.ToBase64String(Convert.FromHexString(content.Hash(HashAlgorithmName.MD5)));
#pragma warning restore CA5351
        await SendAsync<bool>(
            "Put Block",
            HttpMethod.Put,
            container,
            RequireName(name),
            [new("comp", "block"), new("blockid", blockId)],
            [("Content-MD5", md5)],
            content,
            RetryMode.Idempotent,
            async (response, _, token) =>
            {
                using (response)
                {
                    return response.IsSuccessStatusCode
                        ? CloudReply.Ok(true)
                        : await AzureBlobErrors.FromResponseAsync("Put Block", response, token).ConfigureAwait(false);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    internal static string RequireContainer(string container)
    {
        ArgumentException.ThrowIfNullOrEmpty(container);

        // Azure's own rule, plus $root, $web and $logs; enough to stay one path segment.
        return container.Length <= 63 && container.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '$')
            ? container
            : throw new ArgumentException("The container name is not valid.", nameof(container));
    }

    private static string RequireName(string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (name.Length > MaxNameLength)
        {
            throw new OperationNotSupportedException("The blob name is longer than Azure allows.");
        }

        foreach (string segment in name.Split('/'))
        {
            if (segment is "." or "..")
            {
                throw new PermissionDeniedException("A blob name may not have . or .. segments.");
            }
        }

        return name;
    }

    private static Dictionary<string, string> ParseConnectionString(string connection)
    {
        Dictionary<string, string> parts = new(StringComparer.OrdinalIgnoreCase);
        foreach (string pair in connection.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int equals = pair.IndexOf('=', StringComparison.Ordinal);
            if (equals <= 0 || !parts.TryAdd(pair[..equals], pair[(equals + 1)..]))
            {
                // Nothing of the string goes into the message: it holds the key.
                throw new ArgumentException("The connection string is malformed.", nameof(connection));
            }
        }

        if (parts.TryGetValue("UseDevelopmentStorage", out string? development) && development.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            parts["AccountName"] = DevelopmentAccount;
            parts["AccountKey"] = DevelopmentKey;
            parts["BlobEndpoint"] = "http://127.0.0.1:10000/" + DevelopmentAccount;
        }

        return parts;
    }

    private static void AddBlobHeaders(List<(string, string)> headers, AzureBlobPutOptions options)
    {
        if (options.ContentType is { } type)
        {
            headers.Add(("x-ms-blob-content-type", Printable(type)));
        }

        int size = 0;
        foreach ((string name, string value) in options.Metadata ?? (IReadOnlyDictionary<string, string>)new Dictionary<string, string>())
        {
            if (name.Length == 0 || char.IsAsciiDigit(name[0]) || !name.All(static c => char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                throw new OperationNotSupportedException("A metadata name is not an identifier, as Azure requires.");
            }

            size += name.Length + value.Length;
            if (size > MaxMetadataBytes)
            {
                throw new LimitExceededException("The metadata is larger than Azure allows.");
            }

            headers.Add(("x-ms-meta-" + name, Printable(value)));
        }

        if (options.IfNoneExists)
        {
            headers.Add(("If-None-Match", "*"));
        }
    }

    private static string Printable(string value) =>
        value.AsSpan().IndexOfAnyExceptInRange(' ', '~') < 0
            ? value
            : throw new OperationNotSupportedException("A media type or metadata value has characters that cannot be sent in a header.");

    private static string? ETagOf(HttpResponseMessage response) =>
        response.Headers.TryGetValues("ETag", out IEnumerable<string>? values) ? values.First().Trim('"') : null;

    private static IEnumerable<XmlElement> Children(XmlElement parent, string name) =>
        parent.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == name);

    private static string Required(XmlElement parent, string name) =>
        parent[name]?.InnerText is { Length: > 0 } text ? text : throw Malformed();

    private static long Number(XmlElement parent, string name) =>
        long.TryParse(parent[name]?.InnerText, NumberStyles.None, CultureInfo.InvariantCulture, out long value) ? value : throw Malformed();

    // Names with characters XML cannot hold come percent-encoded and marked.
    private static string NameOf(XmlElement parent)
    {
        XmlElement element = parent["Name"] ?? throw Malformed();
        return element.GetAttribute("Encoded") == "true" ? Uri.UnescapeDataString(element.InnerText) : element.InnerText;
    }

    private static RemoteStorageException Malformed() => new("The service sent a malformed response.");

    // Sends exactly the bytes that were signed, without .NET rewriting escapes or dot segments.
    private static Uri Exact(string url) => new(url, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });

    private string PathOf(string container, string? name)
    {
        string root = Uri.UnescapeDataString(_endpoint.AbsolutePath).TrimEnd('/');
        string path = $"{root}/{RequireContainer(container)}" + (name is null ? "" : "/" + name);
        return AwsSignatureV4.UriEncode(path, encodeSlash: false);
    }

    private string Url(string container, string? name) => $"{_endpoint.Scheme}://{_endpoint.Authority}{PathOf(container, name)}";

    private async ValueTask CopyRequestAsync(
        string operation,
        string container,
        string name,
        List<KeyValuePair<string, string>> query,
        List<(string, string)> headers,
        RetryMode mode,
        CancellationToken cancellationToken) =>
        await SendAsync<bool>(
            operation,
            HttpMethod.Put,
            container,
            RequireName(name),
            query,
            headers,
            null,
            mode,
            async (response, _, token) =>
            {
                using (response)
                {
                    if (!response.IsSuccessStatusCode)
                    {
                        return await AzureBlobErrors.FromResponseAsync(operation, response, token).ConfigureAwait(false);
                    }

                    // A synchronous copy says success; anything else would leave the destination unfinished.
                    return response.Headers.TryGetValues("x-ms-copy-status", out IEnumerable<string>? status) && status.First() != "success"
                        ? new CloudFailure(new RemoteStorageException($"Azure Blob {operation} did not finish."), Transient: false)
                        : CloudReply.Ok(true);
                }
            },
            cancellationToken).ConfigureAwait(false);

    private async ValueTask<XmlElement?> DocumentAsync(
        string operation,
        string container,
        string? name,
        List<KeyValuePair<string, string>> query,
        bool missingIsNull,
        CancellationToken cancellationToken,
        int maxBytes = MaxDocumentBytes) =>
        await SendAsync<XmlElement?>(
            operation,
            HttpMethod.Get,
            container,
            name,
            query,
            [],
            null,
            RetryMode.Idempotent,
            async (response, _, token) =>
            {
                using (response)
                {
                    if (!response.IsSuccessStatusCode)
                    {
                        CloudFailure failure = await AzureBlobErrors.FromResponseAsync(operation, response, token).ConfigureAwait(false);
                        return missingIsNull && failure.Error.ErrorCode == "BlobNotFound" ? CloudReply.Ok<XmlElement?>(null) : failure;
                    }

                    byte[] body = await CloudHttp.ReadBodyAsync(response.Content, maxBytes, token).ConfigureAwait(false);

                    // The document may start with a byte order mark.
                    return CloudReply.Ok<XmlElement?>(CloudHttp.ParseXml(body));
                }
            },
            cancellationToken).ConfigureAwait(false);

    // Signs and sends. The reader takes over the response.
    private ValueTask<T> SendAsync<T>(
        string operation,
        HttpMethod method,
        string container,
        string? name,
        List<KeyValuePair<string, string>> query,
        List<(string Name, string Value)> headers,
        SegmentBuffer? body,
        RetryMode mode,
        Func<HttpResponseMessage, bool, CancellationToken, ValueTask<CloudReply<T>>> read,
        CancellationToken cancellationToken)
    {
        string path = PathOf(container, name);
        AzureCredential? used = null;
        return _http.SendAsync(
            "Azure Blob " + operation,
            mode,
            async token =>
            {
                used = await _credentials.GetCredentialAsync(token).ConfigureAwait(false);
                List<(string Name, string Value)> sent =
                [
                    .. headers,
                    ("x-ms-date", Settings.TimeProvider.GetUtcNow().UtcDateTime.ToString("R", CultureInfo.InvariantCulture)),
                    ("x-ms-version", ServiceVersion),
                ];
                string target = string.Join('&', query.Select(static p => $"{p.Key}={Uri.EscapeDataString(p.Value)}"));
                if (used.SasToken is { } sas)
                {
                    target = target.Length == 0 ? sas : $"{target}&{sas}";
                }

                string url = $"{_endpoint.Scheme}://{_endpoint.Authority}{path}";
                var request = new HttpRequestMessage(method, Exact(target.Length == 0 ? url : $"{url}?{target}"))
                {
                    Content = body?.ToContent() ?? (method == HttpMethod.Put ? new ByteArrayContent([]) : null),
                };
                foreach ((string header, string value) in sent)
                {
                    if (!request.Headers.TryAddWithoutValidation(header, value))
                    {
                        request.Content?.Headers.TryAddWithoutValidation(header, value);
                    }
                }

                if (used.Key is { } key)
                {
                    long length = body?.Length ?? 0;
                    string stringToSign = AzureSignature.StringToSign(
                        method.Method, used.AccountName!, path, query, [.. sent, ("Content-Length", CloudHttp.Number(length))]);
                    request.Headers.TryAddWithoutValidation("Authorization", $"SharedKey {used.AccountName}:{AzureSignature.Sign(key, stringToSign)}");
                }
                else if (used.BearerToken is { } bearer)
                {
                    if (_endpoint.Scheme != Uri.UriSchemeHttps && !_endpoint.IsLoopback)
                    {
                        throw new RemoteStorageException("An access token is not sent over plain http.");
                    }

                    request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + bearer);
                }

                return request;
            },
            async (response, mayHaveHappened, token) =>
            {
                HttpStatusCode status = response.StatusCode;
                CloudReply<T> reply = await read(response, mayHaveHappened, token).ConfigureAwait(false);
                if (reply.Failure is not null && used?.Expiration is not null && status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                {
                    _credentials.Invalidate();
                }

                return reply;
            },
            cancellationToken);
    }
}
