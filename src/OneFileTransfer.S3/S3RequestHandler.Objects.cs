using System.Linq;
using System.Buffers;
using System.Globalization;
using System.Text;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

public sealed partial class S3RequestHandler
{
    private const string MetadataPrefix = "x-amz-meta-";
    private const int MaxMetadataBytes = 2 * 1024;
    private const int MaxModificationTimeLength = 32;
    private const int DownloadBufferBytes = 128 * 1024;
    private const string EmptyMd5 = "d41d8cd98f00b204e9800998ecf8427e";

    private static async Task RequireBucketAsync(S3Request request)
    {
        if (!await request.Session.DirectoryExistsAsync(request.BucketPath(), request.Aborted).ConfigureAwait(false))
        {
            throw S3Error.NoSuchBucket();
        }
    }

    // NoSuchBucket or NoSuchKey for something that was not found.
    private static async Task<TransferProtocolException> NotFoundAsync(S3Request request)
    {
        await RequireBucketAsync(request).ConfigureAwait(false);
        return S3Error.NoSuchKey();
    }

    private static async Task<FileEntry> RequireObjectAsync(S3Request request)
    {
        VirtualPath path = request.ObjectPath();
        FileEntry? entry = await request.Session.StatAsync(path, request.Aborted).ConfigureAwait(false);

        // A key ending in a slash names a directory and nothing else does.
        return entry is not null && entry.IsDirectory == request.Key.EndsWith('/')
            ? entry
            : throw await NotFoundAsync(request).ConfigureAwait(false);
    }

    private async Task GetObjectAsync(S3Request request)
    {
        HttpExchange exchange = request.Exchange;
        bool head = exchange.Method == "HEAD";
        if (request.Query.Has("partNumber"))
        {
            throw S3Error.NotImplemented("Reading a single part is not supported.");
        }

        VirtualPath path = request.ObjectPath();
        if (head || request.Key.EndsWith('/'))
        {
            FileEntry found = await RequireObjectAsync(request).ConfigureAwait(false);
            if (found.IsDirectory)
            {
                WriteObjectHeaders(request, found, EmptyMd5);
                exchange.ResponseContentLength = 0;
            }
            else
            {
                _ = Prepare(request, found);
            }

            return;
        }

        FileDownload download;
        try
        {
            download = await request.Session.OpenDownloadAsync(path, request.Aborted).ConfigureAwait(false);
        }
        catch (PathNotFoundException)
        {
            throw await NotFoundAsync(request).ConfigureAwait(false);
        }

        await using (download.ConfigureAwait(false))
        {
            if (Prepare(request, download.Entry) is not { } range)
            {
                return;
            }

            if (range.Length > 0)
            {
                Stream content = await download.OpenReadAsync(range, request.Aborted).ConfigureAwait(false);
                await using (content.ConfigureAwait(false))
                {
                    await SendAsync(exchange, content, range.Length!.Value).ConfigureAwait(false);
                }
            }

            await download.CompleteAsync().ConfigureAwait(false);
        }
    }

    // Sets the status and header fields of a GET or HEAD. Returns the bytes to send, or null when the answer has no body.
    private ByteRange? Prepare(S3Request request, FileEntry entry)
    {
        HttpExchange exchange = request.Exchange;
        HttpFields headers = exchange.RequestHeaders;
        string tag = _tags.Of(request.Session.User, entry);
        var entityTag = new HttpEntityTag(tag);
        PreconditionResult precondition = HttpPreconditions.Evaluate(exchange.Method, headers, true, entityTag, entry.LastModified);
        if (precondition == PreconditionResult.PreconditionFailed)
        {
            throw S3Error.PreconditionFailed();
        }

        if (precondition == PreconditionResult.NotModified)
        {
            exchange.StatusCode = 304;
            exchange.ResponseHeaders["ETag"] = entityTag.ToString();
            return null;
        }

        string? rangeHeader = HttpPreconditions.IfRangeAllows(headers, entityTag, entry.LastModified) ? headers["Range"] : null;
        RangeOutcome outcome = HttpRange.Evaluate(rangeHeader, entry.Length, out HttpRange range);
        if (outcome == RangeOutcome.Unsatisfiable)
        {
            exchange.ResponseHeaders["Content-Range"] = string.Create(CultureInfo.InvariantCulture, $"bytes */{entry.Length}");
            throw S3Error.Of("InvalidRange", 416, "The requested range is not satisfiable.");
        }

        WriteObjectHeaders(request, entry, tag);
        ByteRange send = new(0, entry.Length);
        if (outcome == RangeOutcome.Partial)
        {
            exchange.StatusCode = 206;
            exchange.ResponseHeaders["Content-Range"] = range.ToContentRange(entry.Length);
            send = new ByteRange(range.Offset, range.Length);
        }

        exchange.ResponseContentLength = send.Length;
        return exchange.Method == "HEAD" ? null : send;
    }

    private void WriteObjectHeaders(S3Request request, FileEntry entry, string tag)
    {
        HttpFields headers = request.Exchange.ResponseHeaders;
        headers["ETag"] = new HttpEntityTag(tag).ToString();
        headers["Last-Modified"] = HttpDate.Format(entry.LastModified ?? DateTimeOffset.UnixEpoch);
        headers["Accept-Ranges"] = "bytes";
        TrySet(headers, "Content-Type", entry.ContentType ?? "binary/octet-stream");
        foreach ((string name, string value) in entry.Metadata ?? new Dictionary<string, string>())
        {
#pragma warning disable CA1308 // S3 returns metadata names in lower case.
            TrySet(headers, MetadataPrefix + name.ToLowerInvariant(), value);
#pragma warning restore CA1308
        }

        if (entry.Metadata is null && _tags.Known(request.Session.User, entry).ModificationTime is { } modified)
        {
            TrySet(headers, MetadataPrefix + "mtime", modified);
        }

        // Stored content must not run as this server's own in a browser. No response- parameter sets these two fields.
        if (_settings.SandboxObjects)
        {
            headers["Content-Security-Policy"] = "sandbox";
            headers["X-Content-Type-Options"] = "nosniff";
        }

        // RFC 9110 field names; a signed request may ask for other values, as presigned download links do.
        foreach ((string name, string value) in request.Query.All)
        {
            if (name.StartsWith("response-", StringComparison.Ordinal))
            {
                string field = string.Join('-', name["response-".Length..].Split('-').Select(static w => w.Length == 0 ? w : char.ToUpperInvariant(w[0]) + w[1..]));
                TrySet(headers, field, value);
            }
        }
    }

    // Stored properties may come from elsewhere and hold what a header cannot.
    private static void TrySet(HttpFields headers, string name, string value)
    {
        try
        {
            headers[name] = value;
        }
        catch (ArgumentException)
        {
            // Left out.
        }
    }

    private static async Task SendAsync(HttpExchange exchange, Stream content, long length)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DownloadBufferBytes);
        try
        {
            while (length > 0)
            {
                int read = await content.ReadAsync(buffer.AsMemory(0, (int)Math.Min(buffer.Length, length)), exchange.Aborted).ConfigureAwait(false);
                if (read == 0)
                {
                    // The file shrank; the server cuts the connection, so the client cannot take this for the whole object.
                    throw new RemoteStorageException("The file changed while it was being read.");
                }

                await exchange.ResponseBody.WriteAsync(buffer.AsMemory(0, read), exchange.Aborted).ConfigureAwait(false);
                length -= read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    // The content type and user metadata a request gives a new object.
    private static (string? ContentType, Dictionary<string, string>? Metadata) ReadProperties(S3Request request)
    {
        HttpFields headers = request.Exchange.RequestHeaders;
        Dictionary<string, string>? metadata = null;
        int size = 0;
        foreach ((string name, _) in headers)
        {
            if (!name.StartsWith(MetadataPrefix, StringComparison.OrdinalIgnoreCase) || name.Length == MetadataPrefix.Length)
            {
                continue;
            }

            string key = name[MetadataPrefix.Length..].ToLowerInvariantAscii();
            string value = headers[name]!;
            metadata ??= new(StringComparer.Ordinal);
            if (metadata.TryAdd(key, value))
            {
                size += key.Length + value.Length;
                if (size > MaxMetadataBytes)
                {
                    throw S3Error.Of("MetadataTooLarge", 400, "Your metadata headers exceed the maximum allowed metadata size.");
                }
            }
        }

        // Azure Blob takes only identifiers as metadata names, so the others cannot be kept there.
        if (metadata is not null && request.Session.User.Store is AzureBlobFileStore)
        {
            foreach (string key in metadata.Keys.Where(static k => !IsIdentifier(k)).ToArray())
            {
                metadata.Remove(key);
            }
        }

        return (headers["Content-Type"], metadata);

        static bool IsIdentifier(string text) =>
            (char.IsAsciiLetter(text[0]) || text[0] == '_') && text.All(static c => char.IsAsciiLetterOrDigit(c) || c == '_');
    }

    // The modification time rclone sends with a file, in seconds since 1970 (its S3 documentation, "Modification times").
    private static DateTimeOffset? ClientModificationTime(Dictionary<string, string>? metadata) =>
        metadata is not null && metadata.TryGetValue("mtime", out string? text) && text.Length <= MaxModificationTimeLength
        && decimal.TryParse(text, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out decimal seconds)
        && seconds is > 0 and < 100_000_000_000m
            ? DateTimeOffset.UnixEpoch.AddTicks((long)(seconds * TimeSpan.TicksPerSecond))
            : null;

    // After an object is published: gives it the client's modification time where the target can, and remembers its tag.
    private async Task PublishedAsync(S3Request request, VirtualPath path, FileEntry entry, Dictionary<string, string>? metadata, string? tag)
    {
        DateTimeOffset? modified = ClientModificationTime(metadata);
        string? modifiedText = modified is not null && request.Session.User.Store is LocalFileStore ? metadata!["mtime"] : null;
        if (modified is { } time)
        {
            try
            {
                await request.Session.SetLastModifiedAsync(path, time, request.Aborted).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationNotSupportedException or PathNotFoundException or PermissionDeniedException)
            {
                // Object stores cannot set times, and keep the metadata instead; the application may have moved the file.
            }
        }

        if ((tag is not null || modifiedText is not null) && (request.Session.User.Permissions & (Permissions.Read | Permissions.List)) != 0)
        {
            FileEntry? current = await request.Session.StatAsync(path, request.Aborted).ConfigureAwait(false);
            if (current is { IsDirectory: false } && current.Length == entry.Length)
            {
                _tags.Remember(request.Session.User, current, tag, modifiedText);
            }
        }
    }

    // The conditions of a conditional write (Amazon S3 User Guide, "Conditional writes"): If-None-Match: * or If-Match.
    private static (bool OnlyNew, string? Match) WriteConditions(HttpFields headers)
    {
        string? noneMatch = headers["If-None-Match"];
        return noneMatch is null or "*"
            ? (noneMatch == "*", headers["If-Match"] is { } match ? ContentTags.Bare(match) ?? "" : null)
            : throw S3Error.NotImplemented("If-None-Match can only be *.");
    }

    private async Task RequireMatchAsync(S3Request request, VirtualPath path, bool onlyNew, string? match)
    {
        if (!onlyNew && match is null)
        {
            return;
        }

        FileEntry? current = await request.Session.StatAsync(path, request.Aborted).ConfigureAwait(false);
        if (onlyNew && current is not null)
        {
            throw S3Error.PreconditionFailed();
        }

        if (match is not null)
        {
            if (current is null or { IsDirectory: true })
            {
                throw S3Error.NoSuchKey();
            }

            if (match != _tags.Of(request.Session.User, current))
            {
                throw S3Error.PreconditionFailed();
            }
        }
    }

    private async Task PutObjectAsync(S3Request request)
    {
        HttpExchange exchange = request.Exchange;
        VirtualPath path = request.ObjectPath();
        await RequireBucketAsync(request).ConfigureAwait(false);
        (string? contentType, Dictionary<string, string>? metadata) = ReadProperties(request);
        (bool onlyNew, string? match) = WriteConditions(exchange.RequestHeaders);
        using S3RequestBody body = request.OpenBody();
        if (request.Key.EndsWith('/'))
        {
            if (body.Length != 0)
            {
                throw S3Error.InvalidArgument("A key ending in a slash can only name an empty directory.");
            }

            await body.FinishAsync(request.Aborted).ConfigureAwait(false);
            await CreateDirectoryMarkerAsync(request, path).ConfigureAwait(false);
            exchange.ResponseHeaders["ETag"] = "\"" + EmptyMd5 + "\"";
            return;
        }

        if (body.Length > _settings.Host.Limits.MaxFileBytes)
        {
            throw S3Error.Of("EntityTooLarge", 400, "Your proposed upload exceeds the maximum allowed object size.");
        }

        var options = new UploadOptions
        {
            CreateParents = true,
            Overwrite = !onlyNew,
            ExpectedLength = body.Length,
            ContentType = contentType,
            Metadata = metadata,
        };
        FileEntry entry;
        try
        {
            FileUpload upload = await request.Session.OpenUploadAsync(path, options, request.Aborted).ConfigureAwait(false);
            await using (upload.ConfigureAwait(false))
            {
                try
                {
                    await upload.CopyFromAsync(body, request.Aborted).ConfigureAwait(false);
                    await body.FinishAsync(request.Aborted).ConfigureAwait(false);
                }
                catch (Exception) when (body.Failure is not null)
                {
                    throw body.Failure;
                }

                using (await _keyLocks.EnterAsync(request.Session, path, request.Aborted).ConfigureAwait(false))
                {
                    await RequireMatchAsync(request, path, onlyNew: false, match).ConfigureAwait(false);
                    entry = await upload.CompleteAsync(request.Aborted).ConfigureAwait(false);
                }
            }
        }
        catch (PathConflictException) when (onlyNew)
        {
            throw S3Error.PreconditionFailed();
        }

        string tag = Convert.ToHexStringLower(body.Md5);
        await PublishedAsync(request, path, entry, metadata, tag).ConfigureAwait(false);
        exchange.ResponseHeaders["ETag"] = "\"" + tag + "\"";
        WriteChecksum(exchange, body);
    }

    private static void WriteChecksum(HttpExchange exchange, S3RequestBody body)
    {
        if (body.VerifiedChecksum is var (name, value))
        {
            exchange.ResponseHeaders[name] = value;
            exchange.ResponseHeaders[Checksum.HeaderPrefix + "type"] = "FULL_OBJECT";
        }
    }

    private static async Task CreateDirectoryMarkerAsync(S3Request request, VirtualPath path)
    {
        // Parents below the bucket are made as well, as writing a deeper key would.
        Stack<VirtualPath> missing = new();
        VirtualPath bucket = request.BucketPath();
        for (VirtualPath at = path; at != bucket; at = at.Parent)
        {
            if (await request.Session.DirectoryExistsAsync(at, request.Aborted).ConfigureAwait(false))
            {
                break;
            }

            missing.Push(at);
        }

        while (missing.TryPop(out VirtualPath directory))
        {
            try
            {
                await request.Session.CreateDirectoryAsync(directory, request.Aborted).ConfigureAwait(false);
            }
            catch (PathConflictException)
            {
                if (!await request.Session.DirectoryExistsAsync(directory, request.Aborted).ConfigureAwait(false))
                {
                    throw;
                }
            }
        }
    }

    // "[/]bucket/key", percent-encoded once.
    private static (VirtualPath Path, string Bucket, string Key) CopySource(S3Request request)
    {
        string source = request.Exchange.RequestHeaders["x-amz-copy-source"]!;
        if (source.Contains('?', StringComparison.Ordinal))
        {
            throw S3Error.NotImplemented("Copying a version is not supported.");
        }

        source = S3Query.Decode(Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(source)));
        if (source.StartsWith('/'))
        {
            source = source[1..];
        }

        int slash = source.IndexOf('/', StringComparison.Ordinal);
        if (slash <= 0 || slash == source.Length - 1)
        {
            throw S3Error.InvalidArgument("The copy source must name a bucket and a key.");
        }

        return source.EndsWith('/')
            ? throw S3Error.NoSuchKey()
            : (request.Session.ResolveName(source), source[..slash], source[(slash + 1)..]);
    }

    private static void CheckCopyConditions(HttpFields headers, string tag, DateTimeOffset? modified)
    {
        string? match = headers["x-amz-copy-source-if-match"];
        string? noneMatch = headers["x-amz-copy-source-if-none-match"];
        DateTimeOffset? whole = modified is { } m ? m.AddTicks(-(m.UtcTicks % TimeSpan.TicksPerSecond)) : null;
        bool fails =
            (match is not null && ContentTags.Bare(match) != tag)
            || (noneMatch is not null && (noneMatch == "*" || ContentTags.Bare(noneMatch) == tag))
            || (match is null && HttpDate.TryParse(headers["x-amz-copy-source-if-unmodified-since"], out DateTimeOffset since) && whole > since)
            || (noneMatch is null && HttpDate.TryParse(headers["x-amz-copy-source-if-modified-since"], out DateTimeOffset after) && whole <= after);
        if (fails)
        {
            throw S3Error.PreconditionFailed();
        }
    }

    private async Task CopyObjectAsync(S3Request request)
    {
        HttpFields headers = request.Exchange.RequestHeaders;
        VirtualPath destination = request.ObjectPath();
        await RequireBucketAsync(request).ConfigureAwait(false);
        (VirtualPath source, _, _) = CopySource(request);
        if (request.Key.EndsWith('/'))
        {
            throw S3Error.InvalidArgument("A key ending in a slash can only name an empty directory.");
        }

        FileEntry? from = await request.Session.StatAsync(source, request.Aborted).ConfigureAwait(false);
        if (from is null || from.IsDirectory)
        {
            throw S3Error.NoSuchKey();
        }

        CheckCopyConditions(headers, _tags.Of(request.Session.User, from), from.LastModified);
        bool replace = headers["x-amz-metadata-directive"] == "REPLACE";
        if (source == destination && !replace)
        {
            throw S3Error.InvalidRequest("This copy request is illegal because it copies an object to itself without changing anything.");
        }

        (string? contentType, Dictionary<string, string>? metadata) = ReadProperties(request);
        (bool onlyNew, string? match) = WriteConditions(headers);
        (string? known, string? knownTime) = _tags.Known(request.Session.User, from);
        if (!replace && knownTime is not null)
        {
            metadata = new(StringComparer.Ordinal) { ["mtime"] = knownTime };
        }
        FileEntry entry;
        using (await _keyLocks.EnterAsync(request.Session, destination, request.Aborted).ConfigureAwait(false))
        {
            await RequireMatchAsync(request, destination, onlyNew, match).ConfigureAwait(false);
            UploadOptions? properties = replace ? new UploadOptions { ContentType = contentType, Metadata = metadata } : null;
            entry = await request.Session.CopyFileAsync(source, destination, !onlyNew, properties, request.Aborted).ConfigureAwait(false);
        }

        await PublishedAsync(request, destination, entry, replace || knownTime is not null ? metadata : null, known).ConfigureAwait(false);
        FileEntry current = await request.Session.StatAsync(destination, request.Aborted).ConfigureAwait(false) ?? entry;
        await ReplyAsync(request.Exchange, S3Xml.Write("CopyObjectResult", writer =>
        {
            writer.Element("LastModified", current.LastModified ?? DateTimeOffset.UnixEpoch);
            writer.Element("ETag", "\"" + _tags.Of(request.Session.User, current) + "\"");
        })).ConfigureAwait(false);
    }

    // Deleting what is not there succeeds, as in S3. A key ending in a slash removes that directory if it is empty.
    private static async Task DeleteKeyAsync(S3Request request, string key)
    {
        VirtualPath path = request.Session.ResolveName(request.Bucket + "/" + key);
        try
        {
            if (key.EndsWith('/'))
            {
                await request.Session.DeleteDirectoryAsync(path, recursive: false, request.Aborted).ConfigureAwait(false);
            }
            else
            {
                await request.Session.DeleteFileAsync(path, request.Aborted).ConfigureAwait(false);
            }
        }
        catch (Exception e) when (e is PathNotFoundException or PathConflictException)
        {
            await RequireBucketAsync(request).ConfigureAwait(false);
        }
    }

    private static async Task DeleteObjectAsync(S3Request request)
    {
        await DeleteKeyAsync(request, request.Key).ConfigureAwait(false);
        request.Exchange.StatusCode = 204;
    }

    private async Task<S3Xml.XmlNode> ReadDocumentAsync(S3Request request, string root, bool checksumHeaders, bool optional = false)
    {
        using S3RequestBody body = request.OpenBody(checksumHeaders);
        int limit = _settings.MaxRequestDocumentBytes;
        if (body.Length > limit)
        {
            throw S3Error.Of("MaxMessageLengthExceeded", 400, "Your request was too big.");
        }

        byte[] document = new byte[body.Length];
        try
        {
            await body.ReadExactlyAsync(document, request.Aborted).ConfigureAwait(false);
            await body.FinishAsync(request.Aborted).ConfigureAwait(false);
        }
        catch (Exception) when (body.Failure is not null)
        {
            throw body.Failure;
        }

        return optional && document.Length == 0 ? new S3Xml.XmlNode(root) : S3Xml.Read(document, root, _settings.MaxRequestDocumentElements);
    }

    private async Task DeleteObjectsAsync(S3Request request)
    {
        await RequireBucketAsync(request).ConfigureAwait(false);
        S3Xml.XmlNode document = await ReadDocumentAsync(request, "Delete", checksumHeaders: true).ConfigureAwait(false);
        List<S3Xml.XmlNode> objects = document.Children.FindAll(static c => c.Name == "Object");
        if (objects.Count is 0 or > 1000 || objects.Exists(static o => o.Value("Key") is not { Length: > 0 }))
        {
            throw S3Error.MalformedXml();
        }

        bool quiet = document.Value("Quiet")?.Trim() == "true";
        List<(string Key, string? Code, string? Message)> results = [];
        foreach (S3Xml.XmlNode item in objects)
        {
            string key = item.Value("Key")!;
            try
            {
                if (item.Value("VersionId") is not null)
                {
                    throw S3Error.NotImplemented("Versions are not supported.");
                }

                await DeleteKeyAsync(request, key).ConfigureAwait(false);
                if (!quiet)
                {
                    results.Add((key, null, null));
                }
            }
            catch (FileTransferException e)
            {
                (_, string code, string message) = Describe(e);
                results.Add((key, code, message));
            }
        }

        await ReplyAsync(request.Exchange, S3Xml.Write("DeleteResult", writer =>
        {
            foreach ((string key, string? code, string? message) in results)
            {
                writer.Group(code is null ? "Deleted" : "Error", () =>
                {
                    writer.Element("Key", key);
                    if (code is not null)
                    {
                        writer.Element("Code", code);
                        writer.Element("Message", message!);
                    }
                });
            }
        })).ConfigureAwait(false);
    }
}
