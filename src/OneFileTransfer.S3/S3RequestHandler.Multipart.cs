using System.Xml;
using System.Linq;
using System.Globalization;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

public sealed partial class S3RequestHandler
{
    // The client's modification time arrives when an upload is created and applies when it completes; so do the checksums.
    private readonly MultipartUploads _uploads = new();

    private static string UploadId(S3Request request) =>
        request.Query.Get("uploadId") is { Length: > 0 and <= 1024 } id ? id : throw S3Error.NoSuchUpload();

    private int PartNumber(S3Request request)
    {
        int number = Count(request.Query, "partNumber", 0);
        return number >= 1 && number <= Math.Min(10_000, _settings.Host.Limits.MaxPartsPerUpload)
            ? number
            : throw S3Error.InvalidArgument("The part number is out of range.");
    }

    private static async Task<T> InUploadAsync<T>(Func<Task<T>> call)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (PathNotFoundException)
        {
            throw S3Error.NoSuchUpload();
        }
    }

    private async Task CreateMultipartUploadAsync(S3Request request)
    {
        VirtualPath path = request.ObjectPath();
        await RequireBucketAsync(request).ConfigureAwait(false);
        if (request.Key.EndsWith('/'))
        {
            throw S3Error.InvalidArgument("A key ending in a slash can only name an empty directory.");
        }

        (string? algorithm, string? type) = MultipartChecksums.Declared(request.Exchange.RequestHeaders);
        (string? contentType, Dictionary<string, string>? metadata) = ReadProperties(request);
        var options = new UploadOptions { CreateParents = true, ContentType = contentType, Metadata = metadata };
        string id = await request.Session.CreateMultipartUploadAsync(path, options, request.Aborted).ConfigureAwait(false);
        string? time = metadata?.GetValueOrDefault("mtime") is { Length: <= MaxModificationTimeLength } kept ? kept : null;
        DateTimeOffset now = _settings.TimeProvider.GetUtcNow();
        _uploads.Create(id, request.Session.User.Name, algorithm, type, time, now);
        await KeepAsync(request, path, id, null, new SavedUpload(algorithm, type, time, now).Write()).ConfigureAwait(false);
        if (algorithm is not null)
        {
            request.Exchange.ResponseHeaders[Checksum.HeaderPrefix + "algorithm"] = algorithm.ToUpperInvariant();
        }

        if (type is not null)
        {
            request.Exchange.ResponseHeaders[Checksum.HeaderPrefix + "type"] = type;
        }

        await ReplyAsync(request.Exchange, S3Xml.Write("InitiateMultipartUploadResult", writer =>
        {
            writer.Element("Bucket", request.Bucket);
            writer.Element("Key", request.Key);
            writer.Element("UploadId", id);
        })).ConfigureAwait(false);
    }

    private async Task UploadPartAsync(S3Request request)
    {
        VirtualPath path = request.ObjectPath();
        string id = UploadId(request);
        int number = PartNumber(request);
        if (request.Exchange.RequestHeaders["x-amz-copy-source"] is not null)
        {
            await CopyPartAsync(request, path, id, number).ConfigureAwait(false);
            return;
        }

        using S3RequestBody body = request.OpenBody();

        await RecallAsync(request, path, id).ConfigureAwait(false);

        // The upload's algorithm is computed besides the one this part is checked against, which the body computes itself.
        string? own = body.ChecksumName?[Checksum.HeaderPrefix.Length..];
        string? also = _uploads.AlgorithmOf(id) ?? (own is null ? MultipartChecksums.DefaultAlgorithm : null);
        using var hasher = new PartHasher(also is null || also == own ? [] : [also]);
        using var content = new HashingStream(body, hasher);
        UploadPart part;
        try
        {
            part = await InUploadAsync(() => request.Session.UploadPartAsync(path, id, number, content, body.Length, request.Aborted).AsTask())
                .ConfigureAwait(false);
            await body.FinishAsync(request.Aborted).ConfigureAwait(false);
        }
        catch (Exception) when (body.Failure is not null)
        {
            throw body.Failure;
        }

        if (hasher.Length == body.Length)
        {
            Dictionary<string, byte[]> digests = hasher.Finish();
            if (body.VerifiedChecksum is var (_, value))
            {
                digests[own!] = Convert.FromBase64String(value);
            }

            DateTimeOffset now = _settings.TimeProvider.GetUtcNow();
            _uploads.Record(id, request.Session.User.Name, part, digests, now);
            await KeepAsync(request, path, id, part, SavedPart.Write(digests, now)).ConfigureAwait(false);
        }

        request.Exchange.ResponseHeaders["ETag"] = "\"" + part.ETag.Trim('"') + "\"";
        WriteChecksum(request.Exchange, body);
    }

    private async Task CopyPartAsync(S3Request request, VirtualPath path, string id, int number)
    {
        var headers = request.Exchange.RequestHeaders;
        (VirtualPath source, _, _) = CopySource(request);
        FileEntry? from = await request.Session.StatAsync(source, request.Aborted).ConfigureAwait(false);
        if (from is null || from.IsDirectory)
        {
            throw S3Error.NoSuchKey();
        }

        CheckCopyConditions(headers, _tags.Of(request.Session.User, from), from.LastModified);
        ByteRange range = new(0, from.Length);
        if (headers["x-amz-copy-source-range"] is { } text)
        {
            // bytes=first-last, both given (Amazon S3 API reference, UploadPartCopy).
            string[] ends = text.StartsWith("bytes=", StringComparison.Ordinal) ? text[6..].Split('-') : [];
            if (ends.Length != 2
                || !long.TryParse(ends[0], NumberStyles.None, CultureInfo.InvariantCulture, out long first)
                || !long.TryParse(ends[1], NumberStyles.None, CultureInfo.InvariantCulture, out long last)
                || last < first || last >= from.Length)
            {
                throw S3Error.InvalidArgument("The x-amz-copy-source-range value is not a range of the source.");
            }

            range = new ByteRange(first, last - first + 1);
        }

        await RecallAsync(request, path, id).ConfigureAwait(false);
        string? declared = _uploads.AlgorithmOf(id);
        string algorithm = declared ?? MultipartChecksums.DefaultAlgorithm;
        using var hasher = new PartHasher([algorithm]);
        UploadPart part = await InUploadAsync(
            () => request.Session.CopyPartAsync(source, range, path, id, number, hasher.Append, request.Aborted).AsTask()).ConfigureAwait(false);
        Dictionary<string, byte[]> digests = hasher.Finish();
        if (hasher.Length == part.Length)
        {
            DateTimeOffset now = _settings.TimeProvider.GetUtcNow();
            _uploads.Record(id, request.Session.User.Name, part, digests, now);
            await KeepAsync(request, path, id, part, SavedPart.Write(digests, now)).ConfigureAwait(false);
        }

        await ReplyAsync(request.Exchange, S3Xml.Write("CopyPartResult", writer =>
        {
            writer.Element("LastModified", _settings.TimeProvider.GetUtcNow());
            writer.Element("ETag", "\"" + part.ETag.Trim('"') + "\"");
            if (declared is not null)
            {
                writer.Element(MultipartChecksums.XmlName(declared), Convert.ToBase64String(digests[declared]));
            }
        })).ConfigureAwait(false);
    }

    // The listed parts as the store holds them; a client may quote a tag or not.
    // A checksum listed with a part is held against the one taken when the part arrived, where that is still known.
    private static List<UploadPart> Chosen(S3Xml.XmlNode document, IReadOnlyList<UploadPart> stored, PendingChecksums known)
    {
        Dictionary<int, UploadPart> byNumber = stored.ToDictionary(static p => p.Number);
        List<UploadPart> chosen = [];
        foreach (S3Xml.XmlNode node in document.Children)
        {
            if (node.Name != "Part")
            {
                continue;
            }

            if (!int.TryParse(node.Value("PartNumber"), NumberStyles.AllowLeadingWhite | NumberStyles.AllowTrailingWhite, CultureInfo.InvariantCulture, out int number)
                || node.Value("ETag") is not { } tag)
            {
                throw S3Error.MalformedXml();
            }

            if (chosen.Count > 0 && number <= chosen[^1].Number)
            {
                throw S3Error.Of("InvalidPartOrder", 400, "The list of parts was not in ascending order.");
            }

            if (!byNumber.TryGetValue(number, out UploadPart part) || part.ETag.Trim('"') != tag.Trim().Trim('"'))
            {
                throw InvalidPart();
            }

            foreach (string algorithm in Checksum.Algorithms)
            {
                if (node.Value(MultipartChecksums.XmlName(algorithm)) is { } listed
                    && known.Digest(part, algorithm) is { } digest
                    && listed.Trim() != Convert.ToBase64String(digest))
                {
                    throw InvalidPart();
                }
            }

            chosen.Add(part);
        }

        return chosen.Count > 0 ? chosen : throw S3Error.MalformedXml();
    }

    private static TransferProtocolException InvalidPart() =>
        S3Error.Of("InvalidPart", 400, "One or more of the specified parts could not be found, or its entity tag did not match.");

    private async Task CompleteMultipartUploadAsync(S3Request request)
    {
        VirtualPath path = request.ObjectPath();
        string id = UploadId(request);
        (bool onlyNew, string? match) = WriteConditions(request.Exchange.RequestHeaders);

        // Checksum fields on this request describe the object, not this document.
        S3Xml.XmlNode document = await ReadDocumentAsync(request, "CompleteMultipartUpload", checksumHeaders: false).ConfigureAwait(false);
        IReadOnlyList<UploadPart> stored = await InUploadAsync(() => request.Session.ListPartsAsync(path, id, request.Aborted).AsTask())
            .ConfigureAwait(false);
        await RecallAsync(request, path, id).ConfigureAwait(false);
        PendingChecksums known = _uploads.Find(id);
        List<UploadPart> parts = Chosen(document, stored, known);

        // Before anything is joined, so that a mismatch publishes nothing and leaves the upload to be completed or aborted.
        var checksum = MultipartChecksums.Verify(request.Exchange.RequestHeaders, known, parts);

        FileEntry entry;
        using (await _keyLocks.EnterAsync(request.Session, path, request.Aborted).ConfigureAwait(false))
        {
            await RequireMatchAsync(request, path, onlyNew, match).ConfigureAwait(false);
            try
            {
                entry = await InUploadAsync(() => request.Session.CompleteMultipartUploadAsync(path, id, parts, request.Aborted).AsTask())
                    .ConfigureAwait(false);
            }
            catch (UploadRejectedException)
            {
                // The upload is gone with it.
                _uploads.Remove(id);
                throw;
            }
            catch (TransferProtocolException e) when (e.ErrorCode is null)
            {
                throw InvalidPart();
            }
        }

        _uploads.Remove(id);
        Dictionary<string, string>? kept = known.ModificationTime is { } time ? new(StringComparer.Ordinal) { ["mtime"] = time } : null;

        string? tag = ContentTags.OfParts(parts);
        await PublishedAsync(request, path, entry, kept, tag).ConfigureAwait(false);
        await ReplyAsync(request.Exchange, S3Xml.Write("CompleteMultipartUploadResult", writer =>
        {
            writer.Element("Location", _pathBase + "/" + request.Bucket + "/" + AwsSignatureV4.UriEncode(request.Key, encodeSlash: false));
            writer.Element("Bucket", request.Bucket);
            writer.Element("Key", request.Key);
            writer.Element("ETag", "\"" + (tag ?? _tags.Of(request.Session.User, entry)) + "\"");
            if (checksum is var (algorithm, value, type))
            {
                writer.Element(MultipartChecksums.XmlName(algorithm), value);
                writer.Element("ChecksumType", type);
            }
        })).ConfigureAwait(false);
    }

    private async Task AbortMultipartUploadAsync(S3Request request)
    {
        VirtualPath path = request.ObjectPath();
        string id = UploadId(request);
        _ = await InUploadAsync(async () =>
        {
            await request.Session.AbortMultipartUploadAsync(path, id, request.Aborted).ConfigureAwait(false);
            return true;
        }).ConfigureAwait(false);
        _uploads.Remove(id);

        request.Exchange.StatusCode = 204;
    }

    private async Task ListPartsAsync(S3Request request)
    {
        VirtualPath path = request.ObjectPath();
        string id = UploadId(request);
        int after = Count(request.Query, "part-number-marker", 0);
        int most = Math.Min(Count(request.Query, "max-parts", MaxKeysPerPage), MaxKeysPerPage);
        IReadOnlyList<UploadPart> stored = await InUploadAsync(() => request.Session.ListPartsAsync(path, id, request.Aborted).AsTask())
            .ConfigureAwait(false);
        List<UploadPart> later = [.. stored.Where(p => p.Number > after)];
        List<UploadPart> page = [.. later.Take(most)];
        await RecallAsync(request, path, id).ConfigureAwait(false);
        DateTimeOffset initiated = _uploads.InitiatedAt(id, request.Session.User.Name, _settings.TimeProvider.GetUtcNow());
        PendingChecksums known = _uploads.Find(id);
        await ReplyAsync(request.Exchange, S3Xml.Write("ListPartsResult", writer =>
        {
            writer.Element("Bucket", request.Bucket);
            writer.Element("Key", request.Key);
            writer.Element("UploadId", id);
            Account(writer, "Initiator", request.Session.User.Name);
            Account(writer, "Owner", request.Session.User.Name);
            writer.Element("StorageClass", "STANDARD");
            if (known.Algorithm is { } algorithm)
            {
                writer.Element("ChecksumAlgorithm", algorithm.ToUpperInvariant());
                writer.Element("ChecksumType", known.Type
                    ?? (algorithm == "crc64nvme" ? MultipartChecksums.FullObject : MultipartChecksums.Composite));
            }

            writer.Element("PartNumberMarker", after);
            writer.Element("NextPartNumberMarker", page.Count > 0 ? page[^1].Number : after);
            writer.Element("MaxParts", most);
            writer.Element("IsTruncated", page.Count < later.Count);
            foreach (UploadPart part in page)
            {
                writer.Group("Part", () =>
                {
                    writer.Element("PartNumber", part.Number);
                    bool same = known.Parts.TryGetValue(part.Number, out PartChecksums? taken) && taken.ETag == part.ETag;
                    writer.Element("LastModified", same ? taken!.Modified : initiated);
                    if (known.Algorithm is { } named && known.Digest(part, named) is { } digest)
                    {
                        writer.Element(MultipartChecksums.XmlName(named), Convert.ToBase64String(digest));
                    }

                    writer.Element("ETag", "\"" + part.ETag.Trim('"') + "\"");
                    writer.Element("Size", part.Length);
                });
            }
        })).ConfigureAwait(false);
    }

    private static void Account(XmlWriter writer, string element, string user) => writer.Group(element, () =>
    {
        writer.Element("ID", user);
        writer.Element("DisplayName", user);
    });

    private async Task ListUploadsAsync(S3Request request)
    {
        await RequireBucketAsync(request).ConfigureAwait(false);
        S3Query query = request.Query;
        Func<string, string> encode = KeyEncoding(query);
        string prefix = query.Get("prefix") ?? "";
        string delimiter = query.Get("delimiter") ?? "";
        string keyMarker = query.Get("key-marker") ?? "";
        string idMarker = query.Get("upload-id-marker") ?? "";
        int most = Math.Min(Count(query, "max-uploads", MaxKeysPerPage), MaxKeysPerPage);
        VirtualPath bucket = request.BucketPath();

        // A marker that is a common prefix has been answered, with every key under it.
        bool markerIsPrefix = delimiter.Length > 0 && keyMarker.StartsWith(prefix, StringComparison.Ordinal)
            && keyMarker.Length > prefix.Length
            && keyMarker.IndexOf(delimiter, prefix.Length, StringComparison.Ordinal) == keyMarker.Length - delimiter.Length;
        List<(string Key, string Id)> later = [];
        foreach (PendingUpload upload in request.Session.ListMultipartUploads())
        {
            if (upload.Path == bucket || !upload.Path.IsWithin(bucket))
            {
                continue;
            }

            string key = upload.Path.RelativeTo(bucket).Value[1..];
            int order = CompareKeys(key, keyMarker);
            if (key.StartsWith(prefix, StringComparison.Ordinal)
                && !(markerIsPrefix && key.StartsWith(keyMarker, StringComparison.Ordinal))
                && (order > 0 || (order == 0 && idMarker.Length > 0 && string.CompareOrdinal(upload.UploadId, idMarker) > 0)))
            {
                later.Add((key, upload.UploadId));
            }
        }

        later.Sort(static (a, b) => CompareKeys(a.Key, b.Key) is var byKey and not 0 ? byKey : string.CompareOrdinal(a.Id, b.Id));

        // Uploads and common prefixes count alike towards max-uploads. A common prefix has no upload ID.
        List<(string Key, string? Id)> entries = [];
        foreach ((string key, string id) in later)
        {
            int end = delimiter.Length > 0 ? key.IndexOf(delimiter, prefix.Length, StringComparison.Ordinal) : -1;
            if (end < 0)
            {
                entries.Add((key, id));
            }
            else if (key[..(end + delimiter.Length)] is var common && (entries.Count == 0 || entries[^1] != (common, null)))
            {
                entries.Add((common, null));
            }
        }

        List<(string Key, string? Id)> page = [.. entries.Take(most)];
        bool truncated = page.Count < entries.Count;
        DateTimeOffset now = _settings.TimeProvider.GetUtcNow();
        string user = request.Session.User.Name;
        await ReplyAsync(request.Exchange, S3Xml.Write("ListMultipartUploadsResult", writer =>
        {
            writer.Element("Bucket", request.Bucket);
            writer.Element("KeyMarker", encode(keyMarker));
            writer.Element("UploadIdMarker", idMarker);
            if (truncated && page.Count > 0)
            {
                writer.Element("NextKeyMarker", encode(page[^1].Key));
                writer.Element("NextUploadIdMarker", page[^1].Id ?? "");
            }

            writer.Element("Prefix", encode(prefix));
            if (delimiter.Length > 0)
            {
                writer.Element("Delimiter", encode(delimiter));
            }

            writer.Element("MaxUploads", most);
            if (query.Has("encoding-type"))
            {
                writer.Element("EncodingType", "url");
            }

            writer.Element("IsTruncated", truncated);
            foreach ((string key, string? id) in page)
            {
                if (id is not null)
                {
                    writer.Group("Upload", () =>
                    {
                        writer.Element("Key", encode(key));
                        writer.Element("UploadId", id);
                        Account(writer, "Initiator", user);
                        Account(writer, "Owner", user);
                        writer.Element("StorageClass", "STANDARD");
                        writer.Element("Initiated", _uploads.InitiatedAt(id, user, now));
                    });
                }
            }

            foreach ((string key, string? id) in page)
            {
                if (id is null)
                {
                    writer.Group("CommonPrefixes", () => writer.Element("Prefix", encode(key)));
                }
            }
        })).ConfigureAwait(false);
    }
}
