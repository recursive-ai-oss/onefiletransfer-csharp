using System.Globalization;
using System.Linq;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

// The checksum of a whole object uploaded in parts (Amazon S3 User Guide, "Checking object integrity"; API reference,
// CompleteMultipartUpload). It is worked out from the checksum of each part, taken while the part arrives, so the object is
// never read again: a composite checksum is the checksum of the parts' checksums, and a full-object CRC is the parts' CRCs
// joined by their lengths.
internal static class MultipartChecksums
{
    public const string Composite = "COMPOSITE";
    public const string FullObject = "FULL_OBJECT";

    // The algorithm assumed for an upload that names none, as Amazon S3 does.
    public const string DefaultAlgorithm = "crc64nvme";

    public static bool Supports(string algorithm, string type) => type switch
    {
        FullObject => algorithm is "crc32" or "crc32c" or "crc64nvme",
        Composite => algorithm != "crc64nvme",
        _ => false,
    };

    // "crc32c" is the element ChecksumCRC32C.
    public static string XmlName(string algorithm) => "Checksum" + algorithm.ToUpperInvariant();

    // The algorithm and type named when the upload is created; both may be left out.
    public static (string? Algorithm, string? Type) Declared(HttpFields headers)
    {
        string? algorithm = headers[Checksum.HeaderPrefix + "algorithm"]?.Trim().ToLowerInvariantAscii();
        string? type = headers[Checksum.HeaderPrefix + "type"]?.Trim().ToUpperInvariant();
        if (algorithm is not null && !Checksum.Algorithms.Contains(algorithm))
        {
            throw S3Error.InvalidRequest("This checksum algorithm is not supported.");
        }

        if (type is not null && (algorithm is null || !Supports(algorithm, type)))
        {
            throw S3Error.InvalidRequest("This checksum type does not go with the checksum algorithm.");
        }

        return (algorithm, type);
    }

    // The checksum a CompleteMultipartUpload request gives for the object, or null when it gives none.
    public static (string Algorithm, string Value)? Given(HttpFields headers)
    {
        (string, string)? given = null;
        foreach ((string name, string value) in headers)
        {
            if (!name.StartsWith(Checksum.HeaderPrefix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string algorithm = name[Checksum.HeaderPrefix.Length..].ToLowerInvariantAscii();
            if (algorithm is "algorithm" or "type" or "mode")
            {
                continue;
            }

            if (!Checksum.Algorithms.Contains(algorithm))
            {
                throw S3Error.InvalidRequest("This checksum algorithm is not supported.");
            }

            given = given is null ? (algorithm, value.Trim()) : throw S3Error.InvalidRequest("Only one checksum may be given.");
        }

        return given;
    }

    // Holds what a completion request says about the object against what arrived. Returns the checksum to report, or null
    // when the request gave none.
    public static (string Algorithm, string Value, string Type)? Verify(
        HttpFields headers, PendingChecksums known, IReadOnlyList<UploadPart> parts)
    {
        if (headers["x-amz-mp-object-size"] is { } size)
        {
            if (!long.TryParse(size, NumberStyles.None, CultureInfo.InvariantCulture, out long expected)
                || expected != parts.Sum(static p => p.Length))
            {
                throw S3Error.InvalidRequest("The object size is not the sum of the parts.");
            }
        }

        string? type = headers[Checksum.HeaderPrefix + "type"]?.Trim().ToUpperInvariant();
        if (type is not null && (type is not (Composite or FullObject) || (known.Type is not null && type != known.Type)))
        {
            throw S3Error.BadDigest();
        }

        if (Given(headers) is not var (algorithm, value))
        {
            return null;
        }

        // A composite checksum is written "digest-parts"; base64 has no hyphen of its own.
        int hyphen = value.IndexOf('-', StringComparison.Ordinal);
        type ??= known.Type
            ?? (known.Algorithm == algorithm || hyphen >= 0 ? null : algorithm is "sha1" or "sha256" ? Composite : FullObject);
        type ??= algorithm == "crc64nvme" ? FullObject : Composite;
        if (!Supports(algorithm, type))
        {
            throw S3Error.InvalidRequest("This checksum type does not go with the checksum algorithm.");
        }

        if (hyphen >= 0)
        {
            if (type != Composite
                || !int.TryParse(value.AsSpan(hyphen + 1), NumberStyles.None, CultureInfo.InvariantCulture, out int count)
                || count != parts.Count)
            {
                throw S3Error.BadDigest();
            }

            value = value[..hyphen];
        }

        byte[] computed = Compute(algorithm, type, known, parts);
        byte[] expectedDigest = new byte[computed.Length];
        if (!Convert.TryFromBase64String(value, expectedDigest, out int written) || written != computed.Length)
        {
            throw S3Error.InvalidRequest("The checksum value is not valid.");
        }

        if (!computed.AsSpan().SequenceEqual(expectedDigest))
        {
            throw S3Error.BadDigest();
        }

        string text = Convert.ToBase64String(computed);
        return (algorithm, type == Composite ? string.Create(CultureInfo.InvariantCulture, $"{text}-{parts.Count}") : text, type);
    }

    private static byte[] Compute(string algorithm, string type, PendingChecksums known, IReadOnlyList<UploadPart> parts)
    {
        // Without the checksum of every part there is nothing to compare with, and a checksum is never taken on trust.
        byte[] Of(UploadPart part) => known.Digest(part, algorithm) ?? throw S3Error.InvalidRequest(
            "The object checksum cannot be verified, because it was not computed for every part. "
            + "Name the algorithm when the upload is created, or upload the parts again.");

        if (type == Composite)
        {
            using Checksum checksum = Checksum.Create(Checksum.HeaderPrefix + algorithm)!;
            foreach (UploadPart part in parts)
            {
                checksum.Append(Of(part));
            }

            return checksum.Finish();
        }

        byte[] value = Of(parts[0]);
        for (int i = 1; i < parts.Count; i++)
        {
            value = Checksum.Combine(algorithm, value, Of(parts[i]), parts[i].Length)!;
        }

        return value;
    }
}

// The checksums of one part as received, tied to the tag the store gave that content.
internal sealed record PartChecksums(string ETag, IReadOnlyDictionary<string, byte[]> Digests, DateTimeOffset Modified);

// What is remembered about an upload in progress, as it stood when asked for.
internal sealed record PendingChecksums(
    string? Algorithm, string? Type, string? ModificationTime, IReadOnlyDictionary<int, PartChecksums> Parts)
{
    public static PendingChecksums Unknown { get; } = new(null, null, null, new Dictionary<int, PartChecksums>());

    // Null when the part now stored is not one whose checksum of this kind was taken.
    public byte[]? Digest(UploadPart part, string algorithm) =>
        Parts.TryGetValue(part.Number, out PartChecksums? known) && known.ETag == part.ETag
            ? known.Digests.GetValueOrDefault(algorithm)
            : null;
}

// Uploads in progress: what their creation request said that applies on completion, and the checksums of their parts. It lives
// in memory and is bounded. An upload it has forgotten, and whose store kept no notes of it, can still be completed, but not with
// a checksum of the whole object.
internal sealed class MultipartUploads(int maxUploads = 10_000, int maxPartsPerUser = 100_000)
{
    private readonly Dictionary<string, Upload> _uploads = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _partsOfUser = new(StringComparer.Ordinal);
    private long _sequence;

    public void Create(string id, string user, string? algorithm, string? type, string? modificationTime, DateTimeOffset now)
    {
        lock (_uploads)
        {
            Upload upload = Add(id, user, now);
            upload.Algorithm = algorithm;
            upload.Type = type;
            upload.ModificationTime = modificationTime;
            upload.Loaded = true;
        }
    }

    public bool IsLoaded(string id)
    {
        lock (_uploads)
        {
            return _uploads.GetValueOrDefault(id)?.Loaded == true;
        }
    }

    // Fills in what was kept with the upload. What this process has learned since stands.
    public void Restore(string id, string user, SavedUpload? saved, IEnumerable<(int Number, PartChecksums Checksums)> parts)
    {
        lock (_uploads)
        {
            Upload upload = _uploads.GetValueOrDefault(id) ?? Add(id, user, saved?.Initiated ?? DateTimeOffset.UnixEpoch);
            upload.Loaded = true;
            if (saved is not null)
            {
                upload.Initiated = saved.Initiated;
                upload.Algorithm ??= saved.Algorithm;
                upload.Type ??= saved.Type;
                upload.ModificationTime ??= saved.ModificationTime;
            }

            foreach ((int number, PartChecksums checksums) in parts)
            {
                if (!upload.Parts.ContainsKey(number) && TryCount(upload.User))
                {
                    upload.Parts[number] = checksums;
                }
            }
        }
    }

    public string? AlgorithmOf(string id)
    {
        lock (_uploads)
        {
            return _uploads.GetValueOrDefault(id)?.Algorithm;
        }
    }

    public void Record(string id, string user, UploadPart part, IReadOnlyDictionary<string, byte[]> digests, DateTimeOffset now)
    {
        lock (_uploads)
        {
            // Unknown here when another process, or an earlier run of this one, created it.
            Upload upload = _uploads.GetValueOrDefault(id) ?? Add(id, user, now);
            if (!upload.Parts.ContainsKey(part.Number))
            {
                if (!TryCount(upload.User))
                {
                    return;
                }
            }

            upload.Parts[part.Number] = new PartChecksums(part.ETag, digests, now);
        }
    }

    // When the upload was created. One this table has not seen counts from the first time it is asked about, so that a client
    // which clears away old uploads does not take it for one.
    public DateTimeOffset InitiatedAt(string id, string user, DateTimeOffset now)
    {
        lock (_uploads)
        {
            return (_uploads.GetValueOrDefault(id) ?? Add(id, user, now)).Initiated;
        }
    }

    public PendingChecksums Find(string id)
    {
        lock (_uploads)
        {
            return _uploads.TryGetValue(id, out Upload? upload)
                ? new(upload.Algorithm, upload.Type, upload.ModificationTime, new Dictionary<int, PartChecksums>(upload.Parts))
                : PendingChecksums.Unknown;
        }
    }

    public void Remove(string id)
    {
        lock (_uploads)
        {
            if (_uploads.Remove(id, out Upload? upload) && upload.Parts.Count > 0)
            {
                _partsOfUser[upload.User] -= upload.Parts.Count;
            }
        }
    }

    private bool TryCount(string user)
    {
        int held = _partsOfUser.GetValueOrDefault(user);
        if (held >= maxPartsPerUser)
        {
            return false;
        }

        _partsOfUser[user] = held + 1;
        return true;
    }

    // Makes room by forgetting the oldest, which is the likeliest to have been abandoned.
    private Upload Add(string id, string user, DateTimeOffset now)
    {
        Remove(id);
        if (_uploads.Count >= maxUploads)
        {
            Remove(_uploads.MinBy(static u => u.Value.Sequence).Key);
        }

        var upload = new Upload(user, ++_sequence, now);
        _uploads.Add(id, upload);
        return upload;
    }

    private sealed class Upload(string user, long sequence, DateTimeOffset initiated)
    {
        public DateTimeOffset Initiated { get; set; } = initiated;

        public bool Loaded { get; set; }

        public string User { get; } = user;

        public long Sequence { get; } = sequence;

        public string? Algorithm { get; set; }

        public string? Type { get; set; }

        public string? ModificationTime { get; set; }

        public Dictionary<int, PartChecksums> Parts { get; } = [];
    }
}

// The checksums of one part, taken as its bytes go by.
internal sealed class PartHasher : IDisposable
{
    private readonly List<(string Algorithm, Checksum Checksum)> _checksums = [];

    public PartHasher(IEnumerable<string> algorithms)
    {
        foreach (string algorithm in algorithms)
        {
            _checksums.Add((algorithm, Checksum.Create(Checksum.HeaderPrefix + algorithm)!));
        }
    }

    public long Length { get; private set; }

    public void Append(ReadOnlyMemory<byte> data)
    {
        Length += data.Length;
        foreach ((_, Checksum checksum) in _checksums)
        {
            checksum.Append(data.Span);
        }
    }

    public Dictionary<string, byte[]> Finish() =>
        _checksums.ToDictionary(static c => c.Algorithm, static c => c.Checksum.Finish(), StringComparer.Ordinal);

    public void Dispose()
    {
        foreach ((_, Checksum checksum) in _checksums)
        {
            checksum.Dispose();
        }
    }
}

// Shows a hasher everything a store reads from a part's body.
internal sealed class HashingStream(Stream inner, PartHasher hasher) : Stream, IDeclaredLength
{
    public long? DeclaredLength => DeclaredLengths.Of(inner);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => inner.Length;

    public override long Position
    {
        get => inner.Position;
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        int read = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        hasher.Append(buffer[..read]);
        return read;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void Flush()
    {
    }

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
