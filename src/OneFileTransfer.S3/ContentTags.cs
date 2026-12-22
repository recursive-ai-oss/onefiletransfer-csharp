using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

// The ETag this server reports for an object. S3 clients take a 32-digit ETag to be the MD5 of the content and compare it, so
// only a real MD5 may look like one. A storage target's own tag is passed on when it is an MD5 or visibly something else; other
// tags get a suffix. For objects written through this server the MD5 is known and is reported while the stored object is
// unchanged.
//
// A file system keeps no metadata, so the client's own modification time, which it compares to the nanosecond, is remembered
// the same way.
internal sealed class ContentTags(int capacity)
{
    private static readonly SearchValues<char> Hex = SearchValues.Create("0123456789abcdefABCDEF");

    private readonly Lock _lock = new();
    private readonly Dictionary<(IFileStore, VirtualPath), Stored> _known = [];
    private readonly Queue<(IFileStore, VirtualPath)> _order = new();

    public string Of(User user, FileEntry entry)
    {
        lock (_lock)
        {
            if (_known.TryGetValue(Key(user, entry.Path), out Stored known) && known.Matches(entry) && known.Tag is not null)
            {
                return known.Tag;
            }
        }

        return FromStore(entry);
    }

    // What is remembered about an entry that is unchanged since it was written.
    public (string? Tag, string? ModificationTime) Known(User user, FileEntry entry)
    {
        lock (_lock)
        {
            return _known.TryGetValue(Key(user, entry.Path), out Stored known) && known.Matches(entry)
                ? (known.Tag, known.ModificationTime)
                : default;
        }
    }

    public void Remember(User user, FileEntry entry, string? tag, string? modificationTime = null)
    {
        if (capacity <= 0)
        {
            return;
        }

        (IFileStore, VirtualPath) key = Key(user, entry.Path);
        lock (_lock)
        {
            if (!_known.ContainsKey(key))
            {
                while (_known.Count >= capacity)
                {
                    _known.Remove(_order.Dequeue());
                }

                _order.Enqueue(key);
            }

            _known[key] = new Stored(Bare(entry.ETag), entry.Length, tag, modificationTime);
        }
    }

    // The tag of a multipart object, as Amazon S3 builds it: the MD5 of the parts' MD5s and the number of parts.
    public static string? OfParts(IReadOnlyList<UploadPart> parts)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        Span<byte> digest = stackalloc byte[16]; // One MD5.
        foreach (UploadPart part in parts)
        {
            string tag = Bare(part.ETag) ?? "";
            if (tag.Length != 32 || Convert.FromHexString(tag, digest, out _, out _) != OperationStatus.Done)
            {
                return null;
            }

            hash.AppendData(digest);
        }

        return string.Create(CultureInfo.InvariantCulture, $"{Convert.ToHexStringLower(hash.GetHashAndReset())}-{parts.Count}");
    }

    // Without quotes, or null when there is nothing usable.
    public static string? Bare(string? tag)
    {
        tag = tag?.Trim('"');
        return string.IsNullOrEmpty(tag) || tag.AsSpan().ContainsAnyExceptInRange('!', '~') || tag.Contains('"', StringComparison.Ordinal)
            ? null
            : tag;
    }

    private static string FromStore(FileEntry entry)
    {
        if (Bare(entry.ETag) is not { } tag)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{entry.LastModified?.UtcTicks ?? 0:x}-{entry.Length:x}");
        }

        bool md5 = tag.Length == 32 && !tag.AsSpan().ContainsAnyExcept(Hex);
        return md5 || tag.Contains('-', StringComparison.Ordinal) ? tag : tag + "-1";
    }

    private static (IFileStore, VirtualPath) Key(User user, VirtualPath path) => (user.Store, user.Root.Combine(path));

    private readonly record struct Stored(string? StoreTag, long Length, string? Tag, string? ModificationTime)
    {
        public bool Matches(FileEntry entry) => entry.Length == Length && Bare(entry.ETag) == StoreTag;
    }
}
