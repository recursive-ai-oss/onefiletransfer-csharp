using System.Linq;
using System.Buffers.Text;
using System.Globalization;
using System.Text;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.S3;

public sealed partial class S3RequestHandler
{
    private const int MaxKeysPerPage = 1000;
    private const int MaxRememberedPositions = 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // Where the store's listing was when a page ended, so that the next page need not walk from the start. Without an entry the
    // listing is walked again, so nothing depends on it but speed.
    private readonly Dictionary<ListPosition, string> _positions = [];
    private readonly Queue<ListPosition> _positionOrder = new();

    private static async Task ListBucketsAsync(S3Request request)
    {
        List<FileEntry> buckets = [];
        await foreach (FileEntry entry in request.Session.EnumerateAsync(VirtualPath.Root, recursive: false, request.Aborted).ConfigureAwait(false))
        {
            if (entry.IsDirectory)
            {
                buckets.Add(entry);
            }
        }

        await ReplyAsync(request.Exchange, S3Xml.Write("ListAllMyBucketsResult", writer =>
        {
            writer.Group("Owner", () =>
            {
                writer.Element("ID", request.Session.User.Name);
                writer.Element("DisplayName", request.Session.User.Name);
            });
            writer.Group("Buckets", () =>
            {
                foreach (FileEntry bucket in buckets)
                {
                    writer.Group("Bucket", () =>
                    {
                        writer.Element("Name", bucket.Name);
                        writer.Element("CreationDate", bucket.LastModified ?? DateTimeOffset.UnixEpoch);
                    });
                }
            });
        })).ConfigureAwait(false);
    }

    private async Task CreateBucketAsync(S3Request request)
    {
        VirtualPath path = request.BucketPath();
        _ = await ReadDocumentAsync(request, "CreateBucketConfiguration", checksumHeaders: true, optional: true).ConfigureAwait(false);
        if (await request.Session.DirectoryExistsAsync(path, request.Aborted).ConfigureAwait(false))
        {
            throw S3Error.Of("BucketAlreadyOwnedByYou", 409, "Your previous request to create the named bucket succeeded and you already own it.");
        }

        if (!IsBucketName(request.Bucket))
        {
            throw S3Error.Of("InvalidBucketName", 400, "The specified bucket is not valid.");
        }

        try
        {
            await request.Session.CreateDirectoryAsync(path, request.Aborted).ConfigureAwait(false);
        }
        catch (PathConflictException)
        {
            throw S3Error.Of("BucketAlreadyExists", 409, "The requested bucket name is not available.");
        }

        request.Exchange.ResponseHeaders["Location"] = _pathBase + "/" + request.Bucket;
    }

    // The naming rules of general purpose buckets (Amazon S3 User Guide, "Bucket naming rules"), for the ones made here.
    private static bool IsBucketName(string name) =>
        name.Length is >= 3 and <= 63
        && name.All(static c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '-')
        && char.IsAsciiLetterOrDigit(name[0])
        && char.IsAsciiLetterOrDigit(name[^1])
        && !name.Contains("..", StringComparison.Ordinal);

    private static int Count(S3Query query, string name, int fallback)
    {
        if (query.Get(name) is not { } text)
        {
            return fallback;
        }

        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int value)
            ? value
            : throw S3Error.InvalidArgument(name + " must be a number.");
    }

    private static Func<string, string> KeyEncoding(S3Query query) => query.Get("encoding-type") switch
    {
        null => static key => key,
        "url" => static key => AwsSignatureV4.UriEncode(key, encodeSlash: false),
        _ => throw S3Error.InvalidArgument("encoding-type can only be url."),
    };

    private async Task ListObjectsAsync(S3Request request)
    {
        S3Query query = request.Query;
        bool second = query.Get("list-type") switch
        {
            null => false,
            "2" => true,
            _ => throw S3Error.InvalidArgument("list-type can only be 2."),
        };
        Func<string, string> encode = KeyEncoding(query);
        string prefix = query.Get("prefix") ?? "";
        string delimiter = query.Get("delimiter") ?? "";
        int maxKeys = Math.Min(Count(query, "max-keys", MaxKeysPerPage), MaxKeysPerPage);
        string? token = second ? query.Get("continuation-token") : null;
        string? startAfter = second ? query.Get("start-after") : null;
        string? marker = second ? null : query.Get("marker");
        string? after = token is not null ? DecodeToken(token) : second ? startAfter : marker;
        if (after is { Length: 0 })
        {
            after = null;
        }

        await RequireBucketAsync(request).ConfigureAwait(false);
        Listing listing = await CollectAsync(request, prefix, delimiter, after, maxKeys).ConfigureAwait(false);

        await ReplyAsync(request.Exchange, S3Xml.Write("ListBucketResult", writer =>
        {
            writer.Element("Name", request.Bucket);
            writer.Element("Prefix", encode(prefix));
            if (delimiter.Length > 0)
            {
                writer.Element("Delimiter", encode(delimiter));
            }

            writer.Element("MaxKeys", maxKeys);
            if (query.Has("encoding-type"))
            {
                writer.Element("EncodingType", "url");
            }

            writer.Element("IsTruncated", listing.Next is not null);
            if (second)
            {
                writer.Element("KeyCount", listing.Keys.Count + listing.Prefixes.Count);
                if (token is not null)
                {
                    writer.Element("ContinuationToken", token);
                }

                if (startAfter is not null)
                {
                    writer.Element("StartAfter", encode(startAfter));
                }

                if (listing.Next is not null)
                {
                    writer.Element("NextContinuationToken", Base64Url.EncodeToString(Encoding.UTF8.GetBytes(listing.Next)));
                }
            }
            else
            {
                writer.Element("Marker", encode(marker ?? ""));
                if (listing.Next is not null)
                {
                    writer.Element("NextMarker", encode(listing.Next));
                }
            }

            bool owner = !second || query.Get("fetch-owner") == "true";
            foreach ((string key, FileEntry entry) in listing.Keys)
            {
                writer.Group("Contents", () =>
                {
                    writer.Element("Key", encode(key));
                    writer.Element("LastModified", entry.LastModified ?? DateTimeOffset.UnixEpoch);
                    writer.Element("ETag", "\"" + (entry.IsDirectory ? EmptyMd5 : _tags.Of(request.Session.User, entry)) + "\"");
                    writer.Element("Size", entry.Length);
                    if (owner)
                    {
                        writer.Group("Owner", () => writer.Element("ID", request.Session.User.Name));
                    }

                    writer.Element("StorageClass", "STANDARD");
                });
            }

            foreach (string common in listing.Prefixes)
            {
                writer.Group("CommonPrefixes", () => writer.Element("Prefix", encode(common)));
            }
        })).ConfigureAwait(false);
    }

    private static string DecodeToken(string token)
    {
        try
        {
            return StrictUtf8.GetString(Base64Url.DecodeFromChars(token));
        }
        catch (Exception e) when (e is FormatException or DecoderFallbackException)
        {
            throw S3Error.InvalidArgument("The continuation token provided is incorrect.");
        }
    }

    // One page: the keys and common prefixes after a position, in the order of their UTF-8 bytes.
    private async Task<Listing> CollectAsync(S3Request request, string prefix, string delimiter, string? after, int maxKeys)
    {
        var listing = new Listing();

        // The directory the prefix lies in is listed; what follows its last slash only filters names.
        string directoryKey = prefix[..(prefix.LastIndexOf('/') + 1)];
        VirtualPath bucket = request.BucketPath();
        VirtualPath directory = directoryKey.Length == 0 ? bucket : request.Session.ResolveName(request.Bucket + "/" + directoryKey);

        // Keys with a slash delimiter are the directory's own entries; anything else looks through the whole tree.
        bool recursive = delimiter != "/";
        var position = new ListPosition(request.Session.User.Name, request.Bucket, prefix, delimiter, after ?? "");
        string? page = null;
        if (after is not null)
        {
            lock (_positions)
            {
                _positions.TryGetValue(position, out page);
            }
        }

        string last = "";
        bool any = false;
        bool exists = true;
        do
        {
            ListPage listed;
            try
            {
                var list = new ListRequest { Recursive = recursive, ContinuationToken = page, PageSize = MaxKeysPerPage };
                listed = await request.Session.ListAsync(directory, list, request.Aborted).ConfigureAwait(false);
            }
            catch (PathNotFoundException)
            {
                exists = false;
                break;
            }

            foreach (FileEntry entry in listed.Entries)
            {
                any = true;
                if (recursive && entry.IsDirectory)
                {
                    continue;
                }

                string key = entry.Path.RelativeTo(bucket).Value[1..] + (entry.IsDirectory ? "/" : "");
                if (!key.StartsWith(prefix, StringComparison.Ordinal))
                {
                    continue;
                }

                string item = key;
                bool isPrefix = entry.IsDirectory;
                if (recursive && delimiter.Length > 0 && key.IndexOf(delimiter, prefix.Length, StringComparison.Ordinal) is var found and >= 0)
                {
                    item = key[..(found + delimiter.Length)];
                    isPrefix = true;
                }

                if (after is not null)
                {
                    bool passed = isPrefix
                        ? (CompareKeys(item, after) <= 0 && !(after.Length > item.Length && after.StartsWith(item, StringComparison.Ordinal)))
                            || (recursive && CompareKeys(key, after) <= 0)
                        : CompareKeys(key, after) <= 0;
                    if (passed)
                    {
                        continue;
                    }
                }

                if (isPrefix && listing.Prefixes.Count > 0 && listing.Prefixes[^1] == item)
                {
                    continue;
                }

                if (listing.Keys.Count + listing.Prefixes.Count == maxKeys)
                {
                    if (maxKeys > 0)
                    {
                        listing.Next = last;
                        RememberPosition(position with { After = last }, page);
                    }

                    return listing;
                }

                last = item;
                if (isPrefix)
                {
                    listing.Prefixes.Add(item);
                }
                else
                {
                    listing.Keys.Add((item, entry));
                }
            }

            page = listed.ContinuationToken;
        }
        while (page is not null);

        // On a target that only has keys, an empty directory named as the prefix was made on purpose and shows as the
        // zero-length object that marks it. A file system also keeps directories whose files were deleted, which S3 would not list.
        if (request.Session.User.Store is ObjectFileStore && exists && !any && after is null && maxKeys > 0 && prefix.Length > 0 && prefix == directoryKey)
        {
            listing.Keys.Add((prefix, new FileEntry(directory, FileEntryKind.Directory, 0, null)));
        }

        return listing;
    }

    private void RememberPosition(ListPosition position, string? page)
    {
        if (page is null)
        {
            return;
        }

        lock (_positions)
        {
            if (!_positions.ContainsKey(position))
            {
                while (_positions.Count >= MaxRememberedPositions)
                {
                    _positions.Remove(_positionOrder.Dequeue());
                }

                _positionOrder.Enqueue(position);
            }

            _positions[position] = page;
        }
    }

    // The order of UTF-8 bytes, which is the order of code points.
    private static int CompareKeys(string x, string y)
    {
        StringRuneEnumerator a = x.EnumerateRunes();
        StringRuneEnumerator b = y.EnumerateRunes();
        while (true)
        {
            bool hasA = a.MoveNext();
            bool hasB = b.MoveNext();
            if (!hasA || !hasB)
            {
                return hasA.CompareTo(hasB);
            }

            if (a.Current != b.Current)
            {
                return a.Current.CompareTo(b.Current);
            }
        }
    }

    private readonly record struct ListPosition(string User, string Bucket, string Prefix, string Delimiter, string After);

    private sealed class Listing
    {
        public List<(string Key, FileEntry Entry)> Keys { get; } = [];

        public List<string> Prefixes { get; } = [];

        // The last key or prefix of a page that has a successor.
        public string? Next { get; set; }
    }
}
