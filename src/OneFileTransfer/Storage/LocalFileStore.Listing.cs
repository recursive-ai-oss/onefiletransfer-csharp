using System.IO.Enumeration;
using System.Linq;

namespace RecursiveAI.OneFileTransfer.Stores;

// Listing. A directory is read and sorted once, and the sorted names are kept for the pages that follow, so that paging
// costs one read and not one per page. A continuation token is the last key returned, plus a number that finds the kept
// names. The token alone is enough: when the names are gone the directory is read again from that key on. Nothing in a
// token is ever used as a path.
//
// Reading a directory takes only each name and whether it is a directory, which most file systems say without the entry
// itself being looked at. What an entry is (a link or not, its kind, size and time) is looked up once, when it goes into a
// page, however long ago its name was read: so what has gone, become a link or changed kind since is left out.
public sealed partial class LocalFileStore
{
    // The most names kept from one directory. A larger one is read once for each such stretch of it.
    private const int DefaultNamesPerRead = 128 * 1024;

    // The most names kept for all listings in progress; the least recently used go first.
    private const int MaxKeptNames = 2 * DefaultNamesPerRead;

    private const int MaxKeptDirectories = 1024;

    private static readonly TimeSpan KeptNamesLifetime = TimeSpan.FromMinutes(5);

    private readonly Lock _listingLock = new();
    private readonly Dictionary<(long Listing, string Prefix, bool Recursive), Names> _kept = [];
    private long _lastListing;
    private long _directoryReads;

    internal int NamesPerRead { get; init; } = DefaultNamesPerRead;

    // How often a directory has been read for a listing; tests assert on it.
    internal long DirectoryReads => Interlocked.Read(ref _directoryReads);

    /// <inheritdoc/>
    public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentOutOfRangeException.ThrowIfLessThan(request.PageSize, 1, nameof(request));
        return Run(() =>
        {
            Location at = Locate(directory);
            if (at.Found != Found.Directory)
            {
                return directory.IsRoot && at.Found == Found.Missing ? new ListPage([], null) : throw new PathNotFoundException();
            }

            string prefix = directory.IsRoot ? "" : directory.Value[1..] + "/";
            (string? after, long listing) = ReadToken(request.ContinuationToken);
            if (after is not null)
            {
                if (after.StartsWith(prefix, StringComparison.Ordinal))
                {
                    after = after[prefix.Length..];
                }
                else if (ObjectFileStore.KeyOrder.Compare(after, prefix) < 0)
                {
                    after = null;
                }
                else
                {
                    return new ListPage([], null);
                }
            }

            var page = new PageBuilder(request, listing, cancellationToken);
            Collect(at.FullPath, directory, prefix, after, page);

            // A directory swapped for a link while it was being read must not be reported.
            if (Locate(directory).Found != Found.Directory)
            {
                throw new PathNotFoundException();
            }

            string? token = null;
            string? last = null;
            if (page.Found.Count > request.PageSize)
            {
                page.Found.RemoveAt(page.Found.Count - 1);
                FileEntry final = page.Found[^1];
                last = final.IsDirectory ? final.Path.Value[1..] + "/" : final.Path.Value[1..];
                token = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{last}:{listing}");
            }

            Forget(listing, last);

            return new ListPage(page.Found, token);
        }, cancellationToken);
    }

    // No path holds a colon, so what follows the last one is the number of a listing.
    private (string? After, long Listing) ReadToken(string? token)
    {
        if (token is null)
        {
            return (null, Interlocked.Increment(ref _lastListing));
        }

        int colon = token.LastIndexOf(':');
        return colon >= 0 && long.TryParse(token.AsSpan(colon + 1), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out long listing)
            ? (token[..colon], listing)
            : (token, Interlocked.Increment(ref _lastListing));
    }

    // Adds, in key order, what follows "after" (relative to this directory), up to one more than a page.
    private void Collect(string directory, VirtualPath parent, string prefix, string? after, PageBuilder page)
    {
        foreach (string name in NamesAfter(directory, prefix, after, page))
        {
            bool isDirectory = name.EndsWith('/');
            string bare = isDirectory ? name[..^1] : name;
            if (!parent.TryAppend(bare, out VirtualPath path))
            {
                continue;
            }

            string fullPath = Path.Join(directory, bare);
            try
            {
                // The one look at the entry itself. A name that has gone has every attribute set, the link one among them.
                FileSystemInfo info = isDirectory ? new DirectoryInfo(fullPath) : new FileInfo(fullPath);
                if (IsLink(info) || ((info.Attributes & FileAttributes.Directory) != 0) != isDirectory)
                {
                    continue;
                }

                bool isNew = after is null || ObjectFileStore.KeyOrder.Compare(name, after) > 0;
                if (isNew)
                {
                    page.Found.Add(Entry(path, info));
                }

                if (isDirectory && page.Request.Recursive && page.Found.Count <= page.Request.PageSize)
                {
                    Collect(fullPath, path, prefix + name, isNew || after!.Length == name.Length ? null : after[name.Length..], page);
                }
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException or UnauthorizedAccessException)
            {
                // Removed while listing, or closed to this process: not part of the listing.
            }

            // Stop here, not at the next name: asking for that one may read the directory again, or drop what was kept of it.
            if (page.Found.Count > page.Request.PageSize)
            {
                return;
            }
        }
    }

    // Whether a name still has something to give after "after": it follows it, or is the directory the listing stopped in.
    private static bool Follows(string name, string? after, bool recursive) =>
        after is null || ObjectFileStore.KeyOrder.Compare(name, after) > 0
        || (recursive && name.EndsWith('/') && after.StartsWith(name, StringComparison.Ordinal));

    private IEnumerable<string> NamesAfter(string directory, string prefix, string? after, PageBuilder page)
    {
        bool recursive = page.Request.Recursive;
        Names? names = Kept((page.Listing, prefix, recursive), after);

        // The last name of the stretch before; the next one starts beyond it, which is what makes this end.
        string? past = null;
        while (true)
        {
            names ??= ReadNames(directory, prefix, after, past, page);
            int low = 0, high = names.Sorted.Count;
            while (low < high && after is not null)
            {
                int middle = (low + high) / 2;
                if (ObjectFileStore.KeyOrder.Compare(names.Sorted[middle], after) > 0)
                {
                    high = middle;
                }
                else
                {
                    low = middle + 1;
                }
            }

            if (low > 0 && Follows(names.Sorted[low - 1], after, recursive))
            {
                low--;
            }

            for (int i = low; i < names.Sorted.Count; i++)
            {
                yield return names.Sorted[i];
            }

            if (names.Complete)
            {
                yield break;
            }

            past = names.Sorted[^1];
            names = null;
        }
    }

    // The first NamesPerRead names that follow "after" and lie beyond "past", sorted.
    private Names ReadNames(string directory, string prefix, string? after, string? past, PageBuilder page)
    {
        Interlocked.Increment(ref _directoryReads);
        List<string> names = [];
        string? bound = null;
        bool complete = true;
        var entries = new FileSystemEnumerable<(string Name, bool IsDirectory)>(
            directory, static (ref FileSystemEntry entry) => (entry.FileName.ToString(), entry.IsDirectory), AllEntries);
        foreach ((string found, bool isDirectory) in entries)
        {
            page.CancellationToken.ThrowIfCancellationRequested();
            if (found.StartsWith(Reserved, StringComparison.OrdinalIgnoreCase))
            {
                string fullPath = Path.Join(directory, found);
                FileSystemInfo reserved = isDirectory ? new DirectoryInfo(fullPath) : new FileInfo(fullPath);
                if (!IsLink(reserved))
                {
                    CleanUp(reserved);
                }

                continue;
            }

            if (!VirtualPath.IsValidName(found) || !IsUsableName(found))
            {
                continue;
            }

            string name = isDirectory ? found + "/" : found;
            if (!Follows(name, after, page.Request.Recursive) || (past is not null && ObjectFileStore.KeyOrder.Compare(name, past) <= 0) || (bound is not null && ObjectFileStore.KeyOrder.Compare(name, bound) > 0))
            {
                continue;
            }

            names.Add(name);
            if (names.Count >= 2 * NamesPerRead)
            {
                Trim();
            }
        }

        if (names.Count > NamesPerRead)
        {
            Trim();
        }
        else
        {
            names.Sort(ObjectFileStore.KeyOrder);
        }

        var read = new Names(names, after, past, complete);
        Keep((page.Listing, prefix, page.Request.Recursive), read);
        return read;

        void Trim()
        {
            names.Sort(ObjectFileStore.KeyOrder);
            names.RemoveRange(NamesPerRead, names.Count - NamesPerRead);
            bound = names[^1];
            complete = false;
        }
    }

    // Kept names are those following From and lying beyond Past. They serve a later position unless that position still
    // wants a name they left out: one between it and Past, or the directory Past that it is inside. Only a repeated,
    // older token or a page ending just there asks for that, and then the directory is read again.
    private Names? Kept((long Listing, string Prefix, bool Recursive) key, string? after)
    {
        lock (_listingLock)
        {
            if (!_kept.TryGetValue(key, out Names? names)
                || (names.From is { } from && (after is null || ObjectFileStore.KeyOrder.Compare(after, from) < 0))
                || (names.Past is { } past && (after is null || ObjectFileStore.KeyOrder.Compare(after, past) < 0
                    || (key.Recursive && past.EndsWith('/') && after.StartsWith(past, StringComparison.Ordinal)))))
            {
                return null;
            }

            names.Used = Environment.TickCount64;
            return names;
        }
    }

    private void Keep((long Listing, string Prefix, bool Recursive) key, Names names)
    {
        lock (_listingLock)
        {
            names.Used = Environment.TickCount64;
            _kept[key] = names;
            long expired = names.Used - (long)KeptNamesLifetime.TotalMilliseconds;
            long total = 0;
            foreach ((var other, Names kept) in _kept)
            {
                if (kept.Used < expired)
                {
                    _kept.Remove(other);
                }
                else
                {
                    total += kept.Sorted.Count;
                }
            }

            while ((total > MaxKeptNames || _kept.Count > MaxKeptDirectories) && _kept.Count > 1)
            {
                (var other, Names oldest) = _kept.Where(item => item.Value != names).MinBy(item => item.Value.Used);
                _kept.Remove(other);
                total -= oldest.Sorted.Count;
            }
        }
    }

    // After a page, only the directories the listing is still inside are worth keeping: those that lead to the last key
    // returned. After the last page that is none of them.
    private void Forget(long listing, string? last)
    {
        lock (_listingLock)
        {
            foreach (var key in _kept.Keys)
            {
                if (key.Listing == listing && (last is null || !(last.StartsWith(key.Prefix, StringComparison.Ordinal))))
                {
                    _kept.Remove(key);
                }
            }
        }
    }

    private sealed class Names(List<string> sorted, string? from, string? past, bool complete)
    {
        public List<string> Sorted { get; } = sorted;

        public string? From { get; } = from;

        public string? Past { get; } = past;

        public bool Complete { get; } = complete;

        public long Used { get; set; }
    }

    private sealed class PageBuilder(ListRequest request, long listing, CancellationToken cancellationToken)
    {
        public ListRequest Request { get; } = request;

        public long Listing { get; } = listing;

        public CancellationToken CancellationToken { get; } = cancellationToken;

        public List<FileEntry> Found { get; } = [];
    }
}
