using System.Linq;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>One result of listing flat keys.</summary>
/// <param name="Key">The object key, or the common prefix ending in <c>/</c>.</param>
/// <param name="IsPrefix">True for a common prefix of a delimited listing.</param>
/// <param name="Length">Object size.</param>
/// <param name="LastModified">Object modification time.</param>
/// <param name="ETag">Object tag.</param>
public readonly record struct ObjectItem(string Key, bool IsPrefix = false, long Length = 0, DateTimeOffset? LastModified = null, string? ETag = null)
{
    // The MD5 of the content in base64, where a listing gives one apart from the tag.
    internal string? ContentMd5 { get; init; }
}

/// <summary>A page of a flat listing.</summary>
/// <param name="Items">Objects and prefixes together, ordered by the UTF-8 bytes of their keys.</param>
/// <param name="ContinuationToken">Pass it back for the next page; null when this is the last.</param>
public sealed record ObjectPage(IReadOnlyList<ObjectItem> Items, string? ContinuationToken);

/// <summary>
/// Directory semantics over a flat key space. A directory exists while some key lies under it; an explicitly created one is
/// recorded as an empty object whose key ends in <c>/</c>. Renaming is copy then delete. Keys have no leading slash. Keys that
/// are not valid paths (made by other tools) are left out of listings.
/// </summary>
/// <remarks>
/// The checks that keep a name from being both a file and a directory are made before writing, so two concurrent writers can
/// still produce both; the file then takes precedence.
/// </remarks>
public abstract class ObjectFileStore : IFileStore
{
    // Pages in a row without a key after those already seen.
    private const int MaxStalePages = 100;

    /// <summary>The object at a key, or null. Only size, time, tag, type and metadata of the result are used.</summary>
    protected abstract ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken);

    /// <summary>
    /// Lists keys starting with <paramref name="prefix"/>, in UTF-8 byte order. A delimited listing groups keys with a further
    /// <c>/</c> into one prefix item. The token must stay valid when keys already returned are deleted.
    /// </summary>
    protected abstract ValueTask<ObjectPage> ListObjectsAsync(string prefix, bool delimited, string? continuationToken, int maxItems, CancellationToken cancellationToken);

    /// <summary>Opens part of an object, throwing <see cref="PathNotFoundException"/> if it is missing.</summary>
    protected abstract ValueTask<Stream> OpenObjectAsync(string key, ByteRange range, CancellationToken cancellationToken);

    /// <summary>Starts an object upload. Commit must honour <see cref="FileWriteOptions.Overwrite"/> atomically.</summary>
    protected abstract ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken);

    /// <summary>Writes the empty object that records a directory; the key ends in <c>/</c>.</summary>
    protected abstract ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken);

    /// <summary>Deletes an object; a missing one is not an error.</summary>
    protected abstract ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken);

    /// <summary>Copies an object within the store.</summary>
    protected abstract ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken);

    /// <summary>The key of a file path.</summary>
    protected static string KeyOf(VirtualPath path) => path.IsRoot ? "" : path.Value[1..];

    private static string PrefixOf(VirtualPath directory) => directory.IsRoot ? "" : KeyOf(directory) + "/";

    /// <inheritdoc/>
    public virtual async ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        if (path.IsRoot)
        {
            return new FileEntry(path, FileEntryKind.Directory, 0, null);
        }

        FileEntry? file = await HeadObjectAsync(KeyOf(path), cancellationToken).ConfigureAwait(false);
        if (file is not null)
        {
            return file with { Path = path, Kind = FileEntryKind.File };
        }

        return await HasKeysUnderAsync(path, cancellationToken).ConfigureAwait(false)
            ? new FileEntry(path, FileEntryKind.Directory, 0, null)
            : null;
    }

    /// <inheritdoc/>
    public virtual async ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentOutOfRangeException.ThrowIfLessThan(request.PageSize, 1, nameof(request));
        string prefix = PrefixOf(directory);
        ObjectPage page = await ListObjectsAsync(prefix, !request.Recursive, request.ContinuationToken, request.PageSize, cancellationToken).ConfigureAwait(false);
        CheckMovesOn(request.ContinuationToken, page);
        if (page.Items.Count == 0 && page.ContinuationToken is null && request.ContinuationToken is null && !directory.IsRoot)
        {
            throw new PathNotFoundException();
        }

        List<FileEntry> entries = new(page.Items.Count);
        foreach (ObjectItem item in page.Items)
        {
            // The directory's own marker is not one of its children. A key that is not a plain path cannot be addressed, and a
            // key outside what was asked for is not believed.
            if (item.Key == prefix || !item.Key.StartsWith(prefix, StringComparison.Ordinal) || !VirtualPath.TryParseRelative(item.Key, out VirtualPath path))
            {
                continue;
            }

            bool isDirectory = item.IsPrefix || item.Key.EndsWith('/');
            entries.Add(new FileEntry(path, isDirectory ? FileEntryKind.Directory : FileEntryKind.File, isDirectory ? 0 : item.Length, item.LastModified)
            {
                ETag = isDirectory ? null : item.ETag,
            });
        }

        return new ListPage(entries, page.ContinuationToken);
    }

    /// <inheritdoc/>
    public virtual ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range = default, CancellationToken cancellationToken = default) =>
        path.IsRoot ? throw new PathNotFoundException() : OpenObjectAsync(KeyOf(path), range, cancellationToken);

    /// <inheritdoc/>
    public virtual async ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        await CheckCanHoldFileAsync(path, options.Overwrite, cancellationToken).ConfigureAwait(false);
        return await BeginObjectAsync(KeyOf(path), options, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public virtual async ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        if (path.IsRoot || await StatAsync(path, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("Something with that name already exists.");
        }

        await CheckParentsAreNotFilesAsync(path, cancellationToken).ConfigureAwait(false);
        await PutDirectoryMarkerAsync(PrefixOf(path), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public virtual async ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        if (path.IsRoot || await HeadObjectAsync(KeyOf(path), cancellationToken).ConfigureAwait(false) is null)
        {
            throw new PathNotFoundException();
        }

        await DeleteObjectAsync(KeyOf(path), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public virtual async ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        if (path.IsRoot)
        {
            throw new PathConflictException("The root cannot be deleted.");
        }

        string prefix = PrefixOf(path);
        ObjectPage page = await ListObjectsAsync(prefix, delimited: false, null, 2, cancellationToken).ConfigureAwait(false);
        if (page.Items.Count == 0)
        {
            // A service that keeps directories of its own may still hold one here, and drops it for this.
            await DeleteObjectAsync(prefix, cancellationToken).ConfigureAwait(false);
            throw new PathNotFoundException();
        }

        if (page.Items.Count > 1 || page.Items[0].Key != prefix)
        {
            throw new PathConflictException("The directory is not empty.");
        }

        await DeleteObjectAsync(prefix, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public virtual async ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default)
    {
        if (source.IsRoot || await HeadObjectAsync(KeyOf(source), cancellationToken).ConfigureAwait(false) is null)
        {
            throw new PathNotFoundException();
        }

        if (source == destination)
        {
            throw new PathConflictException("The source and destination are the same.");
        }

        await CheckCanHoldFileAsync(destination, overwrite, cancellationToken).ConfigureAwait(false);
        await CopyObjectAsync(KeyOf(source), KeyOf(destination), overwrite, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public virtual async ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default)
    {
        FileEntry entry = await StatAsync(source, cancellationToken).ConfigureAwait(false) ?? throw new PathNotFoundException();
        if (source == destination)
        {
            return;
        }

        if (source.IsRoot || destination.IsWithin(source))
        {
            throw new PathConflictException("A directory cannot be moved into itself.");
        }

        if (!entry.IsDirectory)
        {
            await CheckCanHoldFileAsync(destination, overwrite, cancellationToken).ConfigureAwait(false);
            await CopyObjectAsync(KeyOf(source), KeyOf(destination), overwrite, cancellationToken).ConfigureAwait(false);
            await DeleteObjectAsync(KeyOf(source), cancellationToken).ConfigureAwait(false);
            return;
        }

        if (await StatAsync(destination, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("The destination exists.");
        }

        await CheckParentsAreNotFilesAsync(destination, cancellationToken).ConfigureAwait(false);

        // Copy everything before deleting anything, and delete only what was copied: neither a failure nor a file that arrives
        // meanwhile loses data.
        string from = PrefixOf(source);
        string to = PrefixOf(destination);
        List<string> copied = [];
        await ForEachKeyAsync(
            from,
            async key =>
            {
                await CopyObjectAsync(key, to + key[from.Length..], false, cancellationToken).ConfigureAwait(false);
                copied.Add(key);
            },
            cancellationToken).ConfigureAwait(false);

        // Files go first, then directories from the deepest up, those without a marker included: some services keep directories
        // of their own, and one emptied in any other order stays in its parent's listing (observed with SeaweedFS).
        HashSet<string> directories = new(StringComparer.Ordinal);
        foreach (string key in copied)
        {
            for (int slash = key.LastIndexOf('/'); slash >= from.Length - 1 && directories.Add(key[..(slash + 1)]); slash = key.LastIndexOf('/', slash - 1))
            {
            }

            if (!key.EndsWith('/'))
            {
                await DeleteObjectAsync(key, cancellationToken).ConfigureAwait(false);
            }
        }

        // A directory's key is shorter than those of the directories in it.
        foreach (string directory in directories.OrderByDescending(static d => d.Length))
        {
            await DeleteObjectAsync(directory, cancellationToken).ConfigureAwait(false);
        }
    }

    // Never copy or delete a key outside the directory, whatever the service lists.
    private ValueTask ForEachKeyAsync(string prefix, Func<string, ValueTask> action, CancellationToken cancellationToken) =>
        ForEachObjectAsync(
            prefix,
            item => item.Key.StartsWith(prefix, StringComparison.Ordinal) ? action(item.Key) : default,
            cancellationToken);

    // Every object under a prefix, page after page, for as long as the pages bring keys that come after those seen. Services
    // list in key order, so a listing that stops doing that is going round. The run allowed leaves room for one that does not
    // keep the order everywhere. There is no limit on the number of objects.
    private protected async ValueTask ForEachObjectAsync(string prefix, Func<ObjectItem, ValueTask> action, CancellationToken cancellationToken)
    {
        string? token = null;
        string? last = null;
        int stale = 0;
        do
        {
            ObjectPage page = await ListObjectsAsync(prefix, delimited: false, token, 1000, cancellationToken).ConfigureAwait(false);
            CheckMovesOn(token, page);
            bool advanced = false;
            foreach (ObjectItem item in page.Items)
            {
                if (last is null || AzureBlobFileStore.Utf8Order.Compare(item.Key, last) > 0)
                {
                    last = item.Key;
                    advanced = true;
                }

                await action(item).ConfigureAwait(false);
            }

            stale = advanced ? 0 : stale + 1;
            if (stale > MaxStalePages)
            {
                throw new RemoteStorageException("The service's listing does not end: its pages bring nothing new.");
            }

            token = page.ContinuationToken;
        }
        while (token is not null);
    }

    private static void CheckMovesOn(string? token, ObjectPage page)
    {
        if (token is not null && page.ContinuationToken == token)
        {
            throw new RemoteStorageException("The service's listing does not end: it repeats its continuation token.");
        }
    }

    private async ValueTask<bool> HasKeysUnderAsync(VirtualPath directory, CancellationToken cancellationToken)
    {
        ObjectPage page = await ListObjectsAsync(PrefixOf(directory), delimited: false, null, 1, cancellationToken).ConfigureAwait(false);
        return page.Items.Count > 0;
    }

    private async ValueTask CheckCanHoldFileAsync(VirtualPath path, bool overwrite, CancellationToken cancellationToken)
    {
        if (path.IsRoot || await HasKeysUnderAsync(path, cancellationToken).ConfigureAwait(false))
        {
            throw new PathConflictException("A directory has that name.");
        }

        if (!overwrite && await HeadObjectAsync(KeyOf(path), cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("The file already exists.");
        }

        await CheckParentsAreNotFilesAsync(path, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask CheckParentsAreNotFilesAsync(VirtualPath path, CancellationToken cancellationToken)
    {
        for (VirtualPath parent = path.Parent; !parent.IsRoot; parent = parent.Parent)
        {
            if (await HeadObjectAsync(KeyOf(parent), cancellationToken).ConfigureAwait(false) is not null)
            {
                throw new PathConflictException("A file is where a directory is needed.");
            }
        }
    }

    /// <summary>Orders keys as their UTF-8 bytes do, which is code point order and not .NET's UTF-16 ordinal order.</summary>
    protected internal static IComparer<string> KeyOrder { get; } = Comparer<string>.Create(static (x, y) =>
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
    });
}
