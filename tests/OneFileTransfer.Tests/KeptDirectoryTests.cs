using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>
/// Renaming and deleting folders over a service that keeps directories of its own, as SeaweedFS 4.58 was observed to: one
/// stays until a delete of its marker key finds nothing in it, whatever keys were removed around it.
/// </summary>
public sealed class KeptDirectoryTests
{
    private sealed class KeepingStore : ObjectFileStore
    {
        public SortedSet<string> Keys { get; } = new(StringComparer.Ordinal);

        // Each ends in a slash.
        private readonly SortedSet<string> _directories = new(StringComparer.Ordinal);

        public string? FailCopyOf { get; set; }

        public Action<KeepingStore>? AfterCopy { get; set; }

        public void Add(string key)
        {
            for (int slash = key.IndexOf('/'); slash >= 0; slash = key.IndexOf('/', slash + 1))
            {
                _directories.Add(key[..(slash + 1)]);
            }

            Keys.Add(key);
        }

        protected override ValueTask<ObjectPage> ListObjectsAsync(string prefix, bool delimited, string? continuationToken, int maxItems, CancellationToken cancellationToken)
        {
            IEnumerable<ObjectItem> items = !delimited
                ? Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal)).Select(k => new ObjectItem(k))
                : Keys.Where(k => k == prefix || (!k.EndsWith('/') && Under(k, prefix) && k.IndexOf('/', prefix.Length) < 0)).Select(k => new ObjectItem(k))
                    .Concat(_directories.Where(d => Under(d, prefix) && d.IndexOf('/', prefix.Length) == d.Length - 1).Select(d => new ObjectItem(d, IsPrefix: true)));
            return new(new ObjectPage([.. items.Take(maxItems)], null));
        }

        private static bool Under(string key, string prefix) => key.Length > prefix.Length && key.StartsWith(prefix, StringComparison.Ordinal);

        protected override ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken) =>
            new(Keys.Contains(key) ? new FileEntry(VirtualPath.Root, FileEntryKind.File, 0, null) : null);

        protected override ValueTask<Stream> OpenObjectAsync(string key, ByteRange range, CancellationToken cancellationToken) => throw new NotSupportedException();

        protected override ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken) => throw new NotSupportedException();

        protected override ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken)
        {
            Add(key);
            return default;
        }

        protected override ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken)
        {
            if (sourceKey == FailCopyOf || !Keys.Contains(sourceKey))
            {
                throw new RemoteStorageException();
            }

            Add(destinationKey);
            AfterCopy?.Invoke(this);
            return default;
        }

        protected override ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken)
        {
            Keys.Remove(key);
            if (key.EndsWith('/') && !Keys.Any(k => Under(k, key)) && !_directories.Any(d => Under(d, key)))
            {
                // The directory goes, and with it any above that this leaves empty and that has no marker.
                for (string directory = key; directory.Length > 0 && !Keys.Any(k => k.StartsWith(directory, StringComparison.Ordinal))
                    && !_directories.Any(d => Under(d, directory)); directory = directory[..(directory.LastIndexOf('/', directory.Length - 2) + 1)])
                {
                    _directories.Remove(directory);
                }
            }

            return default;
        }
    }

    // A folder with a marker, a file, an empty folder, and a file two folders down that no marker records.
    private static KeepingStore Tree()
    {
        var store = new KeepingStore();
        foreach (string key in (string[])["alice/", "alice/a/", "alice/a/f", "alice/a/empty/", "alice/a/x/y/g"])
        {
            store.Add(key);
        }

        return store;
    }

    private static async Task<List<string>> ListAsync(KeepingStore store, string directory) =>
        [.. (await store.ListAsync(Rig.P(directory), new ListRequest())).Entries.Select(e => e.Path.Name)];

    private static async Task<TransferSession> LoginAsync(KeepingStore store)
    {
        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store, "{user}"));
        return await rig.LoginAsync();
    }

    [Fact]
    public async Task ARenamedFolderLeavesNothingBehindAndKeepsItsEmptyFolders()
    {
        KeepingStore store = Tree();

        await store.MoveAsync(Rig.P("/alice/a"), Rig.P("/alice/b"), overwrite: false);

        Assert.Equal(["b"], await ListAsync(store, "/alice"));
        Assert.Equal(["alice/", "alice/b/", "alice/b/empty/", "alice/b/f", "alice/b/x/y/g"], store.Keys);
    }

    [Fact]
    public async Task ARecursivelyDeletedFolderLeavesNothingBehind()
    {
        KeepingStore store = Tree();
        await using TransferSession session = await LoginAsync(store);

        await session.DeleteDirectoryAsync(Rig.P("/a"), recursive: true);

        Assert.Empty(await ListAsync(store, "/alice"));
        Assert.Equal(["alice/"], store.Keys);
    }

    [Fact]
    public async Task NothingIsDeletedWhenACopyFails()
    {
        KeepingStore store = Tree();
        store.FailCopyOf = "alice/a/x/y/g";

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await store.MoveAsync(Rig.P("/alice/a"), Rig.P("/alice/b"), overwrite: false));

        Assert.All((string[])["alice/a/", "alice/a/f", "alice/a/empty/", "alice/a/x/y/g"], key => Assert.Contains(key, store.Keys));
    }

    [Fact]
    public async Task AFileThatArrivesDuringARenameIsNotDeleted()
    {
        KeepingStore store = Tree();
        store.AfterCopy = s => s.Add("alice/a/late");

        await store.MoveAsync(Rig.P("/alice/a"), Rig.P("/alice/b"), overwrite: false);

        Assert.Contains("alice/a/late", store.Keys);
        Assert.Equal(["late"], await ListAsync(store, "/alice/a"));
    }
}
