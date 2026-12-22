using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.WebDav;

// Recursive transfers. Both directions read the whole source tree first, then make the directories, then move the files, up
// to MaxConnections at once. After a failure no further file is started; files already transferred stay.
public sealed partial class WebDavClient
{
    /// <summary>Uploads the contents of a local directory into a remote one, which is created if missing. Links are skipped.</summary>
    public Task<DirectoryTransferResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        return UploadTreeAsync(() => Task.FromResult(WalkLocal(localDirectory)), remoteDirectory, cancellationToken);
    }

    /// <summary>Uploads a directory of a storage location.</summary>
    /// <param name="source">The store and directory.</param>
    /// <param name="sourcePath">The directory under it; an empty string is the whole location.</param>
    /// <param name="remoteDirectory">The remote directory, created if missing.</param>
    /// <param name="cancellationToken">Cancels.</param>
    public Task<DirectoryTransferResult> UploadDirectoryAsync(StorageLocation source, string sourcePath, string remoteDirectory, CancellationToken cancellationToken = default)
    {
        VirtualPath path = DirectoryPath(sourcePath);
        return UploadTreeAsync(() => WalkStorageAsync(source, path, cancellationToken), remoteDirectory, cancellationToken);
    }

    /// <summary>Uploads a directory from the one the storage gives <see cref="WebDavClientSettings.UserName"/>.</summary>
    public Task<DirectoryTransferResult> UploadDirectoryAsync(Storage source, string sourcePath, string remoteDirectory, CancellationToken cancellationToken = default) =>
        UploadDirectoryAsync(Locate(source), sourcePath, remoteDirectory, cancellationToken);

    /// <summary>
    /// Downloads the contents of a remote directory into a local one, which is created if missing. Each file is replaced only
    /// once it has arrived whole. Links are skipped.
    /// </summary>
    /// <exception cref="PermissionDeniedException">A listed name is not safe; nothing was written.</exception>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        return DownloadTreeAsync(
            remoteDirectory,
            path =>
            {
                Directory.CreateDirectory(Local(path));
                return Task.CompletedTask;
            },
            path => TransferSink.ToFile(Local(path), _settings.KeepPartialDownloads),
            cancellationToken);

        // The path came through VirtualPath, so it holds no "..", separator or drive letter.
        string Local(VirtualPath path) => path.IsRoot ? localDirectory : Path.Combine(localDirectory, path.Value[1..]);
    }

    /// <summary>Downloads a remote directory into a storage location.</summary>
    /// <param name="remoteDirectory">The remote directory.</param>
    /// <param name="target">The store and directory.</param>
    /// <param name="targetPath">The directory under it; the location itself when empty.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PermissionDeniedException">A listed name is not safe for a storage target; nothing was written.</exception>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, StorageLocation target, string targetPath = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target.Store);
        VirtualPath top = DirectoryPath(targetPath);
        return DownloadTreeAsync(
            remoteDirectory,
            async path =>
            {
                VirtualPath directory = target.Root.Combine(top).Combine(path);
                if (!directory.IsRoot && await target.Store.StatAsync(directory, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
                {
                    await target.Store.CreateDirectoryAsync(directory, cancellationToken).ConfigureAwait(false);
                }
            },
            path => TransferSink.ToStorage(target, top.Combine(path), _settings.KeepPartialDownloads),
            cancellationToken);
    }

    /// <summary>Downloads a remote directory into the one the storage gives <see cref="WebDavClientSettings.UserName"/>.</summary>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath = "", CancellationToken cancellationToken = default) =>
        DownloadDirectoryAsync(remoteDirectory, Locate(target), targetPath, cancellationToken);

    private static VirtualPath DirectoryPath(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.Length == 0 ? VirtualPath.Root : VirtualPath.ParseRelative(path);
    }

    private async Task<DirectoryTransferResult> DownloadTreeAsync(
        string remoteDirectory,
        Func<VirtualPath, Task> makeDirectory,
        Func<VirtualPath, TransferSink> sinkFor,
        CancellationToken cancellationToken)
    {
        List<VirtualPath> directories = [];
        List<(RemoteEntry Entry, VirtualPath Path)> files = [];
        var pending = new Queue<(string Remote, VirtualPath Path, int Depth)>();
        pending.Enqueue((remoteDirectory, VirtualPath.Root, 0));
        while (pending.TryDequeue(out var next))
        {
            foreach (RemoteEntry entry in await ListAsync(next.Remote, cancellationToken).ConfigureAwait(false))
            {
                CheckTree(directories.Count + files.Count, next.Depth);

                // Every name is the server's; this refuses one that could lead anywhere but down.
                VirtualPath path = next.Path.Append(entry.Name);
                if (entry.IsDirectory)
                {
                    directories.Add(path);
                    pending.Enqueue((entry.Path, path, next.Depth + 1));
                }
                else
                {
                    files.Add((entry, path));
                }
            }
        }

        // Parents come before children: the walk was breadth first.
        await makeDirectory(VirtualPath.Root).ConfigureAwait(false);
        foreach (VirtualPath directory in directories)
        {
            await makeDirectory(directory).ConfigureAwait(false);
        }

        long bytes = await InParallelAsync(
            files,
            async file =>
            {
                TransferSink sink = sinkFor(file.Path);
                await using (sink.ConfigureAwait(false))
                {
                    return (await DownloadCoreAsync(Below(file.Entry.Path), file.Entry.Path, sink, resume: false, cancellationToken, file.Entry)
                        .ConfigureAwait(false)).BytesTransferred;
                }
            },
            cancellationToken).ConfigureAwait(false);
        return new DirectoryTransferResult(files.Count, directories.Count, bytes, 0);
    }

    private async Task<DirectoryTransferResult> UploadTreeAsync(Func<Task<LocalTree>> walk, string remoteDirectory, CancellationToken cancellationToken)
    {
        string[] top = Names(remoteDirectory);
        LocalTree tree = await walk().ConfigureAwait(false);

        // Refuse a bad name before anything is sent.
        foreach (string name in tree.Directories.Concat(tree.Files.Select(f => f.Name)))
        {
            Names(Join(remoteDirectory, name));
        }

        if (top.Length > 0)
        {
            await EnsureDirectoryAsync(remoteDirectory, cancellationToken).ConfigureAwait(false);
        }

        foreach (string name in tree.Directories)
        {
            await EnsureDirectoryAsync(Join(remoteDirectory, name), cancellationToken).ConfigureAwait(false);
        }

        long bytes = await InParallelAsync(
            tree.Files,
            async file => (await UploadAsync(file.Open(), Join(remoteDirectory, file.Name), resume: false, cancellationToken)
                .ConfigureAwait(false)).BytesTransferred,
            cancellationToken).ConfigureAwait(false);
        return new DirectoryTransferResult(tree.Files.Count, tree.Directories.Count, bytes, tree.Skipped);
    }

    private async Task EnsureDirectoryAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            await CreateDirectoryAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException) when (!cancellationToken.IsCancellationRequested)
        {
            if (await GetEntryAsync(path, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
            {
                throw;
            }
        }
    }

    private void CheckTree(int entries, int depth)
    {
        if (entries >= _settings.MaxListingEntries || depth >= _settings.MaxDirectoryDepth)
        {
            throw new LimitExceededException("The directory tree is too large or too deep.");
        }
    }

    private LocalTree WalkLocal(string top)
    {
        var tree = new LocalTree();
        var pending = new Queue<(DirectoryInfo Directory, string Name, int Depth)>();
        var start = new DirectoryInfo(top);
        if (!start.Exists)
        {
            throw new PathNotFoundException();
        }

        pending.Enqueue((start, "", 0));
        while (pending.TryDequeue(out var next))
        {
            foreach (FileSystemInfo entry in next.Directory.EnumerateFileSystemInfos())
            {
                CheckTree(tree.Directories.Count + tree.Files.Count, next.Depth);
                string name = Join(next.Name, entry.Name);
                if (entry.LinkTarget is not null)
                {
                    tree.Skipped++;
                }
                else if (entry is DirectoryInfo directory)
                {
                    tree.Directories.Add(name);
                    pending.Enqueue((directory, name, next.Depth + 1));
                }
                else
                {
                    string file = entry.FullName;
                    tree.Files.Add((name, () => TransferSource.FromFile(file)));
                }
            }
        }

        return tree;
    }

    private async Task<LocalTree> WalkStorageAsync(StorageLocation source, VirtualPath path, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source.Store);
        var tree = new LocalTree();
        VirtualPath top = source.Root.Combine(path);
        var pending = new Queue<(VirtualPath Directory, int Depth)>();
        pending.Enqueue((top, 0));
        while (pending.TryDequeue(out var next))
        {
            string? token = null;
            do
            {
                ListPage page = await source.Store.ListAsync(next.Directory, new ListRequest { ContinuationToken = token }, cancellationToken).ConfigureAwait(false);
                foreach (FileEntry entry in page.Entries)
                {
                    CheckTree(tree.Directories.Count + tree.Files.Count, next.Depth);
                    string name = entry.Path.RelativeTo(top).Value[1..];
                    if (entry.IsDirectory)
                    {
                        tree.Directories.Add(name);
                        pending.Enqueue((entry.Path, next.Depth + 1));
                    }
                    else
                    {
                        VirtualPath file = entry.Path.RelativeTo(source.Root);
                        tree.Files.Add((name, () => TransferSource.FromStorage(source, file)));
                    }
                }

                token = page.ContinuationToken;
            }
            while (token is not null);
        }

        return tree;
    }

    // After a failure no further file is started. Files under way are let finish.
    private async Task<long> InParallelAsync<T>(IReadOnlyList<T> items, Func<T, Task<long>> transfer, CancellationToken cancellationToken)
    {
        var queue = new ConcurrentQueue<T>(items);
        ExceptionDispatchInfo? failure = null;
        long bytes = 0;
        var workers = new Task[Math.Min(_settings.MaxConnections, items.Count)];
        for (int i = 0; i < workers.Length; i++)
        {
            workers[i] = WorkAsync();
        }

        await Task.WhenAll(workers).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        failure?.Throw();
        return bytes;

        async Task WorkAsync()
        {
            try
            {
                while (Volatile.Read(ref failure) is null && queue.TryDequeue(out T? item))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    long moved = await transfer(item).ConfigureAwait(false);
                    Interlocked.Add(ref bytes, moved);
                }
            }
            catch (Exception e)
            {
                Interlocked.CompareExchange(ref failure, ExceptionDispatchInfo.Capture(e), null);
            }
        }
    }

    private sealed class LocalTree
    {
        public List<string> Directories { get; } = [];

        public List<(string Name, Func<TransferSource> Open)> Files { get; } = [];

        public int Skipped { get; set; }
    }
}
