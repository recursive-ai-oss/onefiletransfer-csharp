using System.Collections.Concurrent;
using System.Runtime.ExceptionServices;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Clients;

// What the protocol clients do the same way. Each client package compiles this file into itself, so that nothing here is
// public and no package depends on the internals of another.

/// <summary>Paths, on both sides of a transfer.</summary>
internal static class ClientPaths
{
    /// <summary>A name below a remote directory.</summary>
    public static string Join(string directory, string name) =>
        directory.Length == 0 ? name : directory[^1] == '/' ? directory + name : $"{directory}/{name}";

    /// <summary>Where a downloaded file goes in a storage location: the path asked for, or else the remote file's name.</summary>
    public static VirtualPath Target(string remotePath, string? targetPath)
    {
        ArgumentNullException.ThrowIfNull(remotePath);
        return targetPath is null
            ? VirtualPath.Root.Append(remotePath[(remotePath.LastIndexOf('/') + 1)..])
            : VirtualPath.ParseRelative(targetPath);
    }

    /// <summary>A directory below a storage location; an empty string is the location itself.</summary>
    public static VirtualPath Directory(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.Length == 0 ? VirtualPath.Root : VirtualPath.ParseRelative(path);
    }
}

/// <summary>The most files and directories together, and the most levels, that a recursive transfer takes on.</summary>
internal readonly record struct TreeLimits(int MaxEntries, int MaxDepth)
{
    public void Check(int entries, int depth)
    {
        if (entries >= MaxEntries || depth >= MaxDepth)
        {
            throw new LimitExceededException("The directory tree is too large or too deep.");
        }
    }
}

/// <summary>What is to be uploaded: directory and file names relative to the top, parents before their children.</summary>
internal sealed class SourceTree
{
    public List<string> Directories { get; } = [];

    public List<(string Name, Func<TransferSource> Open)> Files { get; } = [];

    public int Skipped { get; private set; }

    public static SourceTree Local(string top, TreeLimits limits)
    {
        var tree = new SourceTree();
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
                limits.Check(tree.Directories.Count + tree.Files.Count, next.Depth);
                string name = ClientPaths.Join(next.Name, entry.Name);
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

    public static async Task<SourceTree> StorageAsync(StorageLocation source, VirtualPath path, TreeLimits limits, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source.Store);
        var tree = new SourceTree();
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
                    limits.Check(tree.Directories.Count + tree.Files.Count, next.Depth);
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

    /// <summary>
    /// Makes the directories, the top one first, then sends the files. <paramref name="check"/> throws for a remote path the
    /// client will not send, and is asked about every one before anything is sent.
    /// </summary>
    public async Task<DirectoryTransferResult> UploadAsync(
        string remoteDirectory,
        Action<string> check,
        Func<string, Task> ensureDirectory,
        Func<IReadOnlyList<(string Name, Func<TransferSource> Open)>, Task<long>> send)
    {
        check(remoteDirectory);
        foreach (string name in Directories)
        {
            check(ClientPaths.Join(remoteDirectory, name));
        }

        foreach ((string name, _) in Files)
        {
            check(ClientPaths.Join(remoteDirectory, name));
        }

        if (remoteDirectory.TrimEnd('/').Length > 0)
        {
            await ensureDirectory(remoteDirectory).ConfigureAwait(false);
        }

        foreach (string name in Directories)
        {
            await ensureDirectory(ClientPaths.Join(remoteDirectory, name)).ConfigureAwait(false);
        }

        long bytes = await send(Files).ConfigureAwait(false);
        return new DirectoryTransferResult(Files.Count, Directories.Count, bytes, Skipped);
    }
}

/// <summary>A remote directory as read: what is to be downloaded, under paths that are safe to create.</summary>
internal static class RemoteTree
{
    /// <summary>
    /// Reads the whole tree first, so that a name that cannot be used stops the transfer before anything is written, then
    /// makes the directories and fetches the files.
    /// </summary>
    public static async Task<DirectoryTransferResult> DownloadAsync(
        string remoteDirectory,
        TreeLimits limits,
        Func<string, Task<IReadOnlyList<RemoteEntry>>> list,
        Action<string> check,
        DownloadDestination destination,
        Func<IReadOnlyList<(RemoteEntry Entry, VirtualPath Path)>, Task<long>> fetch)
    {
        check(remoteDirectory);
        List<VirtualPath> directories = [];
        List<(RemoteEntry Entry, VirtualPath Path)> files = [];
        int skipped = 0;
        var pending = new Queue<(string Remote, VirtualPath Path, int Depth)>();
        pending.Enqueue((remoteDirectory, VirtualPath.Root, 0));
        while (pending.TryDequeue(out var next))
        {
            foreach (RemoteEntry entry in await list(next.Remote).ConfigureAwait(false))
            {
                limits.Check(directories.Count + files.Count, next.Depth);

                // Every name is the server's; this refuses one that could lead anywhere but down.
                VirtualPath path = next.Path.Append(entry.Name);
                check(entry.Path);
                switch (entry.Kind)
                {
                    case RemoteEntryKind.File:
                        files.Add((entry, path));
                        break;
                    case RemoteEntryKind.Directory:
                        directories.Add(path);
                        pending.Enqueue((entry.Path, path, next.Depth + 1));
                        break;
                    default:
                        skipped++;
                        break;
                }
            }
        }

        // Parents come before children: the walk was breadth first.
        await destination.MakeDirectory(VirtualPath.Root).ConfigureAwait(false);
        foreach (VirtualPath directory in directories)
        {
            await destination.MakeDirectory(directory).ConfigureAwait(false);
        }

        long bytes = await fetch(files).ConfigureAwait(false);
        return new DirectoryTransferResult(files.Count, directories.Count, bytes, skipped);
    }
}

/// <summary>Where a downloaded tree goes. The paths given to it are relative to its top.</summary>
internal sealed record DownloadDestination(Func<VirtualPath, Task> MakeDirectory, Func<VirtualPath, TransferSink> Sink)
{
    public static DownloadDestination Local(string top, bool keepPartial)
    {
        ArgumentException.ThrowIfNullOrEmpty(top);

        // The path came through VirtualPath, so it holds no "..", separator or drive letter.
        string At(VirtualPath path) => path.IsRoot ? top : Path.Combine(top, path.Value[1..]);
        return new(
            path =>
            {
                System.IO.Directory.CreateDirectory(At(path));
                return Task.CompletedTask;
            },
            path => TransferSink.ToFile(At(path), keepPartial));
    }

    public static DownloadDestination Storage(StorageLocation target, string targetPath, bool keepPartial, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target.Store);
        VirtualPath top = ClientPaths.Directory(targetPath);
        return new(
            async path =>
            {
                VirtualPath directory = target.Root.Combine(top).Combine(path);
                if (!directory.IsRoot && await target.Store.StatAsync(directory, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
                {
                    await target.Store.CreateDirectoryAsync(directory, cancellationToken).ConfigureAwait(false);
                }
            },
            path => TransferSink.ToStorage(target, top.Combine(path), keepPartial));
    }
}

internal static class ParallelTransfers
{
    /// <summary>
    /// Moves the items with up to <paramref name="workers"/> at once and returns the bytes moved. Each worker gets a connection
    /// from <paramref name="open"/>, and drops out if that gives none. After a failure no further item is started. Those under
    /// way are let finish: cutting them off would leave partial files behind and can cost their connections.
    /// </summary>
    public static async Task<long> RunAsync<T, TConnection>(
        IReadOnlyList<T> items,
        int workers,
        Func<bool, Task<TConnection?>> open,
        Func<TConnection, T, Task<long>> transfer,
        Func<TConnection, bool, ValueTask> close,
        CancellationToken cancellationToken)
        where TConnection : class
    {
        var queue = new ConcurrentQueue<T>(items);
        ExceptionDispatchInfo? failure = null;
        long bytes = 0;
        var running = new Task[Math.Min(workers, items.Count)];
        for (int i = 0; i < running.Length; i++)
        {
            running[i] = WorkAsync(first: i == 0);
        }

        await Task.WhenAll(running).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        failure?.Throw();
        return bytes;

        async Task WorkAsync(bool first)
        {
            TConnection? connection = null;
            try
            {
                connection = await open(first).ConfigureAwait(false);
                while (connection is not null && Volatile.Read(ref failure) is null && queue.TryDequeue(out T? item))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    long moved = await transfer(connection, item).ConfigureAwait(false);
                    Interlocked.Add(ref bytes, moved);
                }
            }
            catch (Exception e)
            {
                Interlocked.CompareExchange(ref failure, ExceptionDispatchInfo.Capture(e), null);
            }
            finally
            {
                if (connection is not null)
                {
                    await close(connection, first).ConfigureAwait(false);
                }
            }
        }
    }
}
