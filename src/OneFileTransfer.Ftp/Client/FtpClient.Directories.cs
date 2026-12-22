using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp.Client;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Ftp;

// Recursive transfers. Both directions read the whole source tree first, then make the directories, then move the files over
// up to MaxConnections connections. After a failure no further file is started; files already transferred stay.
public sealed partial class FtpClient
{
    /// <summary>Uploads the contents of a local directory into a remote one, which is created if missing. Links are skipped.</summary>
    public Task<DirectoryTransferResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        return UploadTreeAsync(() => Task.FromResult(SourceTree.Local(localDirectory, Limits)), remoteDirectory, cancellationToken);
    }

    /// <summary>Uploads a directory of a storage location.</summary>
    /// <param name="source">The store and directory.</param>
    /// <param name="sourcePath">The directory under it; an empty string is the whole location.</param>
    /// <param name="remoteDirectory">The remote directory, created if missing.</param>
    /// <param name="cancellationToken">Cancels.</param>
    public Task<DirectoryTransferResult> UploadDirectoryAsync(StorageLocation source, string sourcePath, string remoteDirectory, CancellationToken cancellationToken = default)
    {
        VirtualPath path = ClientPaths.Directory(sourcePath);
        return UploadTreeAsync(() => SourceTree.StorageAsync(source, path, Limits, cancellationToken), remoteDirectory, cancellationToken);
    }

    /// <summary>Uploads a directory from the one the storage gives this client's user name.</summary>
    public Task<DirectoryTransferResult> UploadDirectoryAsync(Storage source, string sourcePath, string remoteDirectory, CancellationToken cancellationToken = default) =>
        UploadDirectoryAsync(Locate(source), sourcePath, remoteDirectory, cancellationToken);

    /// <summary>
    /// Downloads the contents of a remote directory into a local one, which is created if missing. Each file is replaced only
    /// once it has arrived whole. Links are skipped.
    /// </summary>
    /// <exception cref="PermissionDeniedException">A listed name is not safe; nothing was written.</exception>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory, CancellationToken cancellationToken = default) =>
        DownloadTreeAsync(remoteDirectory, DownloadDestination.Local(localDirectory, _settings.KeepPartialDownloads), cancellationToken);

    /// <summary>Downloads a remote directory into a storage location.</summary>
    /// <param name="remoteDirectory">The remote directory.</param>
    /// <param name="target">The store and directory.</param>
    /// <param name="targetPath">The directory under it; the location itself when empty.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PermissionDeniedException">A listed name is not safe for a storage target; nothing was written.</exception>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, StorageLocation target, string targetPath = "", CancellationToken cancellationToken = default) =>
        DownloadTreeAsync(
            remoteDirectory,
            DownloadDestination.Storage(target, targetPath, _settings.KeepPartialDownloads, cancellationToken),
            cancellationToken);

    /// <summary>Downloads a remote directory into the one the storage gives this client's user name.</summary>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath = "", CancellationToken cancellationToken = default) =>
        DownloadDirectoryAsync(remoteDirectory, Locate(target), targetPath, cancellationToken);

    private TreeLimits Limits => new(_settings.MaxListingEntries, _settings.MaxDirectoryDepth);

    private Task<DirectoryTransferResult> DownloadTreeAsync(string remoteDirectory, DownloadDestination destination, CancellationToken cancellationToken)
    {
        FtpConnection.CheckArgument(remoteDirectory);
        return LockedAsync(
            () => RemoteTree.DownloadAsync(
                remoteDirectory,
                Limits,
                directory => ListCoreAsync(_connection, directory, cancellationToken),
                FtpConnection.CheckArgument,
                destination,
                files => InParallelAsync(
                    files,
                    async (connection, file) =>
                    {
                        TransferSink sink = destination.Sink(file.Path);
                        await using (sink.ConfigureAwait(false))
                        {
                            return (await DownloadCoreAsync(connection, file.Entry.Path, sink, resume: false, cancellationToken).ConfigureAwait(false)).BytesTransferred;
                        }
                    },
                    cancellationToken)),
            cancellationToken);
    }

    private Task<DirectoryTransferResult> UploadTreeAsync(Func<Task<SourceTree>> walk, string remoteDirectory, CancellationToken cancellationToken)
    {
        FtpConnection.CheckArgument(remoteDirectory);
        return LockedAsync(
            async () => await (await walk().ConfigureAwait(false)).UploadAsync(
                remoteDirectory,
                FtpConnection.CheckArgument,
                directory => EnsureDirectoryAsync(directory, cancellationToken),
                files => InParallelAsync(
                    files,
                    async (connection, file) =>
                    {
                        TransferSource source = file.Open();
                        await using (source.ConfigureAwait(false))
                        {
                            string remote = ClientPaths.Join(remoteDirectory, file.Name);
                            return (await UploadCoreAsync(connection, source, remote, resume: false, cancellationToken).ConfigureAwait(false)).BytesTransferred;
                        }
                    },
                    cancellationToken)).ConfigureAwait(false),
            cancellationToken);
    }

    private async Task EnsureDirectoryAsync(string path, CancellationToken cancellationToken)
    {
        FtpReply reply = await _connection.CommandAsync("MKD", path, cancellationToken).ConfigureAwait(false);
        if (!reply.IsCompletion && await GetEntryCoreAsync(_connection, path, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
        {
            FileTransferException refusal = reply.ToException("MKD");
            throw await ExplainAsync(_connection, refusal, Refused.Create, path, cancellationToken).ConfigureAwait(false) ?? refusal;
        }
    }

    // The first worker uses the client's own connection; the others open one, and drop out if the server will not have them.
    private Task<long> InParallelAsync<T>(IReadOnlyList<T> items, Func<FtpConnection, T, Task<long>> transfer, CancellationToken cancellationToken) =>
        ParallelTransfers.RunAsync(
            items,
            _settings.MaxConnections,
            async first =>
            {
                if (first)
                {
                    return _connection;
                }

                try
                {
                    return await FtpConnection.ConnectAsync(_settings, cancellationToken).ConfigureAwait(false);
                }
                catch (FileTransferException)
                {
                    return null;
                }
            },
            transfer,
            (connection, first) => first ? default : connection.DisposeAsync(),
            cancellationToken);
}
