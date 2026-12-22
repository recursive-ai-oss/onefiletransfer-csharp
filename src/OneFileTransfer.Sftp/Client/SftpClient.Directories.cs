using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sftp;

// Recursive transfers. Both directions read the whole source tree first, then make the directories, then move the files.
// One file is under way at a time: there is one connection, and its requests are already pipelined. The first failure ends
// the transfer; files already transferred stay.
public sealed partial class SftpClient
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

    /// <summary>Uploads a directory from the one the storage gives <see cref="SftpClientSettings.UserName"/>.</summary>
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

    /// <summary>Downloads a remote directory into the one the storage gives <see cref="SftpClientSettings.UserName"/>.</summary>
    public Task<DirectoryTransferResult> DownloadDirectoryAsync(string remoteDirectory, Storage target, string targetPath = "", CancellationToken cancellationToken = default) =>
        DownloadDirectoryAsync(remoteDirectory, Locate(target), targetPath, cancellationToken);

    private TreeLimits Limits => new(_settings.MaxListingEntries, _settings.MaxDirectoryDepth);

    private Task<DirectoryTransferResult> DownloadTreeAsync(string remoteDirectory, DownloadDestination destination, CancellationToken cancellationToken) =>
        RemoteTree.DownloadAsync(
            remoteDirectory,
            Limits,
            directory => ListAsync(directory, cancellationToken),
            CheckPath,
            destination,
            files => InTurnAsync(
                files,
                async file => (await DownloadAsync(file.Entry.Path, destination.Sink(file.Path), resume: false, cancellationToken).ConfigureAwait(false))
                    .BytesTransferred,
                cancellationToken));

    private async Task<DirectoryTransferResult> UploadTreeAsync(Func<Task<SourceTree>> walk, string remoteDirectory, CancellationToken cancellationToken)
    {
        CheckPath(remoteDirectory);
        SourceTree tree = await walk().ConfigureAwait(false);
        return await tree.UploadAsync(
            remoteDirectory,
            CheckPath,
            directory => EnsureDirectoryAsync(directory, cancellationToken),
            files => InTurnAsync(
                files,
                async file => (await UploadAsync(file.Open(), ClientPaths.Join(remoteDirectory, file.Name), resume: false, cancellationToken)
                    .ConfigureAwait(false)).BytesTransferred,
                cancellationToken)).ConfigureAwait(false);
    }

    private Task<long> InTurnAsync<T>(IReadOnlyList<T> items, Func<T, Task<long>> transfer, CancellationToken cancellationToken) =>
        ParallelTransfers.RunAsync(
            items,
            workers: 1,
            _ => Task.FromResult<SftpClient?>(this),
            (_, item) => transfer(item),
            (_, _) => default,
            cancellationToken);

    private async Task EnsureDirectoryAsync(string path, CancellationToken cancellationToken)
    {
        try
        {
            await CreateDirectoryAsync(path, cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException) when (!cancellationToken.IsCancellationRequested && IsConnected)
        {
            if (await GetEntryAsync(path, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
            {
                throw;
            }
        }
    }
}
