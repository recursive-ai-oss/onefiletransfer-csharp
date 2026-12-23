using System.Buffers;
using System.Globalization;
using System.Text;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Ftp.Client;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Ftp;

/// <summary>
/// An FTP and FTPS client. Remote paths are strings as the server knows them, relative ones taken from the login directory.
/// </summary>
/// <remarks>
/// <para>
/// Calls on one client run one after another. A recursive transfer opens further connections of its own.
/// </para>
/// <para>
/// Failures are <see cref="FileTransferException"/> types carrying the server's reply code where there is one. A name holding
/// CR, LF or NUL is refused with <see cref="PermissionDeniedException"/> before anything is sent. After a cancelled or failed
/// call the client is either usable or closed (<see cref="IsConnected"/>); a closed one stays closed.
/// </para>
/// </remarks>
public sealed partial class FtpClient : IAsyncDisposable
{
    private const int BlockBytes = 128 * 1024;
    private const int MaxListingLineBytes = 8 * 1024;

    private readonly FtpClientSettings _settings;
    private readonly FtpConnection _connection;
    private readonly SemaphoreSlim _gate = new(1, 1);

    private FtpClient(FtpClientSettings settings, FtpConnection connection)
    {
        _settings = settings;
        _connection = connection;
    }

    /// <summary>False once the control connection is closed, after which every call fails.</summary>
    public bool IsConnected => !_connection.IsClosed;

    /// <summary>Connects with explicit TLS on port 21, checking the server's certificate, and logs in.</summary>
    /// <exception cref="AuthenticationFailedException">The certificate was not accepted, or the login was refused.</exception>
    /// <exception cref="TransferProtocolException">The server cannot be reached, will not do TLS, or broke the protocol.</exception>
    public static Task<FtpClient> ConnectAsync(string host, string userName, string password, CancellationToken cancellationToken = default) =>
        ConnectAsync(new FtpClientSettings { Host = host, UserName = userName, Password = password }, cancellationToken);

    /// <summary>Connects and logs in.</summary>
    /// <exception cref="AuthenticationFailedException">The certificate was not accepted, or the login was refused.</exception>
    /// <exception cref="TransferProtocolException">The server cannot be reached, will not do TLS, or broke the protocol.</exception>
    public static async Task<FtpClient> ConnectAsync(FtpClientSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentException.ThrowIfNullOrEmpty(settings.Host);
        ArgumentOutOfRangeException.ThrowIfLessThan(settings.MaxConnections, 1);
        return new FtpClient(settings, await FtpConnection.ConnectAsync(settings, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>
    /// The entries of a directory, the working directory by default. It uses <c>MLSD</c> where the server has it and <c>LIST</c>
    /// otherwise, whose times are approximate.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no such directory.</exception>
    /// <exception cref="PermissionDeniedException">The server listed a name that is not a single name, such as <c>../x</c>.</exception>
    /// <exception cref="LimitExceededException">The listing is larger than the settings allow.</exception>
    public Task<IReadOnlyList<RemoteEntry>> ListAsync(string directory = "", CancellationToken cancellationToken = default)
    {
        FtpConnection.CheckArgument(directory);
        return LockedAsync(
            () => ExplainedAsync(_connection, Refused.List, directory, () => ListCoreAsync(_connection, directory, cancellationToken), cancellationToken),
            cancellationToken);
    }

    /// <summary>One file or directory, or null if the server shows none at the path.</summary>
    public Task<RemoteEntry?> GetEntryAsync(string path, CancellationToken cancellationToken = default)
    {
        FtpConnection.CheckArgument(path);
        return LockedAsync(() => GetEntryCoreAsync(_connection, path, cancellationToken), cancellationToken);
    }

    /// <summary>Deletes a file.</summary>
    /// <exception cref="PathNotFoundException">There is no such file, or the server will not say whether there is.</exception>
    /// <exception cref="PathConflictException">It is a directory.</exception>
    public Task DeleteFileAsync(string path, CancellationToken cancellationToken = default) =>
        SimpleAsync("DELE", Refused.Delete, path, cancellationToken);

    /// <summary>Deletes an empty directory.</summary>
    /// <exception cref="PathNotFoundException">There is no such directory, or the server will not say whether there is.</exception>
    /// <exception cref="PathConflictException">It is not empty, or not a directory.</exception>
    public Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        SimpleAsync("RMD", Refused.RemoveDirectory, path, cancellationToken);

    /// <summary>Creates a directory. Its parent must exist.</summary>
    /// <exception cref="PathConflictException">Something is already there.</exception>
    /// <exception cref="PathNotFoundException">The parent is missing, or the server will not say what is there.</exception>
    public Task CreateDirectoryAsync(string path, CancellationToken cancellationToken = default) =>
        SimpleAsync("MKD", Refused.Create, path, cancellationToken);

    /// <summary>Renames or moves a file or directory. An existing target is not replaced.</summary>
    /// <exception cref="PathConflictException">Something is already at the new path.</exception>
    public Task RenameAsync(string path, string newPath, CancellationToken cancellationToken = default) =>
        RenameAsync(path, newPath, overwrite: false, cancellationToken);

    /// <summary>Renames or moves a file or directory.</summary>
    /// <param name="path">What to rename.</param>
    /// <param name="newPath">The new path.</param>
    /// <param name="overwrite">
    /// Let the server replace what is at the new path; whether it does is its choice. When false the client looks first: FTP
    /// cannot state the condition, so something made there in between, or hidden from this user, can still be replaced.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PathConflictException">Something is at the new path and was not to be replaced, or the server would not.</exception>
    public Task RenameAsync(string path, string newPath, bool overwrite, CancellationToken cancellationToken = default)
    {
        FtpConnection.CheckArgument(path);
        FtpConnection.CheckArgument(newPath);
        return LockedAsync(
            async () =>
            {
                if (!overwrite && await GetEntryCoreAsync(_connection, newPath, cancellationToken).ConfigureAwait(false) is not null)
                {
                    throw new PathConflictException("Something is already at the new path.");
                }

                await ExplainedAsync(
                    _connection,
                    Refused.RenameFrom,
                    path,
                    async () =>
                    {
                        FtpReply from = await _connection.CommandAsync("RNFR", path, cancellationToken).ConfigureAwait(false);
                        return from.Code == 350 ? from : throw from.ToException("RNFR");
                    },
                    cancellationToken).ConfigureAwait(false);
                return await ExplainedAsync(
                    _connection,
                    Refused.Create,
                    newPath,
                    () => _connection.ExpectAsync("RNTO", newPath, cancellationToken),
                    cancellationToken).ConfigureAwait(false);
            },
            cancellationToken);
    }

    /// <summary>Downloads a file into a stream. A failed download leaves what had arrived in the stream.</summary>
    public Task<TransferResult> DownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStream(destination), resume: false, cancellationToken);

    /// <summary>Downloads a file to a local path. The path is replaced only once the whole file has arrived.</summary>
    public Task<TransferResult> DownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToFile(localPath, _settings.KeepPartialDownloads), resume: false, cancellationToken);

    /// <summary>
    /// Downloads a file into a storage location. It appears there only once it has arrived whole.
    /// </summary>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="target">The store and directory.</param>
    /// <param name="targetPath">The path under that directory; the remote file's name when null.</param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PermissionDeniedException">The name is not safe for a storage target.</exception>
    public Task<TransferResult> DownloadAsync(string remotePath, StorageLocation target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStorage(target, ClientPaths.Target(remotePath, targetPath), _settings.KeepPartialDownloads), resume: false, cancellationToken);

    /// <summary>
    /// Downloads a file into storage, in the place the storage names for a client (for example
    /// <c>Storage.Local("incoming")</c> is that directory itself; <c>{user}</c> in a template stands for this client's user name).
    /// </summary>
    public Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, Locate(target), targetPath, cancellationToken);

    /// <summary>Downloads a file into a sink, which this call disposes. The other download methods are shorthands for this one.</summary>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="sink">Where it goes.</param>
    /// <param name="resume">
    /// Continue where the sink's earlier partial download stopped. The copy is carried on if the remote file still has the
    /// size and modification time it had when the copy was begun, and taken from the start if either differs. With no such
    /// record, a partial copy of up to <see cref="FtpClientSettings.MaxResumeCheckBytes"/> is fetched again and a longer one
    /// is carried on with <see cref="TransferResult.ContentNotCompared"/> set.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="TransferProtocolException">The file did not arrive whole.</exception>
    /// <exception cref="LimitExceededException">The file is larger than <see cref="FtpClientSettings.MaxFileBytes"/>.</exception>
    public async Task<TransferResult> DownloadAsync(string remotePath, TransferSink sink, bool resume = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sink);
        await using (sink.ConfigureAwait(false))
        {
            FtpConnection.CheckArgument(remotePath);
            return await LockedAsync(() => DownloadCoreAsync(_connection, remotePath, sink, resume, cancellationToken), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Continues a download into a stream that already holds the start of the file, from its beginning.</summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStream(destination), resume: true, cancellationToken);

    /// <summary>Continues a download from <c>&lt;localPath&gt;.partial</c>, or starts one that leaves it there if it breaks.</summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToFile(localPath, keepPartial: true), resume: true, cancellationToken);

    /// <summary>
    /// Continues a suspended download into a storage location, or starts one that is suspended if it breaks. On a store that
    /// cannot resume, it downloads the whole file.
    /// </summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, StorageLocation target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, TransferSink.ToStorage(target, ClientPaths.Target(remotePath, targetPath), keepPartial: true), resume: true, cancellationToken);

    /// <summary>Like the storage location form, in the place the storage names for a client.</summary>
    public Task<TransferResult> ResumeDownloadAsync(string remotePath, Storage target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        ResumeDownloadAsync(remotePath, Locate(target), targetPath, cancellationToken);

    /// <summary>
    /// Uploads a stream from its current position, replacing any file. A broken upload can leave a partial file on the server:
    /// FTP cannot take it back.
    /// </summary>
    public Task<TransferResult> UploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStream(source), remotePath, resume: false, cancellationToken);

    /// <summary>Uploads a local file.</summary>
    public Task<TransferResult> UploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromFile(localPath), remotePath, resume: false, cancellationToken);

    /// <summary>Uploads a file from a storage location.</summary>
    public Task<TransferResult> UploadAsync(StorageLocation source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStorage(source, VirtualPath.ParseRelative(sourcePath)), remotePath, resume: false, cancellationToken);

    /// <summary>Uploads a file from the place the storage names for a client.</summary>
    public Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(Locate(source), sourcePath, remotePath, cancellationToken);

    /// <summary>Uploads from a source, which this call disposes. The other upload methods are shorthands for this one.</summary>
    /// <param name="source">What to send.</param>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="resume">
    /// Send only what the server's file is short of. It trusts that the file there is the start of the source. Where the server
    /// will not carry on, because it no longer has the cut upload, the whole file is sent again (the result's
    /// <c>StartOffset</c> is then 0) if that loses nothing: the source can be read again, and there is no file at the path or it
    /// is the start of the source, which is checked by reading it. Otherwise nothing is replaced and the call fails.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="TransferProtocolException">The server did not end up with a file of the size sent.</exception>
    /// <exception cref="PathConflictException">The server will not carry on, and the file there could not be replaced safely.</exception>
    public async Task<TransferResult> UploadAsync(TransferSource source, string remotePath, bool resume = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        await using (source.ConfigureAwait(false))
        {
            FtpConnection.CheckArgument(remotePath);
            return await LockedAsync(() => UploadCoreAsync(_connection, source, remotePath, resume, cancellationToken), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Completes an upload of a stream whose start the server already has.</summary>
    public Task<TransferResult> ResumeUploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStream(source), remotePath, resume: true, cancellationToken);

    /// <summary>Completes an upload of a local file.</summary>
    public Task<TransferResult> ResumeUploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromFile(localPath), remotePath, resume: true, cancellationToken);

    /// <summary>Completes an upload of a file from a storage location.</summary>
    public Task<TransferResult> ResumeUploadAsync(StorageLocation source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(TransferSource.FromStorage(source, VirtualPath.ParseRelative(sourcePath)), remotePath, resume: true, cancellationToken);

    /// <summary>Completes an upload of a file from the place the storage names for a client.</summary>
    public Task<TransferResult> ResumeUploadAsync(Storage source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        ResumeUploadAsync(Locate(source), sourcePath, remotePath, cancellationToken);

    /// <summary>Says goodbye and closes the connection.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_gate.Wait(0))
        {
            try
            {
                await _connection.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                _gate.Release();
            }
        }
        else
        {
            _connection.Close(); // A call is running; it fails.
        }
    }

    private StorageLocation Locate(Storage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        return storage.ResolveForClient(_settings.UserName);
    }

    private async Task<T> LockedAsync<T>(Func<Task<T>> action, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await action().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private Task<FtpReply> SimpleAsync(string verb, Refused what, string path, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        FtpConnection.CheckArgument(path);
        return LockedAsync(
            () => ExplainedAsync(_connection, what, path, () => _connection.ExpectAsync(verb, path, cancellationToken), cancellationToken),
            cancellationToken);
    }

    private Task<TransferResult> DownloadCoreAsync(FtpConnection connection, string remotePath, TransferSink sink, bool resume, CancellationToken cancellationToken) =>
        ExplainedAsync(connection, Refused.Download, remotePath, () => RetrieveAsync(connection, remotePath, sink, resume, cancellationToken), cancellationToken);

    private async Task<TransferResult> RetrieveAsync(
        FtpConnection connection,
        string remotePath,
        TransferSink sink,
        bool resume,
        CancellationToken cancellationToken,
        bool report = true)
    {
        long? size = await connection.TrySizeAsync(remotePath, cancellationToken).ConfigureAwait(false);
        if (size > _settings.MaxFileBytes)
        {
            throw new LimitExceededException("The file is larger than the client accepts.");
        }

        // The modification time tells one version of the file from another of the same size (RFC 3659 section 3). It costs a
        // round trip, so it is asked for only where a partial copy is or may be left to continue.
        DateTimeOffset? modified = resume || sink.KeepsPartial
            ? await connection.TryModifiedAsync(remotePath, cancellationToken).ConfigureAwait(false)
            : null;
        (long offset, bool notCompared) = await sink
            .BeginDownloadAsync(resume, "ftp " + remotePath, size, modified, _settings.MaxResumeCheckBytes, cancellationToken)
            .ConfigureAwait(false);
        long received = 0;
        if (offset == 0 || offset != size)
        {
            await connection.TransferAsync(
                "RETR",
                remotePath,
                offset,
                upload: false,
                async channel =>
                {
                    byte[] buffer = ArrayPool<byte>.Shared.Rent(BlockBytes);
                    try
                    {
                        int read;
                        while ((read = await channel.ReadAsync(buffer).ConfigureAwait(false)) > 0)
                        {
                            received += read;
                            if (offset + received > _settings.MaxFileBytes)
                            {
                                throw new LimitExceededException("The file is larger than the client accepts.");
                            }

                            await sink.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                            if (report)
                            {
                                _settings.Progress?.Report(new TransferProgress(remotePath, offset + received, size));
                            }
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(buffer);
                    }
                },
                cancellationToken).ConfigureAwait(false);
        }

        // TLS and TCP both let a cut connection look like the end of the file; the size does not.
        if (size is { } expected && offset + received != expected)
        {
            throw new TransferProtocolException("The file did not arrive whole.");
        }

        FileEntry? stored = await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new TransferResult(remotePath, received, offset) { Stored = stored, ContentNotCompared = notCompared, LengthNotConfirmed = size is null };
    }

    private Task<TransferResult> UploadCoreAsync(FtpConnection connection, TransferSource source, string remotePath, bool resume, CancellationToken cancellationToken) =>
        ExplainedAsync(connection, Refused.Upload, remotePath, () => StoreAsync(connection, source, remotePath, resume, cancellationToken), cancellationToken);

    private async Task<TransferResult> StoreAsync(FtpConnection connection, TransferSource source, string remotePath, bool resume, CancellationToken cancellationToken)
    {
        long? length = await source.GetLengthAsync(cancellationToken).ConfigureAwait(false);
        long offset = 0;
        if (resume)
        {
            long there = await connection.TrySizeAsync(remotePath, cancellationToken).ConfigureAwait(false) ?? 0;
            offset = there > length ? 0 : there;
            if (offset > 0 && offset == length)
            {
                await FinishCutUploadAsync(connection, remotePath, offset, cancellationToken).ConfigureAwait(false);
                return await CheckUnsentAsync(connection, source, new TransferResult(remotePath, 0, offset), cancellationToken).ConfigureAwait(false);
            }
        }

        await source.OpenAsync(offset, cancellationToken).ConfigureAwait(false);
        if (offset == 0)
        {
            return await SendFileAsync(connection, source, remotePath, "STOR", 0, length, cancellationToken).ConfigureAwait(false);
        }

        // REST before STOR (RFC 3659 section 5) says where the data goes, so a server that no longer has the cut upload can
        // refuse. APPE cannot say it, and would add the rest of the file to whatever is there now.
        if (connection.HasFeature("REST"))
        {
            try
            {
                return await SendFileAsync(connection, source, remotePath, "STOR", offset, length, cancellationToken).ConfigureAwait(false);
            }
            catch (FileTransferException refusal) when (refusal.ReplyCode is 550 && !connection.IsClosed)
            {
                return await StartOverAsync(connection, source, remotePath, length, refusal, cancellationToken).ConfigureAwait(false);
            }
            catch (FileTransferException refusal) when (refusal.ReplyCode is 451 or 500 or 501 or 502 or 504 or 554 && !connection.IsClosed)
            {
                // The server does not take REST for an upload; nothing was sent.
            }
        }

        try
        {
            return await SendFileAsync(connection, source, remotePath, "APPE", offset, length, cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException refusal) when (refusal.ReplyCode is 550 && !connection.IsClosed)
        {
            return await StartOverAsync(connection, source, remotePath, length, refusal, cancellationToken).ConfigureAwait(false);
        }
    }

    // A server that keeps cut uploads gives the kept length as the size, even when every byte had arrived and only the end of
    // the transfer was lost: the file is then not stored yet. Appending nothing finishes it, and changes no finished file. A
    // server that refuses the command has nothing to finish.
    private static async Task FinishCutUploadAsync(FtpConnection connection, string remotePath, long length, CancellationToken cancellationToken)
    {
        bool accepted = false;
        try
        {
            await connection.TransferAsync(
                "APPE",
                remotePath,
                offset: 0,
                upload: true,
                _ =>
                {
                    accepted = true;
                    return Task.CompletedTask;
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException e) when (!accepted && e.ReplyCode >= 500 && !connection.IsClosed)
        {
            return;
        }

        if (await connection.TrySizeAsync(remotePath, cancellationToken).ConfigureAwait(false) is { } stored && stored != length)
        {
            throw new TransferProtocolException("The server's file is not the size that was sent.");
        }
    }

    private Task<TransferResult> CheckUnsentAsync(FtpConnection connection, TransferSource source, TransferResult result, CancellationToken cancellationToken) =>
        TransferSink.StartCheck.UnsentAsync(
            result,
            source,
            _settings.MaxResumeCheckBytes,
            check => RetrieveAsync(connection, result.RemotePath, check, resume: false, cancellationToken, report: false));

    // Sends the whole file instead, where that loses nothing: there is no file, or it is the start of the source.
    private async Task<TransferResult> StartOverAsync(
        FtpConnection connection,
        TransferSource source,
        string remotePath,
        long? length,
        FileTransferException refusal,
        CancellationToken cancellationToken)
    {
        if (!source.CanRewind)
        {
            throw TransferSink.StartCheck.Refused(refusal);
        }

        if (await connection.TrySizeAsync(remotePath, cancellationToken).ConfigureAwait(false) is { } there and > 0)
        {
            var check = new TransferSink.StartCheck(source);
            if (there <= length)
            {
                await RetrieveAsync(connection, remotePath, check, resume: false, cancellationToken, report: false).ConfigureAwait(false);
            }

            if (!(there <= length) || !check.Matches)
            {
                throw TransferSink.StartCheck.Refused(refusal);
            }
        }

        await source.OpenAsync(0, cancellationToken).ConfigureAwait(false);
        return await SendFileAsync(connection, source, remotePath, "STOR", 0, length, cancellationToken).ConfigureAwait(false);
    }

    // Sends the source, already open at the offset. A refusal before any data leaves the source untouched.
    private async Task<TransferResult> SendFileAsync(
        FtpConnection connection,
        TransferSource source,
        string remotePath,
        string verb,
        long offset,
        long? length,
        CancellationToken cancellationToken)
    {
        long sent = 0;
        bool sourceRead = false;
        await connection.TransferAsync(
            verb,
            remotePath,
            offset: verb == "APPE" ? 0 : offset,
            upload: true,
            async channel =>
            {
                byte[] buffer = ArrayPool<byte>.Shared.Rent(BlockBytes);
                try
                {
                    int read;
                    sourceRead = true;
                    while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                    {
                        await channel.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                        sent += read;
                        _settings.Progress?.Report(new TransferProgress(remotePath, offset + sent, length));
                    }

                    if (length is { } expected && offset + sent != expected)
                    {
                        throw new TransferProtocolException("The source changed while it was being sent.");
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            },
            cancellationToken,
            replay: async written =>
            {
                // Sending a part twice with APPE would store it twice; STOR says where the data goes.
                if ((written && verb == "APPE") || (sourceRead && !source.CanRewind))
                {
                    return false;
                }

                if (sourceRead)
                {
                    await source.OpenAsync(offset, cancellationToken).ConfigureAwait(false);
                }

                sent = 0;
                sourceRead = false;
                return true;
            }).ConfigureAwait(false);

        // A source of unknown length that ran out where the server's file ends.
        if (verb == "APPE" && sent == 0)
        {
            return await CheckUnsentAsync(connection, source, new TransferResult(remotePath, 0, offset), cancellationToken).ConfigureAwait(false);
        }

        // A server that lost part of the file can still say 226. One that moves files away on receipt gives no size.
        if (await connection.TrySizeAsync(remotePath, cancellationToken).ConfigureAwait(false) is { } stored && stored != offset + sent)
        {
            throw new TransferProtocolException("The server's file is not the size that was sent.");
        }

        return new TransferResult(remotePath, sent, offset);
    }

    private async Task<IReadOnlyList<RemoteEntry>> ListCoreAsync(FtpConnection connection, string directory, CancellationToken cancellationToken)
    {
        List<RemoteEntry> entries = [];
        if (connection.HasFeature("MLST"))
        {
            foreach (string line in await ReadListingAsync(connection, "MLSD", directory.Length == 0 ? null : directory, cancellationToken).ConfigureAwait(false))
            {
                (string name, RemoteEntryKind? kind, long? length, DateTimeOffset? modified) = FtpParsers.ParseFacts(line);
                if (kind is { } known)
                {
                    Add(name, known, length, modified);
                }
            }

            return entries;
        }

        // LIST takes what looks like options and patterns, and some servers answer a missing directory with an empty listing,
        // so the directory is entered first and listed without a name.
        if (directory.Length > 0)
        {
            if (connection.LoginDirectory is null)
            {
                throw new OperationNotSupportedException("The server does not say which directory it is in, so it cannot list another and come back.");
            }

            await connection.ExpectAsync("CWD", directory, cancellationToken).ConfigureAwait(false);
        }

        try
        {
            List<string> lines;
            try
            {
                lines = await ReadListingAsync(connection, "LIST", _settings.ListHiddenFiles ? "-a" : null, cancellationToken).ConfigureAwait(false);
            }
            catch (FileTransferException e) when (_settings.ListHiddenFiles && e.ReplyCode is 500 or 501 or 504 or 550 && !connection.IsClosed)
            {
                lines = await ReadListingAsync(connection, "LIST", null, cancellationToken).ConfigureAwait(false);
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (string line in lines)
            {
                if (FtpParsers.ParseList(line, now) is { } entry)
                {
                    Add(entry.Name, entry.Kind, entry.Length, entry.Modified);
                }
            }
        }
        finally
        {
            if (directory.Length > 0 && !connection.IsClosed)
            {
                await RestoreDirectoryAsync(connection).ConfigureAwait(false);
            }
        }

        return entries;

        void Add(string name, RemoteEntryKind kind, long? length, DateTimeOffset? modified)
        {
            if (name is "." or "..")
            {
                return;
            }

            if (name.Length == 0 || name.Contains('/', StringComparison.Ordinal) || name.Contains('\uFFFD', StringComparison.Ordinal) || HasControl(name))
            {
                throw new PermissionDeniedException("The server listed a name that is not a single well-formed name.");
            }

            entries.Add(entries.Count < _settings.MaxListingEntries
                ? new RemoteEntry(name, ClientPaths.Join(directory, name), kind, length, modified)
                : throw new LimitExceededException("The listing has too many entries."));
        }

        static bool HasControl(string name)
        {
            foreach (char c in name)
            {
                if (char.IsControl(c))
                {
                    return true;
                }
            }

            return false;
        }
    }

    private static async Task RestoreDirectoryAsync(FtpConnection connection)
    {
        if (connection.LoginDirectory is null)
        {
            connection.Close();
            return;
        }

        // Later relative paths depend on it, so a connection that cannot get back is closed.
        try
        {
            await connection.ExpectAsync("CWD", connection.LoginDirectory, CancellationToken.None).ConfigureAwait(false);
        }
        catch (FileTransferException)
        {
            connection.Close();
        }
    }

    private async Task<List<string>> ReadListingAsync(FtpConnection connection, string verb, string? argument, CancellationToken cancellationToken)
    {
        List<string> lines = [];
        await connection.TransferAsync(
            verb,
            argument,
            offset: 0,
            upload: false,
            async channel =>
            {
                byte[] buffer = new byte[16 * 1024];
                using var line = new MemoryStream();
                long total = 0;
                int read;
                while ((read = await channel.ReadAsync(buffer).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > _settings.MaxListingBytes)
                    {
                        throw new LimitExceededException("The listing is too large.");
                    }

                    for (int start = 0; start < read;)
                    {
                        int newline = Array.IndexOf(buffer, (byte)'\n', start, read - start);
                        int end = newline < 0 ? read : newline;
                        if (line.Length + end - start > MaxListingLineBytes)
                        {
                            throw new TransferProtocolException("A listing line is too long.");
                        }

                        line.Write(buffer, start, end - start);
                        start = end;
                        if (newline >= 0)
                        {
                            start++;
                            Take();
                        }
                    }
                }

                if (line.Length > 0)
                {
                    Take();
                }

                void Take()
                {
                    ReadOnlySpan<byte> bytes = line.GetBuffer().AsSpan(0, (int)line.Length);
                    if (bytes.EndsWith((byte)'\r'))
                    {
                        bytes = bytes[..^1];
                    }

                    // Room for the entries that are dropped: the directory itself, its parent and a total line.
                    if (lines.Count >= _settings.MaxListingEntries + 3L)
                    {
                        throw new LimitExceededException("The listing has too many entries.");
                    }

                    lines.Add(Encoding.UTF8.GetString(bytes));
                    line.SetLength(0);
                }
            },
            cancellationToken).ConfigureAwait(false);
        return lines;
    }

    private async Task<RemoteEntry?> GetEntryCoreAsync(FtpConnection connection, string path, CancellationToken cancellationToken)
    {
        string trimmed = path.TrimEnd('/');
        string name = trimmed[(trimmed.LastIndexOf('/') + 1)..];
        if (connection.HasFeature("MLST"))
        {
            FtpReply reply = await connection.CommandAsync("MLST", path, cancellationToken).ConfigureAwait(false);
            if (reply.Code == 550)
            {
                return null;
            }

            // RFC 3659 §7.2: the facts are on the line between, indented by one space.
            if (reply.Code != 250 || reply.Lines.Count < 3 || !reply.Lines[1].StartsWith(' '))
            {
                throw reply.ToException("MLST");
            }

            (_, RemoteEntryKind? kind, long? length, DateTimeOffset? modified) = FtpParsers.ParseFacts(reply.Lines[1][1..]);
            return new RemoteEntry(name, path, kind ?? RemoteEntryKind.Directory, length, modified);
        }

        FtpReply size = await connection.CommandAsync("SIZE", path, cancellationToken).ConfigureAwait(false);
        if (size.Code == 213 && long.TryParse(size.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long bytes))
        {
            FtpReply time = await connection.CommandAsync("MDTM", path, cancellationToken).ConfigureAwait(false);
            return new RemoteEntry(name, path, RemoteEntryKind.File, bytes, time.Code == 213 ? FtpParsers.ParseTime(time.Text.Trim()) : null);
        }

        FtpReply enter = await connection.CommandAsync("CWD", path, cancellationToken).ConfigureAwait(false);
        if (enter.IsCompletion)
        {
            await RestoreDirectoryAsync(connection).ConfigureAwait(false);
            return new RemoteEntry(name, path, RemoteEntryKind.Directory, null, null);
        }

        if (size.Code is 500 or 502 or 504 && name.Length > 0)
        {
            // No SIZE at all: look for the name in its directory.
            int slash = trimmed.LastIndexOf('/');
            string parent = slash < 0 ? "" : slash == 0 ? "/" : trimmed[..slash];
            foreach (RemoteEntry entry in await ListCoreAsync(connection, parent, cancellationToken).ConfigureAwait(false))
            {
                if (entry.Name == name)
                {
                    return entry;
                }
            }
        }

        return null;
    }
}
