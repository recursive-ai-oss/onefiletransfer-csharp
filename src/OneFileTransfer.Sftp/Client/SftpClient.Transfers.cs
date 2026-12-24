using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sftp;

// Transfers. Requests are pipelined, and at most a window of blocks is held in memory.
public sealed partial class SftpClient
{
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
    /// Downloads a file into storage, in the place the storage names for a client (for
    /// example <c>Storage.Local("incoming")</c> is that directory itself; <c>{user}</c> in a template stands for the user name).
    /// </summary>
    /// <exception cref="InvalidOperationException">No user name is set.</exception>
    public Task<TransferResult> DownloadAsync(string remotePath, Storage target, string? targetPath = null, CancellationToken cancellationToken = default) =>
        DownloadAsync(remotePath, Locate(target), targetPath, cancellationToken);

    /// <summary>Downloads a file into a sink, which this call disposes. The other download methods are shorthands for this one.</summary>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="sink">Where it goes.</param>
    /// <param name="resume">
    /// Continue where the sink's earlier partial download stopped. The copy is carried on if the remote file still has the
    /// size and modification time it had when the copy was begun, and taken from the start if either differs. With no such
    /// record, a partial copy of up to <see cref="SftpClientSettings.MaxResumeCheckBytes"/> is fetched again and a longer one
    /// is carried on with <see cref="TransferResult.ContentNotCompared"/> set.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    /// <exception cref="TransferProtocolException">The file did not arrive whole.</exception>
    /// <exception cref="LimitExceededException">The file is larger than <see cref="SftpClientSettings.MaxFileBytes"/>.</exception>
    public async Task<TransferResult> DownloadAsync(string remotePath, TransferSink sink, bool resume = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sink);
        await using (sink.ConfigureAwait(false))
        {
            return await DownloadCoreAsync(remotePath, sink, resume, cancellationToken).ConfigureAwait(false);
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
    /// Uploads a stream from its current position, replacing any file. A broken upload can leave a partial file on the server.
    /// If the source fails or the call is cancelled, the remote file is deliberately not closed, so that a server which
    /// publishes on close does not take part of a file for the whole; disconnect to release it.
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
    /// <exception cref="InvalidOperationException">No user name is set.</exception>
    public Task<TransferResult> UploadAsync(Storage source, string sourcePath, string remotePath, CancellationToken cancellationToken = default) =>
        UploadAsync(Locate(source), sourcePath, remotePath, cancellationToken);

    /// <summary>Uploads from a source, which this call disposes. The other upload methods are shorthands for this one.</summary>
    /// <param name="source">What to send.</param>
    /// <param name="remotePath">The remote file.</param>
    /// <param name="resume">
    /// Send only what the server's file is short of; if it is longer than the source, send the whole file. It trusts that the
    /// file there is the start of the source. Where the server already has all of it, an empty write is still made, because
    /// an SFTP server may be waiting for the close that publishes the file. Where the server
    /// will not write at that position, because it no longer has the cut upload, the whole file is sent again (the result's
    /// <c>StartOffset</c> is then 0) if that loses nothing: the source can be read again, and there is no file at the path or it
    /// is the start of the source, which is checked by reading it. Otherwise nothing is replaced and the call fails.
    /// </param>
    /// <param name="cancellationToken">Cancels.</param>
    /// <exception cref="TransferProtocolException">The source changed length while it was being sent.</exception>
    /// <exception cref="PathConflictException">
    /// A resumed source that cannot seek or tell its length turned out shorter than the server's file, or the server will not
    /// carry on and the file there could not be replaced safely.
    /// </exception>
    public async Task<TransferResult> UploadAsync(TransferSource source, string remotePath, bool resume = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        await using (source.ConfigureAwait(false))
        {
            return await UploadCoreAsync(source, remotePath, resume, cancellationToken).ConfigureAwait(false);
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

    private StorageLocation Locate(Storage storage)
    {
        ArgumentNullException.ThrowIfNull(storage);
        return storage.ResolveForClient(_settings.UserName
            ?? throw new InvalidOperationException("Set SftpClientSettings.UserName, or pass a StorageLocation."));
    }

    private async Task<byte[]> OpenAsync(string path, OpenFlags flags, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        CheckPath(path);
        Reply reply = await RequestAsync(
            id => Request(PacketType.Open, id).String(path).UInt32((uint)flags).UInt32(0),
            cancellationToken).ConfigureAwait(false);
        try
        {
            return reply.Expect(PacketType.Handle).Bytes().ToArray();
        }
        catch (FileTransferException error)
        {
            throw await ExplainAsync(error, Refused.Open, path, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<TransferResult> DownloadCoreAsync(
        string remotePath,
        TransferSink sink,
        bool resume,
        CancellationToken cancellationToken,
        bool report = true)
    {
        byte[] handle = await OpenAsync(remotePath, OpenFlags.Read, cancellationToken).ConfigureAwait(false);
        long offset;
        long received;
        bool notCompared;
        try
        {
            Reply stat = await RequestAsync(id => Request(PacketType.FStat, id).Bytes(handle), cancellationToken).ConfigureAwait(false);
            Attributes attributes = Attributes.Read(stat.Expect(PacketType.Attrs), 3);
            long? size = attributes.Size is { } said ? (long)Math.Min(said, long.MaxValue) : null;
            if (size > _settings.MaxFileBytes)
            {
                throw new LimitExceededException("The file is larger than the client accepts.");
            }

            (offset, notCompared) = await sink
                .BeginDownloadAsync(resume, "sftp " + remotePath, size, attributes.Modified, _settings.MaxResumeCheckBytes, cancellationToken)
                .ConfigureAwait(false);
            received = offset;
            var window = new Queue<(long Offset, Task<Reply> Reply)>();
            long next = offset;
            bool ended = false;
            while (!ended)
            {
                while (window.Count < _settings.MaxPendingRequests)
                {
                    long at = next;
                    window.Enqueue((at, await ReadBlockAsync(handle, at, _blockBytes, cancellationToken).ConfigureAwait(false)));
                    next += _blockBytes;

                    // Past the size the server gave, one request at a time is enough to find the end.
                    if (next > size)
                    {
                        break;
                    }
                }

                (long start, Task<Reply> pending) = window.Dequeue();
                Reply reply = await pending.WaitAsync(cancellationToken).ConfigureAwait(false);
                int got = 0;

                // A reply may hold less than was asked; the rest of the block is asked for before going on.
                while (true)
                {
                    if (reply.Type == PacketType.Status && reply.Status == StatusCode.Eof)
                    {
                        ended = true;
                        break;
                    }

                    ReadOnlyMemory<byte> data = reply.Expect(PacketType.Data).Bytes();
                    if (data.IsEmpty || data.Length > _blockBytes - got)
                    {
                        throw new TransferProtocolException("The server sent a different amount of data than was asked for.");
                    }

                    got += data.Length;
                    received += data.Length;
                    if (received > _settings.MaxFileBytes)
                    {
                        throw new LimitExceededException("The file is larger than the client accepts.");
                    }

                    await sink.WriteAsync(data, cancellationToken).ConfigureAwait(false);

                    // Only here, where the sink has taken it: a write that failed or was cancelled may still be reading it.
                    reply.Release();
                    if (report)
                    {
                        _settings.Progress?.Report(new TransferProgress(remotePath, received, size));
                    }
                    if (got == _blockBytes)
                    {
                        break;
                    }

                    Task<Reply> rest = await ReadBlockAsync(handle, start + got, _blockBytes - got, cancellationToken).ConfigureAwait(false);
                    reply = await rest.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            if (size is { } expected && received != expected)
            {
                throw new TransferProtocolException("The file did not arrive whole.");
            }
        }
        finally
        {
            await CloseQuietlyAsync(handle, cancellationToken).ConfigureAwait(false);
        }

        cancellationToken.ThrowIfCancellationRequested();
        FileEntry? stored = await sink.CommitAsync(cancellationToken).ConfigureAwait(false);
        return new TransferResult(remotePath, received - offset, offset) { Stored = stored, ContentNotCompared = notCompared };
    }

    private ValueTask<Task<Reply>> ReadBlockAsync(byte[] handle, long offset, int length, CancellationToken cancellationToken) =>
        SendAsync(id => Reused(PacketType.Read, id).Bytes(handle).UInt64((ulong)offset).UInt32((uint)length), cancellationToken);

    private async Task<TransferResult> UploadCoreAsync(TransferSource source, string remotePath, bool resume, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(remotePath);
        CheckPath(remotePath);

        // The source is looked at before the remote file is touched, so that a missing one truncates nothing.
        long? length = await source.GetLengthAsync(cancellationToken).ConfigureAwait(false);
        long offset = 0;
        if (resume)
        {
            long there = (await GetEntryAsync(remotePath, cancellationToken).ConfigureAwait(false))?.Length ?? 0;
            offset = there > length ? 0 : there;
        }

        byte[] block = new byte[_blockBytes];

        // A source of unknown length is skipped here, where running out early is noticed.
        await source.OpenAsync(length is null ? 0 : offset, cancellationToken).ConfigureAwait(false);
        for (long skip = length is null ? offset : 0; skip > 0;)
        {
            int skipped = await source.ReadAsync(block.AsMemory(0, (int)Math.Min(skip, block.Length)), cancellationToken).ConfigureAwait(false);
            if (skipped == 0)
            {
                throw new PathConflictException("The remote file is longer than the source.");
            }

            skip -= skipped;
        }

        OpenFlags flags = OpenFlags.Write | OpenFlags.Create | (offset == 0 ? OpenFlags.Truncate : 0);
        byte[] handle = await OpenAsync(remotePath, flags, cancellationToken).ConfigureAwait(false);
        var window = new Queue<Task<Reply>>();
        long position = offset;
        bool first = true;
        int accepted = 0;
        try
        {
            while (true)
            {
                int read = 0;
                int more;
                while (read < block.Length && (more = await source.ReadAsync(block.AsMemory(read), cancellationToken).ConfigureAwait(false)) > 0)
                {
                    read += more;
                }

                // A resumed upload with nothing left still writes once, empty, so that the server knows it was carried on.
                if (read == 0 && !(first && offset > 0))
                {
                    break;
                }

                first = false;
                long at = position;
                window.Enqueue(await SendAsync(
                    id => Reused(PacketType.Write, id).Bytes(handle).UInt64((ulong)at).Bytes(block.AsSpan(0, read)),
                    cancellationToken).ConfigureAwait(false));
                position += read;
                _settings.Progress?.Report(new TransferProgress(remotePath, position, length));
                while (window.Count >= _settings.MaxPendingRequests || (read == 0 && window.Count > 0))
                {
                    await CheckWriteAsync(handle, window.Dequeue(), cancellationToken).ConfigureAwait(false);
                    accepted++;
                }

                if (read == 0)
                {
                    break;
                }
            }

            while (window.Count > 0)
            {
                await CheckWriteAsync(handle, window.Dequeue(), cancellationToken).ConfigureAwait(false);
                accepted++;
            }
        }
        catch (OperationNotSupportedException refusal) when (offset > 0 && accepted == 0)
        {
            // The server would not write at the position: it no longer has the upload it was cut from.
            foreach (Task<Reply> pending in window)
            {
                await ((Task)pending).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }

            return await StartOverAsync(source, remotePath, length, refusal, cancellationToken).ConfigureAwait(false);
        }

        // Not closed, for the same reason as after a failed read.
        if (length is { } expected && position != expected)
        {
            throw new TransferProtocolException("The source changed while it was being sent.");
        }

        (await RequestAsync(id => Request(PacketType.Close, id).Bytes(handle), cancellationToken).ConfigureAwait(false)).EnsureOk();
        var result = new TransferResult(remotePath, position - offset, offset);
        return offset > 0 && position == offset
            ? await TransferSink.StartCheck.UnsentAsync(
                result,
                source,
                _settings.MaxResumeCheckBytes,
                check => DownloadCoreAsync(remotePath, check, resume: false, cancellationToken, report: false)).ConfigureAwait(false)
            : result;
    }

    // Sends the whole file instead, where that loses nothing: there is no file, or it is the start of the source.
    private async Task<TransferResult> StartOverAsync(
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

        if ((await GetEntryAsync(remotePath, cancellationToken).ConfigureAwait(false))?.Length is { } there and > 0)
        {
            var check = new TransferSink.StartCheck(source);
            if (there <= length)
            {
                await DownloadCoreAsync(remotePath, check, resume: false, cancellationToken, report: false).ConfigureAwait(false);
            }

            if (!(there <= length) || !check.Matches)
            {
                throw TransferSink.StartCheck.Refused(refusal);
            }
        }

        return await UploadCoreAsync(source, remotePath, resume: false, cancellationToken).ConfigureAwait(false);
    }

    // A refused write ends the upload; the handle is closed to free it, and the server decides what becomes of the file.
    private async Task CheckWriteAsync(byte[] handle, Task<Reply> write, CancellationToken cancellationToken)
    {
        Reply reply = await write.WaitAsync(cancellationToken).ConfigureAwait(false);
        FileTransferException? failure = reply.Error();
        reply.Release();
        if (failure is not null)
        {
            await CloseQuietlyAsync(handle, cancellationToken).ConfigureAwait(false);
            throw failure;
        }
    }
}
