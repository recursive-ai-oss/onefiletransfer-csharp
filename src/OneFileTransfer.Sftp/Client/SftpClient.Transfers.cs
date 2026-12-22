namespace RecursiveAI.OneFileTransfer.Sftp;

// Transfers. Requests are pipelined, and at most a window of blocks is held in memory.
public sealed partial class SftpClient
{
    private const string PartialSuffix = ".partial";
    private const int MaxDirectoryDepth = 64;

    /// <summary>Downloads a file into a stream, which stays open. Returns the bytes written.</summary>
    public Task<long> DownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        return ReadFileAsync(remotePath, destination, 0, cancellationToken);
    }

    /// <summary>
    /// Continues a download into a seekable stream that already holds the start of the file: what follows its length is
    /// appended. Returns the bytes written. The bytes already there are not compared.
    /// </summary>
    public Task<long> ResumeDownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        long offset = destination.Seek(0, SeekOrigin.End);
        return ReadFileAsync(remotePath, destination, offset, cancellationToken);
    }

    /// <summary>
    /// Downloads a file. It arrives in <c>&lt;localPath&gt;.partial</c>, which replaces <paramref name="localPath"/> when
    /// complete and is left behind otherwise, for <see cref="ResumeDownloadAsync(string, string, CancellationToken)"/>.
    /// </summary>
    public Task<long> DownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default) =>
        DownloadFileAsync(remotePath, localPath, resume: false, cancellationToken);

    /// <summary>
    /// Continues a download from <c>&lt;localPath&gt;.partial</c>, or failing that from a shorter <paramref name="localPath"/>.
    /// Returns the bytes fetched.
    /// </summary>
    public Task<long> ResumeDownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default) =>
        DownloadFileAsync(remotePath, localPath, resume: true, cancellationToken);

    /// <summary>
    /// Uploads a stream from its current position, replacing any file there. Returns the bytes sent. If the source fails or the
    /// call is cancelled, the remote file is deliberately not closed, so that a server which publishes on close does not take
    /// part of a file for the whole; disconnect to release it.
    /// </summary>
    public Task<long> UploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        return WriteFileAsync(source, remotePath, 0, OpenFlags.Write | OpenFlags.Create | OpenFlags.Truncate, cancellationToken);
    }

    /// <summary>Uploads a local file, replacing any file there. See <see cref="UploadAsync(Stream, string, CancellationToken)"/>.</summary>
    public async Task<long> UploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default)
    {
        FileStream file = OpenLocal(localPath);
        await using (file.ConfigureAwait(false))
        {
            return await UploadAsync(file, remotePath, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Continues an upload after what the server says it has of the file. <paramref name="source"/> holds the whole file from
    /// its current position. The bytes already there are not compared. Returns the bytes sent.
    /// </summary>
    /// <exception cref="PathConflictException">The remote file is longer than the source.</exception>
    public async Task<long> ResumeUploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        SftpEntry? existing = await GetEntryAsync(remotePath, cancellationToken).ConfigureAwait(false);
        long offset = existing?.Length ?? 0;
        await SkipAsync(source, offset, cancellationToken).ConfigureAwait(false);
        return await WriteFileAsync(source, remotePath, offset, OpenFlags.Write | OpenFlags.Create, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Continues an upload of a local file. See <see cref="ResumeUploadAsync(Stream, string, CancellationToken)"/>.</summary>
    public async Task<long> ResumeUploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default)
    {
        FileStream file = OpenLocal(localPath);
        await using (file.ConfigureAwait(false))
        {
            return await ResumeUploadAsync(file, remotePath, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Uploads a directory and what is below it. Links are not followed.</summary>
    public async Task<SftpDirectoryResult> UploadDirectoryAsync(string localDirectory, string remoteDirectory, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        ArgumentException.ThrowIfNullOrEmpty(remoteDirectory);
        var total = new SftpDirectoryResult();
        return await UploadTreeAsync(new DirectoryInfo(localDirectory), remoteDirectory.TrimEnd('/'), total, 0, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Downloads a directory and what is below it. Links are skipped, and a name that could lead outside the local directory
    /// is refused.
    /// </summary>
    public async Task<SftpDirectoryResult> DownloadDirectoryAsync(string remoteDirectory, string localDirectory, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(remoteDirectory);
        ArgumentException.ThrowIfNullOrEmpty(localDirectory);
        var total = new SftpDirectoryResult();
        return await DownloadTreeAsync(remoteDirectory, localDirectory, total, 0, cancellationToken).ConfigureAwait(false);
    }

    private static FileStream OpenLocal(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.Asynchronous | FileOptions.SequentialScan);

    private static async Task SkipAsync(Stream source, long count, CancellationToken cancellationToken)
    {
        if (source.CanSeek)
        {
            if (count > source.Length - source.Position)
            {
                throw new PathConflictException("The remote file is longer than the source.");
            }

            source.Seek(count, SeekOrigin.Current);
            return;
        }

        byte[] skipped = new byte[64 * 1024];
        while (count > 0)
        {
            int read = await source.ReadAsync(skipped.AsMemory(0, (int)Math.Min(count, skipped.Length)), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new PathConflictException("The remote file is longer than the source.");
            }

            count -= read;
        }
    }

    private async Task<byte[]> OpenAsync(string path, OpenFlags flags, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        Reply reply = await RequestAsync(
            id => Request(PacketType.Open, id).String(path).UInt32((uint)flags).UInt32(0),
            cancellationToken).ConfigureAwait(false);
        return reply.Expect(PacketType.Handle).Bytes().ToArray();
    }

    private async Task<long> DownloadFileAsync(string remotePath, string localPath, bool resume, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(localPath);
        string partial = localPath + PartialSuffix;
        if (resume && !File.Exists(partial) && File.Exists(localPath))
        {
            File.Move(localPath, partial);
        }

        long fetched;
        var file = new FileStream(partial, resume ? FileMode.OpenOrCreate : FileMode.Create, FileAccess.Write, FileShare.None, 1, FileOptions.Asynchronous);
        await using (file.ConfigureAwait(false))
        {
            fetched = await ReadFileAsync(remotePath, file, file.Seek(0, SeekOrigin.End), cancellationToken).ConfigureAwait(false);
        }

        File.Move(partial, localPath, overwrite: true);
        return fetched;
    }

    private async Task<long> ReadFileAsync(string remotePath, Stream destination, long offset, CancellationToken cancellationToken)
    {
        byte[] handle = await OpenAsync(remotePath, OpenFlags.Read, cancellationToken).ConfigureAwait(false);
        try
        {
            Reply stat = await RequestAsync(id => Request(PacketType.FStat, id).Bytes(handle), cancellationToken).ConfigureAwait(false);
            ulong? size = Attributes.Read(stat.Expect(PacketType.Attrs), 3).Size;
            if (size < (ulong)offset)
            {
                throw new PathConflictException("The local file is longer than the remote one.");
            }

            var window = new Queue<(long Offset, Task<Reply> Reply)>();
            long next = offset;
            long received = offset;
            bool ended = false;
            while (!ended)
            {
                while (window.Count < _settings.MaxPendingRequests)
                {
                    long at = next;
                    window.Enqueue((at, await ReadBlockAsync(handle, at, _blockBytes, cancellationToken).ConfigureAwait(false)));
                    next += _blockBytes;

                    // Past the size the server gave, one request at a time is enough to find the end.
                    if (size is { } known && (ulong)next > known)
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

                    await destination.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                    got += data.Length;
                    received += data.Length;
                    if (got == _blockBytes)
                    {
                        break;
                    }

                    Task<Reply> rest = await ReadBlockAsync(handle, start + got, _blockBytes - got, cancellationToken).ConfigureAwait(false);
                    reply = await rest.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            if (size is { } expected && (ulong)received < expected)
            {
                throw new TransferProtocolException("The file ended before the size the server gave.");
            }

            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            return received - offset;
        }
        finally
        {
            await CloseQuietlyAsync(handle).ConfigureAwait(false);
        }
    }

    private ValueTask<Task<Reply>> ReadBlockAsync(byte[] handle, long offset, int length, CancellationToken cancellationToken) =>
        SendAsync(id => Request(PacketType.Read, id).Bytes(handle).UInt64((ulong)offset).UInt32((uint)length), cancellationToken);

    private async Task<long> WriteFileAsync(Stream source, string remotePath, long offset, OpenFlags flags, CancellationToken cancellationToken)
    {
        byte[] handle = await OpenAsync(remotePath, flags, cancellationToken).ConfigureAwait(false);
        var window = new Queue<Task<Reply>>();
        byte[] block = new byte[_blockBytes];
        long position = offset;
        bool first = true;
        while (true)
        {
            int read = await source.ReadAtLeastAsync(block, block.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);

            // A resumed upload with nothing left still writes once, empty, so that the server knows it was carried on.
            if (read == 0 && !(first && offset > 0))
            {
                break;
            }

            first = false;
            long at = position;
            window.Enqueue(await SendAsync(
                id => new PacketWriter(PacketType.Write, read + 64).UInt32(id).Bytes(handle).UInt64((ulong)at).Bytes(block.AsSpan(0, read)),
                cancellationToken).ConfigureAwait(false));
            position += read;
            while (window.Count >= _settings.MaxPendingRequests || (read == 0 && window.Count > 0))
            {
                await CheckWriteAsync(handle, window.Dequeue(), cancellationToken).ConfigureAwait(false);
            }

            if (read == 0)
            {
                break;
            }
        }

        while (window.Count > 0)
        {
            await CheckWriteAsync(handle, window.Dequeue(), cancellationToken).ConfigureAwait(false);
        }

        (await RequestAsync(id => Request(PacketType.Close, id).Bytes(handle), cancellationToken).ConfigureAwait(false)).EnsureOk();
        return position - offset;
    }

    // A refused write ends the upload; the handle is closed to free it, and the server decides what becomes of the file.
    private async Task CheckWriteAsync(byte[] handle, Task<Reply> write, CancellationToken cancellationToken)
    {
        Reply reply = await write.WaitAsync(cancellationToken).ConfigureAwait(false);
        if (reply.Error() is { } error)
        {
            await CloseQuietlyAsync(handle).ConfigureAwait(false);
            throw error;
        }
    }

    private async Task<SftpDirectoryResult> UploadTreeAsync(
        DirectoryInfo local,
        string remote,
        SftpDirectoryResult total,
        int depth,
        CancellationToken cancellationToken)
    {
        FileSystemInfo[] children = local.GetFileSystemInfos();
        try
        {
            await CreateDirectoryAsync(remote, cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException) when (!cancellationToken.IsCancellationRequested)
        {
            if (await GetEntryAsync(remote, cancellationToken).ConfigureAwait(false) is not { IsDirectory: true })
            {
                throw;
            }
        }

        foreach (FileSystemInfo child in children.OrderBy(c => c.Name, StringComparer.Ordinal))
        {
            string target = remote + "/" + child.Name;
            if (child.LinkTarget is not null)
            {
                total = total with { Skipped = total.Skipped + 1 };
            }
            else if (child is DirectoryInfo directory)
            {
                if (depth >= MaxDirectoryDepth)
                {
                    throw new LimitExceededException("The directories are nested too deeply.");
                }

                total = await UploadTreeAsync(directory, target, total with { Directories = total.Directories + 1 }, depth + 1, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                long sent = await UploadAsync(child.FullName, target, cancellationToken).ConfigureAwait(false);
                total = total with { Files = total.Files + 1, BytesTransferred = total.BytesTransferred + sent };
            }
        }

        return total;
    }

    private async Task<SftpDirectoryResult> DownloadTreeAsync(
        string remote,
        string local,
        SftpDirectoryResult total,
        int depth,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<SftpEntry> entries = await ListAsync(remote, cancellationToken).ConfigureAwait(false);
        Directory.CreateDirectory(local);

        // Sorted, so that a file is in place before one named like its partial download is written.
        foreach (SftpEntry entry in entries.OrderBy(e => e.Name, StringComparer.Ordinal))
        {
            // The names are the server's. Nothing that could mean another directory here is used.
            if (entry.Name.Contains('\\', StringComparison.Ordinal) || (OperatingSystem.IsWindows() && !VirtualPath.IsValidName(entry.Name)))
            {
                throw new TransferProtocolException("The server listed a name that is not safe to create here.");
            }

            string target = Path.Join(local, entry.Name);
            if (entry.Kind is SftpEntryKind.Link or SftpEntryKind.Other)
            {
                total = total with { Skipped = total.Skipped + 1 };
            }
            else if (entry.IsDirectory)
            {
                if (depth >= MaxDirectoryDepth)
                {
                    throw new LimitExceededException("The directories are nested too deeply.");
                }

                total = await DownloadTreeAsync(entry.Path, target, total with { Directories = total.Directories + 1 }, depth + 1, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                long fetched = await DownloadAsync(entry.Path, target, cancellationToken).ConfigureAwait(false);
                total = total with { Files = total.Files + 1, BytesTransferred = total.BytesTransferred + fetched };
            }
        }

        return total;
    }
}
