using System.Globalization;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sftp;

// What a handle stands for. Requests on one handle run one at a time, in the order they arrived (draft-02 section 6.1), so
// none of these is used concurrently.
internal abstract class Handle(VirtualPath path)
{
    public VirtualPath Path { get; } = path;

    // The last request queued on this handle; only the reading loop touches it.
    public Task Tail { get; set; } = Task.CompletedTask;

    public bool Closed { get; set; }

    /// <summary>The client closed the handle.</summary>
    public abstract ValueTask CloseAsync(CancellationToken cancellationToken);

    /// <summary>The channel ended with the handle open.</summary>
    public abstract ValueTask AbandonAsync();
}

internal sealed class DirectoryHandle(VirtualPath path, ListPage first) : Handle(path)
{
    public ListPage Page { get; set; } = first;

    public int Next { get; set; }

    public override ValueTask CloseAsync(CancellationToken cancellationToken) => default;

    public override ValueTask AbandonAsync() => default;
}

internal sealed class ReadHandle(FileDownload download) : Handle(download.Entry.Path)
{
    private Stream? _content;
    private long _position;
    private long _furthest;

    public FileEntry Entry => download.Entry;

    // Fills the buffer unless the file ends first. Reads in order share one stream; a jump opens another at the new place.
    public async ValueTask<int> ReadAsync(long offset, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (offset >= Entry.Length)
        {
            return 0;
        }

        if (_content is null || _position != offset)
        {
            await DropAsync().ConfigureAwait(false);
            _content = await download.OpenReadAsync(new ByteRange(offset), cancellationToken).ConfigureAwait(false);
            _position = offset;
        }

        int read = 0;
        try
        {
            read = await _content.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await DropAsync().ConfigureAwait(false);
            throw;
        }

        _position += read;
        _furthest = Math.Max(_furthest, _position);
        return read;
    }

    // For a copy the server makes itself (copy-data): nothing of it goes to the client, so it is not part of a download.
    public ValueTask<Stream> OpenCopySourceAsync(long offset, CancellationToken cancellationToken) =>
        download.OpenUncountedReadAsync(new ByteRange(offset), cancellationToken);

    /// <summary>Set once the server has copied from this handle, even nothing.</summary>
    public bool CopiedFrom { get; set; }

    // A download counts as delivered when the end of the file was sent. An empty file has nothing to send, so there it is
    // enough that the handle was not used only to copy from.
    public override async ValueTask CloseAsync(CancellationToken cancellationToken)
    {
        await DropAsync().ConfigureAwait(false);
        if (_furthest >= Entry.Length && (_furthest > 0 || !CopiedFrom))
        {
            await download.CompleteAsync().ConfigureAwait(false);
        }

        await download.DisposeAsync().ConfigureAwait(false);
    }

    public override async ValueTask AbandonAsync()
    {
        await DropAsync().ConfigureAwait(false);
        await download.DisposeAsync().ConfigureAwait(false);
    }

    private async ValueTask DropAsync()
    {
        if (_content is { } content)
        {
            _content = null;
            await content.DisposeAsync().ConfigureAwait(false);
        }
    }
}

// The reorder buffers of one channel.
internal sealed class ReorderBudget(long capacity)
{
    private long _used;

    public bool TryTake(int bytes)
    {
        if (Interlocked.Add(ref _used, bytes) <= capacity)
        {
            return true;
        }

        Interlocked.Add(ref _used, -bytes);
        return false;
    }

    public void Return(long bytes) => Interlocked.Add(ref _used, -bytes);
}

/// <summary>
/// A file open for writing. Storage targets take a file from start to end and publish it whole, so: writes that arrive early
/// are held until the gap is filled; a write that goes back fails the upload; and an existing file opened without truncation
/// may be carried on from any point, provided the result is not shorter than it was and no cut upload could have been lost
/// (see <c>StartAsync</c>). Anything else fails, the upload is
/// discarded and the old file stays.
/// </summary>
internal sealed class WriteHandle : Handle
{
    private readonly TransferSession _session;
    private readonly SftpServerSettings _settings;
    private readonly ReorderBudget _budget;
    private readonly bool _append;
    private readonly long _existingLength;
    private readonly long? _suspendedLength;
    private readonly SortedDictionary<long, byte[]> _ahead = [];
    private FileUpload? _upload;
    private FileTransferException? _failure;
    private bool _cut;
    private long _required;

    private WriteHandle(
        TransferSession session,
        SftpServerSettings settings,
        ReorderBudget budget,
        VirtualPath path,
        bool append,
        long existingLength,
        long? suspendedLength)
        : base(path)
    {
        _session = session;
        _settings = settings;
        _budget = budget;
        _append = append;
        _existingLength = existingLength;
        _suspendedLength = suspendedLength;
    }

    /// <summary>A modification time the client set, applied once the file exists.</summary>
    public DateTimeOffset? Modified { get; set; }

    /// <summary>
    /// How much of the file is in place: what a client resuming through this handle has to carry on from. With an interrupted
    /// upload waiting that is its length, not that of the file it was to replace.
    /// </summary>
    public long Length => _upload?.Length ?? _suspendedLength ?? _existingLength;

    public static async ValueTask<WriteHandle> OpenAsync(
        TransferSession session,
        SftpServerSettings settings,
        ReorderBudget budget,
        VirtualPath path,
        bool create,
        bool exclusive,
        bool truncate,
        bool append,
        CancellationToken cancellationToken)
    {
        // Asking about a suspended upload also checks, before anything else is revealed, that the user may write.
        long? suspended = await session.GetResumeLengthAsync(path, cancellationToken).ConfigureAwait(false);
        if (!settings.ResumeInterruptedUploads || truncate || exclusive)
        {
            suspended = null;
        }

        // A user without read or list permission cannot look the file up.
        if ((session.User.Permissions & (Permissions.Read | Permissions.List)) == 0)
        {
            return await OpenBlindAsync(session, settings, budget, path, truncate, append, exclusive, cancellationToken).ConfigureAwait(false);
        }

        FileEntry? existing = await session.StatAsync(path, cancellationToken).ConfigureAwait(false);
        if (existing is { IsDirectory: true })
        {
            throw new PathConflictException("A directory has that name.");
        }

        if (exclusive && existing is not null)
        {
            throw new PathConflictException("The file already exists.");
        }

        if (!create && existing is null && suspended is null)
        {
            throw new PathNotFoundException("No such file.");
        }

        // Said at the open rather than at the first write, when the client may already have sent much.
        if (existing is not null)
        {
            session.Demand(Permissions.Overwrite, path, AuditAction.Upload);
        }

        var handle = new WriteHandle(session, settings, budget, path, append, truncate ? 0 : existing?.Length ?? 0, suspended);
        if (truncate || (existing is null && suspended is null))
        {
            handle._upload = await session.OpenUploadAsync(path, new UploadOptions { Overwrite = !exclusive }, cancellationToken).ConfigureAwait(false);
        }

        return handle;
    }

    // Without sight of the file it can be created, or replaced whole, but not carried on: its length is unknown.
    private static async ValueTask<WriteHandle> OpenBlindAsync(
        TransferSession session,
        SftpServerSettings settings,
        ReorderBudget budget,
        VirtualPath path,
        bool truncate,
        bool append,
        bool exclusive,
        CancellationToken cancellationToken)
    {
        var handle = new WriteHandle(session, settings, budget, path, append, 0, null);
        try
        {
            var options = new UploadOptions { Overwrite = truncate && !exclusive };
            handle._upload = await session.OpenUploadAsync(path, options, cancellationToken).ConfigureAwait(false);
        }
        catch (PathConflictException e) when (!truncate && !exclusive)
        {
            throw new PermissionDeniedException("Changing an existing file needs permission to read it.", e);
        }

        return handle;
    }

    public async ValueTask WriteAsync(long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        if (_failure is not null)
        {
            throw _failure;
        }

        ThrowIfCut();
        try
        {
            if (offset < 0 || offset > long.MaxValue - data.Length)
            {
                throw new TransferProtocolException("The write offset is out of range.");
            }

            if (_upload is null)
            {
                await StartAsync(offset, data.Length, cancellationToken).ConfigureAwait(false);
            }

            if (data.IsEmpty)
            {
                return;
            }

            // A client that carries on a new file the server has lost all trace of: appending would drop the missing start.
            if (_append && offset > 0 && _upload is { Length: 0 } && (!KeptAreKnown || _session.IsBeingUploaded(Path, except: _upload)))
            {
                throw NothingKept();
            }

            // A file opened for appending takes data in the order it arrives, wherever the client says it goes.
            if (_upload is not null && (_append || offset == _upload.Length))
            {
                await _upload.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                await DrainAsync(cancellationToken).ConfigureAwait(false);
            }
            else if (_upload is not null && offset < _upload.Length)
            {
                throw new OperationNotSupportedException("This server cannot change data already written; write the file from start to end.");
            }
            else
            {
                Hold(offset, data);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The channel is ending, as when the connection is lost: not a failed write. What the upload took stays in order,
            // and AbandonAsync keeps it.
            _cut = true;
            Release();
            throw;
        }
        catch (FileTransferException e)
        {
            // The client may carry on and close the handle. That must not publish a file with a hole or a missing piece.
            await FailAsync(e).ConfigureAwait(false);
            throw;
        }
        catch
        {
            await FailAsync(new TransferProtocolException("An earlier write failed.")).ConfigureAwait(false);
            throw;
        }
    }

    // Nothing more goes into an upload that lost part of a write to the end of its channel, and it is not published.
    private void ThrowIfCut()
    {
        if (_cut)
        {
            throw new TransferProtocolException("The upload was cut off.");
        }
    }

    public override async ValueTask CloseAsync(CancellationToken cancellationToken)
    {
        ThrowIfCut();
        if (_failure is null && _ahead.Count > 0)
        {
            await FailAsync(new TransferProtocolException("The file has a gap: data before a later write never arrived.")).ConfigureAwait(false);
        }

        if (_failure is null && _upload is not null && _upload.Length < _required)
        {
            await FailAsync(new OperationNotSupportedException("This server cannot change part of a file; write it from start to end.")).ConfigureAwait(false);
        }

        if (_failure is not null)
        {
            throw _failure;
        }

        if (_upload is null && _suspendedLength is not null)
        {
            // The client was told the length of an interrupted upload and added nothing. Success would say the file is stored.
            throw new TransferProtocolException("The interrupted upload was not completed; upload the file again.");
        }

        if (_upload is null)
        {
            // Opened and closed without writing: the file is as it was.
            if (Modified is { } untouched && _existingLength > 0)
            {
                await SetModifiedAsync(untouched, cancellationToken).ConfigureAwait(false);
            }

            return;
        }

        await _upload.CompleteAsync(cancellationToken).ConfigureAwait(false);
        if (Modified is { } modified)
        {
            await SetModifiedAsync(modified, cancellationToken).ConfigureAwait(false);
        }
    }

    public override async ValueTask AbandonAsync()
    {
        Release();
        if (_upload is not { } upload)
        {
            return;
        }

        if (_failure is null && _settings.ResumeInterruptedUploads && _session.SupportsResume && upload.Length > 0 && upload.Length >= _required)
        {
            try
            {
                await upload.SuspendAsync().ConfigureAwait(false);
            }
            catch (Exception e) when (e is FileTransferException or InvalidOperationException)
            {
                // It cannot be kept, so it is discarded below.
            }
        }

        await upload.DisposeAsync().ConfigureAwait(false);
    }

    // Decides, from where the first write goes, how an existing or suspended file is carried on.
    private async ValueTask StartAsync(long offset, int count, CancellationToken cancellationToken)
    {
        if (offset == _suspendedLength)
        {
            _upload = await _session.ResumeUploadAsync(Path, cancellationToken: cancellationToken).ConfigureAwait(false)
                ?? throw new PathNotFoundException("The interrupted upload is no longer there.");
        }
        else if (!_append && _suspendedLength is not null && offset != 0)
        {
            // Not where the interrupted upload stopped, for example the size of the old file as a listing shows it.
            // Filling up to here from the old file would mix it with the new one. A write further on may only have
            // overtaken the one that resumes, and is held for it.
            if (offset < _suspendedLength)
            {
                throw new OperationNotSupportedException("Resume the upload from the length the file's attributes give, or send the whole file.");
            }
        }
        else if (count > 0 && (_append || offset <= _existingLength))
        {
            // Writing after old bytes is what a client resuming does (OpenSSH reput appends at the length STAT gave). Only
            // a write of the whole file from its start is sure not to join the rest of a cut upload to something else.
            if (_append || offset > 0)
            {
                if (_suspendedLength is { } kept)
                {
                    throw new OperationNotSupportedException(string.Create(
                        CultureInfo.InvariantCulture,
                        $"An upload of this file was cut after {kept} bytes: resume there, or send the whole file."));
                }

                if (_existingLength > 0
                    && (!_settings.ResumeInterruptedUploads || !await _session.CanAddToFileAsync(Path, cancellationToken).ConfigureAwait(false)))
                {
                    throw NothingKept();
                }
            }

            var options = _append ? new UploadOptions { Append = true } : new UploadOptions { RestartAt = offset };
            _required = _append ? 0 : _existingLength;
            _upload = await _session.OpenUploadAsync(Path, options, cancellationToken).ConfigureAwait(false);
        }
    }

    // Whether "no kept upload" means that no upload of a new file was cut and then lost.
    private bool KeptAreKnown => _settings.ResumeInterruptedUploads && _session.KeepsSuspendedUploads;

    private static OperationNotSupportedException NothingKept() =>
        new("No cut upload of this file is kept here: send the whole file.");

    // A small write still costs an entry to hold, so it is not counted as only its own bytes.
    private static int Cost(int bytes) => Math.Max(bytes, 1024);

    private void Hold(long offset, ReadOnlyMemory<byte> data)
    {
        long next = Length;
        if (offset + data.Length - next > _settings.ReorderWindowBytes || _ahead.ContainsKey(offset) || !_budget.TryTake(Cost(data.Length)))
        {
            throw new OperationNotSupportedException("The write skips too far ahead; write the file from start to end.");
        }

        _ahead.Add(offset, data.ToArray());
    }

    private async ValueTask DrainAsync(CancellationToken cancellationToken)
    {
        while (_ahead.Count > 0)
        {
            (long offset, byte[] data) = First();
            if (offset > _upload!.Length)
            {
                return;
            }

            if (offset < _upload.Length)
            {
                throw new OperationNotSupportedException("Writes overlap; write the file from start to end.");
            }

            _ahead.Remove(offset);
            _budget.Return(Cost(data.Length));
            await _upload.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        }
    }

    private (long Offset, byte[] Data) First()
    {
        using SortedDictionary<long, byte[]>.Enumerator first = _ahead.GetEnumerator();
        first.MoveNext();
        return (first.Current.Key, first.Current.Value);
    }

    private async ValueTask FailAsync(FileTransferException failure)
    {
        _failure ??= failure;
        Release();
        if (_upload is not null)
        {
            await _upload.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void Release()
    {
        foreach (byte[] data in _ahead.Values)
        {
            _budget.Return(Cost(data.Length));
        }

        _ahead.Clear();
    }

    private async ValueTask SetModifiedAsync(DateTimeOffset modified, CancellationToken cancellationToken)
    {
        try
        {
            await _session.SetLastModifiedAsync(Path, modified, cancellationToken).ConfigureAwait(false);
        }
        catch (FileTransferException e) when (e is OperationNotSupportedException or PathNotFoundException)
        {
            // The file is stored; a target that keeps its own times is not a failed upload.
        }
    }
}
