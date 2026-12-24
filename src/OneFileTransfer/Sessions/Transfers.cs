using System.Buffers;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>How a peer wants to upload.</summary>
public sealed record UploadOptions
{
    /// <summary>
    /// Replace an existing file (the default), which the user also needs <see cref="Permissions.Overwrite"/> for. When false,
    /// an existing file is a <see cref="PathConflictException"/>.
    /// </summary>
    public bool Overwrite { get; init; } = true;

    /// <summary>
    /// Replacing a file that has no content needs no <see cref="Permissions.Overwrite"/>, since nothing is lost. For protocols
    /// whose clients create a file empty and then fill it. False by default.
    /// </summary>
    public bool ReplaceEmpty { get; init; }

    /// <summary>
    /// Create missing parent directories, as key-based protocols expect. When false (the default) the parent must exist.
    /// </summary>
    public bool CreateParents { get; init; }

    /// <summary>Keep the whole existing file and write after it (FTP <c>APPE</c>).</summary>
    public bool Append { get; init; }

    /// <summary>Keep this many bytes of the existing file and write after them (FTP <c>REST</c> before <c>STOR</c>).</summary>
    public long? RestartAt { get; init; }

    /// <summary>
    /// The number of bytes the peer said it would send, when the protocol knows it. The upload then commits only if exactly that
    /// many were written, so a cut connection cannot publish half a file.
    /// </summary>
    public long? ExpectedLength { get; init; }

    /// <summary>The media type to keep with the file.</summary>
    public string? ContentType { get; init; }

    /// <summary>User metadata to keep with the file.</summary>
    public IReadOnlyDictionary<string, string>? Metadata { get; init; }
}

/// <summary>
/// An upload through a session. It becomes visible, and raises the upload event, only when <see cref="CompleteAsync"/>
/// succeeds; disposing it otherwise discards it. Writes are sequential.
/// </summary>
public sealed class FileUpload : IAsyncDisposable
{
    private readonly TransferSession _session;
    private readonly IFileUpload _upload;
    private readonly long _replacedLength;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private State _state;
    private long _charge;
    private long _received;

    internal FileUpload(TransferSession session, IFileUpload upload, VirtualPath path, long replacedLength, long charge)
    {
        _session = session;
        _upload = upload;
        Path = path;
        _replacedLength = replacedLength;
        _charge = charge;
    }

    /// <summary>The destination, relative to the user's root.</summary>
    public VirtualPath Path { get; }

    /// <summary>The length of the file so far, including any kept or resumed bytes.</summary>
    public long Length => _upload.Length;

    internal long? ExpectedLength { get; set; }

    // What the upload was opened with, for the check made when it is published.
    internal bool Exclusive { get; init; }

    internal bool ReplacesEmpty { get; init; }

    // Whether a file was there when the upload was opened or resumed.
    internal bool Replaces { get; init; }

    // Whether it was opened to add to that file: an append, or a restart from a position inside it.
    internal bool Appends { get; init; }

    internal TransferSession Session => _session;

    // A newer upload of the same file by the same user has started since this one did.
    internal bool Superseded { get; set; }

    private bool _checked;

    /// <summary>Appends data. A failure other than misuse means this upload can no longer complete.</summary>
    /// <exception cref="QuotaExceededException">The user's quota would be exceeded; the upload is discarded.</exception>
    /// <exception cref="LimitExceededException">The file would be too large; the upload is discarded.</exception>
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Interrupted, not discarded: the front end may still keep what arrived, as after a lost connection.
            if (_session.IsEnded)
            {
                Interrupt();
                _session.ThrowIfEnded();
            }

            await WriteCoreAsync(data, cancellationToken).ConfigureAwait(false);
            _received += data.Length;
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Writes everything a stream yields. If reading it fails the upload cannot complete; it can still be suspended.
    /// </summary>
    /// <exception cref="TransferProtocolException">The stream failed.</exception>
    public async ValueTask CopyFromAsync(Stream source, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(FileStoreExtensions.CopyBufferBytes);
        try
        {
            while (true)
            {
                int read;
                try
                {
                    read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e)
                {
                    Interrupt();
                    if (e is OperationCanceledException or FileTransferException)
                    {
                        throw;
                    }

                    throw new TransferProtocolException("The transfer was interrupted.", e);
                }

                if (read == 0)
                {
                    return;
                }

                await WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// Call when the transfer has arrived completely. Runs the pre-commit hook, checks the quota, publishes the file and raises
    /// the upload event.
    /// </summary>
    /// <exception cref="UploadRejectedException">The pre-commit hook refused it.</exception>
    /// <exception cref="TransferProtocolException">The transfer was incomplete.</exception>
    public async ValueTask<FileEntry> CompleteAsync(CancellationToken cancellationToken = default)
    {
        FileEntry entry = await CommitCoreAsync(cancellationToken).ConfigureAwait(false);
        await PublishedAsync(entry).ConfigureAwait(false);
        return entry;
    }

    // Everything that can refuse the upload short of storing it, so that several can be checked before any is published.
    internal async ValueTask CheckAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await RequireWholeAsync().ConfigureAwait(false);
            try
            {
                await _session.CheckCommitAsync(_upload, Path, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                await FailedAsync(e).ConfigureAwait(false);
                throw;
            }

            _checked = true;
        }
        finally
        {
            _gate.Release();
        }
    }

    internal async ValueTask<FileEntry> CommitCoreAsync(CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_session.IsEnded)
            {
                Interrupt();
                _session.ThrowIfEnded();
            }

            await RequireWholeAsync().ConfigureAwait(false);
            FileEntry entry;
            try
            {
                entry = await _session.CommitAsync(_upload, Path, cancellationToken, _checked, Exclusive, ReplacesEmpty).ConfigureAwait(false);
            }
            catch (StoreAbandonedException e)
            {
                Abandon(e.Running);
                throw;
            }
            catch (Exception e)
            {
                await FailedAsync(e).ConfigureAwait(false);
                throw;
            }

            _state = State.Completed;
            Finish();
            return entry;
        }
        finally
        {
            _gate.Release();
        }
    }

    internal async ValueTask PublishedAsync(FileEntry entry)
    {
        _session.Audit(AuditAction.Upload, AuditOutcome.Succeeded, Path, bytes: _received);
        await _session.NotifyUploadAsync(entry).ConfigureAwait(false);
    }

    private async ValueTask RequireWholeAsync()
    {
        if (_state == State.Interrupted || (_state == State.Open && ExpectedLength is { } expected && expected != _received))
        {
            await EndAsync(State.Aborted, AuditOutcome.Aborted, "incomplete").ConfigureAwait(false);
            throw new TransferProtocolException("The upload is incomplete.");
        }

        RequireOpen();
    }

    // The store is still committing: the upload is left to it, and cleared up once it answers, if it ever does.
    private void Abandon(Task commit)
    {
        _state = State.Aborted;
        long length = _upload.Length;
        Finish();
        _session.Audit(AuditAction.Upload, AuditOutcome.Aborted, Path, bytes: length, detail: "the server stopped while it was being stored");
        _ = ClearUpAsync();

        async Task ClearUpAsync()
        {
            await commit.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            try
            {
                await _upload.DisposeAsync().ConfigureAwait(false);

                // As for any upload over a file that is not stored: its sender must not add the rest to the old one.
                if (!commit.IsCompletedSuccessfully && Replaces && !Appends)
                {
                    await _session.RecordLostUploadAsync(Path, CancellationToken.None).ConfigureAwait(false);
                }
            }
            catch (Exception e)
            {
                _session.Host.ReportHandlerError(e);
            }
        }
    }

    private ValueTask FailedAsync(Exception e) => EndAsync(
        State.Aborted,
        e is UploadRejectedException or QuotaExceededException or PermissionDeniedException ? AuditOutcome.Denied : AuditOutcome.Failed,
        e.GetType().Name);

    /// <summary>Keeps the upload so that <see cref="TransferSession.ResumeUploadAsync"/> can continue it.</summary>
    /// <exception cref="OperationNotSupportedException">The store cannot keep partial uploads; dispose to discard.</exception>
    /// <exception cref="LimitExceededException">The user has too many pending uploads; the upload is discarded.</exception>
    /// <exception cref="PathConflictException">The user has started another upload of the file since; dispose to discard.</exception>
    public async ValueTask SuspendAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state is not (State.Open or State.Interrupted))
            {
                throw new InvalidOperationException("The upload has already ended.");
            }

            if (Superseded)
            {
                throw new PathConflictException("A newer upload of this file has started, so this one is not kept.");
            }

            if (_upload is not IResumableUpload resumable || _session.User.Store is not IResumableFileStore)
            {
                throw new OperationNotSupportedException("This storage target cannot keep partial uploads.");
            }

            if (_session.Ledger.PendingUploads(_session.User.Name) >= _session.Host.Limits.MaxPendingUploadsPerUser)
            {
                if (_upload.Length > 0)
                {
                    await _session.RecordLostUploadAsync(Path, cancellationToken).ConfigureAwait(false);
                }

                await EndAsync(State.Aborted, AuditOutcome.Denied, "too many pending uploads").ConfigureAwait(false);
                throw new LimitExceededException("Too many pending uploads.") { ErrorCode = TransferHost.PendingUploadLimitErrorCode };
            }

            await _session.StoreCallAsync(
                async () =>
                {
                    await resumable.SuspendAsync(_session.User.Name, cancellationToken).ConfigureAwait(false);
                    return true;
                },
                AuditAction.Upload,
                Path).ConfigureAwait(false);

            // The reservation stays with the suspended upload.
            _session.KeepSuspended(Path, _charge);
            _charge = 0;
            _state = State.Suspended;
            Finish();
            _session.Audit(AuditAction.Upload, AuditOutcome.Suspended, Path, bytes: _upload.Length);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Discards the upload if it has not ended.</summary>
    public ValueTask DisposeAsync() => AbortAsync();

    /// <summary>Discards the upload. Safe to call more than once and after completion.</summary>
    public async ValueTask AbortAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_state is State.Open or State.Interrupted)
            {
                await EndAsync(State.Aborted, AuditOutcome.Aborted, null).ConfigureAwait(false);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    // Writes kept and new bytes alike, so both are held to the size limit and the quota. The caller holds the gate or owns the object.
    internal async ValueTask WriteCoreAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        RequireOpen();
        long length = _upload.Length + data.Length;
        if (length > _session.Host.Limits.MaxFileBytes)
        {
            await EndAsync(State.Aborted, AuditOutcome.Denied, "file too large").ConfigureAwait(false);
            throw new LimitExceededException("The file is too large.");
        }

        if (_session.User.QuotaBytes is { } quota)
        {
            // Only growth beyond the file being replaced needs room.
            long charge = Math.Max(0, length - _replacedLength);
            if (charge > _charge)
            {
                if (!_session.Ledger.TryReserve(charge - _charge, quota))
                {
                    await EndAsync(State.Aborted, AuditOutcome.Denied, "quota exceeded").ConfigureAwait(false);
                    throw new QuotaExceededException();
                }

                _charge = charge;
            }
        }

        try
        {
            await _session.StoreCallAsync(
                async () =>
                {
                    await _upload.WriteAsync(data, cancellationToken).ConfigureAwait(false);
                    return true;
                },
                AuditAction.Upload,
                Path).ConfigureAwait(false);
        }
        catch
        {
            Interrupt();
            throw;
        }
    }

    private void Interrupt()
    {
        if (_state == State.Open)
        {
            _state = State.Interrupted;
        }
    }

    private void RequireOpen()
    {
        if (_state == State.Interrupted)
        {
            throw new TransferProtocolException("The upload was interrupted.");
        }

        if (_state != State.Open)
        {
            throw new InvalidOperationException("The upload has already ended.");
        }
    }

    private async ValueTask EndAsync(State state, AuditOutcome outcome, string? detail)
    {
        _state = state;
        long length = _upload.Length;
        try
        {
            await _upload.DisposeAsync().ConfigureAwait(false);
        }
        catch (Exception e)
        {
            // The caller is already handling a failure or walking away; record that temporary data may remain.
            detail = "cleanup failed: " + e.GetType().Name;
        }

        _session.Ledger.Release(_charge);
        _charge = 0;
        _session.Untrack(this);

        // An upload that was to replace a file and ends here was refused, or dropped. Its sender may still resume it, and
        // would then add the end of the new file to the old one: the store is told, so that adding is refused. Where the
        // upload was itself adding to the file, sending the same again does no more than the first time.
        if (state == State.Aborted && Replaces && !Appends)
        {
            try
            {
                await _session.RecordLostUploadAsync(Path, CancellationToken.None).ConfigureAwait(false);
            }
            catch (FileTransferException e)
            {
                detail = "not recorded as lost: " + e.GetType().Name;
            }
        }

        Ended();
        _session.Audit(AuditAction.Upload, outcome, Path, bytes: length, detail: detail);
    }

    private void Finish()
    {
        _session.Ledger.Release(_charge);
        _charge = 0;
        _session.Untrack(this);
        Ended();
    }

    private void Ended()
    {
        lock (_session.Ledger.SyncRoot)
        {
            _session.Ledger.Live.Remove(this);
        }
    }

    private enum State
    {
        Open,
        Interrupted,
        Completed,
        Suspended,
        Aborted,
    }
}

/// <summary>
/// A download through a session. Open the content, send it, and call <see cref="CompleteAsync"/> once the peer has it;
/// disposing without that records the download as aborted.
/// </summary>
public sealed class FileDownload : IAsyncDisposable
{
    private readonly TransferSession _session;
    private long _bytes;
    private int _ended;
    private readonly SentRanges _sent = new();

    internal FileDownload(TransferSession session, FileEntry entry)
    {
        _session = session;
        Entry = entry;
    }

    /// <summary>The file, with its path relative to the user's root.</summary>
    public FileEntry Entry { get; }

    /// <summary>
    /// Opens all or part of the content. May be called again for another range, as random-access protocols do. Dispose each
    /// stream.
    /// </summary>
    public async ValueTask<Stream> OpenReadAsync(ByteRange range = default, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _ended) != 0, this);
        Stream content = await OpenContentAsync(range, cancellationToken).ConfigureAwait(false);
        _sent.Opened(range.Offset);
        return new CountingStream(_session, content, this, range.Offset);
    }

    /// <summary>
    /// Opens content the server reads for its own use, such as to copy it into another file. It is not counted as sent: it
    /// appears in neither <see cref="DownloadEvent.BytesRead"/> nor <see cref="DownloadEvent.Range"/>. Dispose the stream.
    /// </summary>
    public async ValueTask<Stream> OpenUncountedReadAsync(ByteRange range = default, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _ended) != 0, this);
        Stream content = await OpenContentAsync(range, cancellationToken).ConfigureAwait(false);
        return new CountingStream(_session, content, null, range.Offset);
    }

    private ValueTask<Stream> OpenContentAsync(ByteRange range, CancellationToken cancellationToken) => _session.StoreCallAsync(
        () => _session.User.Store.OpenReadAsync(_session.User.Root.Combine(Entry.Path), range, cancellationToken),
        AuditAction.Download,
        Entry.Path);

    /// <summary>Records the download as delivered and raises the download event.</summary>
    public async ValueTask CompleteAsync()
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
        {
            return;
        }

        _session.Untrack(this);
        long bytes = Interlocked.Read(ref _bytes);
        _session.Audit(AuditAction.Download, AuditOutcome.Succeeded, Entry.Path, bytes: bytes);
        (ByteRange range, bool whole) = _sent.Summarize(Entry.Length);
        await _session.Host.NotifyAsync(_session.Host.Events.OnDownload, new DownloadEvent(_session.User, _session.Connection, Entry, bytes, range, whole))
            .ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _ended, 1) == 0)
        {
            _session.Untrack(this);
            _session.Audit(AuditAction.Download, AuditOutcome.Aborted, Entry.Path, bytes: Interlocked.Read(ref _bytes));
        }

        return default;
    }

    private sealed class CountingStream(TransferSession session, Stream inner, FileDownload? download, long offset) : Stream
    {
        // Where in the file the next read starts.
        private long _at = offset;

        public override bool CanRead => inner.CanRead;

        public override bool CanSeek => inner.CanSeek;

        public override bool CanWrite => false;

        public override long Length => inner.Length;

        public override long Position
        {
            get => inner.Position;
            set
            {
                long before = inner.Position;
                inner.Position = value;
                _at += inner.Position - before;
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            session.ThrowIfEnded();
            try
            {
                return Count(inner.Read(buffer));
            }
            catch (Exception e) when (e is not (FileTransferException or OperationCanceledException))
            {
                throw new RemoteStorageException(innerException: e);
            }
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            session.ThrowIfEnded();
            try
            {
                return Count(await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false));
            }
            catch (Exception e) when (e is not (FileTransferException or OperationCanceledException))
            {
                throw new RemoteStorageException(innerException: e);
            }
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            long before = inner.Position;
            long after = inner.Seek(offset, origin);
            _at += after - before;
            return after;
        }

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask DisposeAsync()
        {
            await inner.DisposeAsync().ConfigureAwait(false);
            await base.DisposeAsync().ConfigureAwait(false);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }

        private int Count(int read)
        {
            if (download is not null)
            {
                Interlocked.Add(ref download._bytes, read);
                download._sent.Add(_at, read);
            }

            _at += read;
            return read;
        }
    }
}

// Which bytes of a file a download has read for the peer: the union of the ranges, so that re-reading a part does not make
// it look like more of the file.
internal sealed class SentRanges
{
    // A peer that reads scattered pieces cannot make this grow without bound. Past it, the file is not known to be whole.
    internal const int MaxPieces = 4096;

    private readonly List<(long Start, long End)> _pieces = [];
    private long _first = long.MaxValue;
    private long _end;
    private long _openedAt;
    private bool _opened;
    private bool _lost;

    public void Opened(long offset)
    {
        lock (_pieces)
        {
            if (!_opened)
            {
                _openedAt = offset;
                _opened = true;
            }
        }
    }

    public void Add(long start, int count)
    {
        if (count <= 0)
        {
            return;
        }

        long end = start + count;
        lock (_pieces)
        {
            _first = Math.Min(_first, start);
            _end = Math.Max(_end, end);

            // The first piece that reaches this one; reads in order find it at the end of the list.
            int low = 0;
            int high = _pieces.Count;
            while (low < high)
            {
                int middle = (low + high) >> 1;
                if (_pieces[middle].End < start)
                {
                    low = middle + 1;
                }
                else
                {
                    high = middle;
                }
            }

            int next = low;
            while (next < _pieces.Count && _pieces[next].Start <= end)
            {
                start = Math.Min(start, _pieces[next].Start);
                end = Math.Max(end, _pieces[next].End);
                next++;
            }

            if (next > low)
            {
                _pieces[low] = (start, end);
                _pieces.RemoveRange(low + 1, next - low - 1);
            }
            else if (_pieces.Count < MaxPieces)
            {
                _pieces.Insert(low, (start, end));
            }
            else
            {
                _lost = true;
            }
        }
    }

    // The span from the first byte read to the last, and whether every byte of a file of this length was read.
    public (ByteRange Range, bool Whole) Summarize(long length)
    {
        lock (_pieces)
        {
            if (_end == 0)
            {
                return (new ByteRange(_openedAt, 0), length == 0);
            }

            bool whole = length == 0 || (!_lost && _pieces is [(0, var covered), ..] && covered >= length);
            return (new ByteRange(_first, _end - _first), whole);
        }
    }
}
