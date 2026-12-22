using System.Buffers;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>How a peer wants to upload.</summary>
public sealed record UploadOptions
{
    /// <summary>Replace an existing file (the default). <see cref="Permissions.Write"/> covers overwriting.</summary>
    public bool Overwrite { get; init; } = true;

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

    // Whether a file was there when the upload was opened.
    internal bool Replaces { get; init; }

    internal TransferSession Session => _session;

    private bool _checked;

    /// <summary>Appends data. A failure other than misuse means this upload can no longer complete.</summary>
    /// <exception cref="QuotaExceededException">The user's quota would be exceeded; the upload is discarded.</exception>
    /// <exception cref="LimitExceededException">The file would be too large; the upload is discarded.</exception>
    public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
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
            await RequireWholeAsync().ConfigureAwait(false);
            FileEntry entry;
            try
            {
                entry = await _session.CommitAsync(_upload, Path, cancellationToken, _checked).ConfigureAwait(false);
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

    private ValueTask FailedAsync(Exception e) => EndAsync(
        State.Aborted,
        e is UploadRejectedException or QuotaExceededException or PermissionDeniedException ? AuditOutcome.Denied : AuditOutcome.Failed,
        e.GetType().Name);

    /// <summary>Keeps the upload so that <see cref="TransferSession.ResumeUploadAsync"/> can continue it.</summary>
    /// <exception cref="OperationNotSupportedException">The store cannot keep partial uploads; dispose to discard.</exception>
    /// <exception cref="LimitExceededException">The user has too many pending uploads; the upload is discarded.</exception>
    public async ValueTask SuspendAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_state is not (State.Open or State.Interrupted))
            {
                throw new InvalidOperationException("The upload has already ended.");
            }

            if (_upload is not IResumableUpload resumable || _session.User.Store is not IResumableFileStore)
            {
                throw new OperationNotSupportedException("This storage target cannot keep partial uploads.");
            }

            if (_session.Ledger.PendingUploads(_session.User.Name) >= _session.Host.Limits.MaxPendingUploadsPerUser)
            {
                await EndAsync(State.Aborted, AuditOutcome.Denied, "too many pending uploads").ConfigureAwait(false);
                throw new LimitExceededException("Too many pending uploads.");
            }

            await _session.StoreCallAsync(
                async () =>
                {
                    await resumable.SuspendAsync(cancellationToken).ConfigureAwait(false);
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

        Finish();
        _session.Audit(AuditAction.Upload, outcome, Path, bytes: length, detail: detail);
    }

    private void Finish()
    {
        _session.Ledger.Release(_charge);
        _charge = 0;
        _session.Untrack(this);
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
        Stream content = await _session.StoreCallAsync(
            () => _session.User.Store.OpenReadAsync(_session.User.Root.Combine(Entry.Path), range, cancellationToken),
            AuditAction.Download,
            Entry.Path).ConfigureAwait(false);
        return new CountingStream(content, this);
    }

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
        await _session.Host.NotifyAsync(_session.Host.Events.OnDownload, new DownloadEvent(_session.User, _session.Connection, Entry, bytes)).ConfigureAwait(false);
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

    private sealed class CountingStream(Stream inner, FileDownload download) : Stream
    {
        public override bool CanRead => inner.CanRead;

        public override bool CanSeek => inner.CanSeek;

        public override bool CanWrite => false;

        public override long Length => inner.Length;

        public override long Position
        {
            get => inner.Position;
            set => inner.Position = value;
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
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
            try
            {
                return Count(await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false));
            }
            catch (Exception e) when (e is not (FileTransferException or OperationCanceledException))
            {
                throw new RemoteStorageException(innerException: e);
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);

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
            Interlocked.Add(ref download._bytes, read);
            return read;
        }
    }
}
