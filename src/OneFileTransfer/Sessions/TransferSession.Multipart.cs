using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Sessions;

/// <summary>A multipart upload that has not ended.</summary>
/// <param name="Path">The destination, relative to the user's root.</param>
/// <param name="UploadId">The id to pass back.</param>
public readonly record struct PendingUpload(VirtualPath Path, string UploadId);

public sealed partial class TransferSession
{
    /// <summary>True when the multipart members work on this user's storage target.</summary>
    public bool SupportsMultipart => Store is IMultipartFileStore;

    /// <summary>
    /// Starts a multipart upload, whose parts may arrive in any order over several sessions. Needs <see cref="Permissions.Write"/>.
    /// Only <see cref="UploadOptions.Overwrite"/>, <see cref="UploadOptions.CreateParents"/>, the content type and the metadata
    /// apply.
    /// </summary>
    /// <exception cref="LimitExceededException">The user has too many pending uploads.</exception>
    /// <exception cref="OperationNotSupportedException">The storage target has no multipart support.</exception>
    public async ValueTask<string> CreateMultipartUploadAsync(VirtualPath path, UploadOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new UploadOptions();
        Demand(Permissions.Write, AuditAction.Upload, path);
        IMultipartFileStore store = Multipart();
        FileEntry? existing = await CheckDestinationAsync(path, options, cancellationToken).ConfigureAwait(false);
        if (Ledger.PendingUploads(User.Name) >= Host.Limits.MaxPendingUploadsPerUser)
        {
            Audit(AuditAction.Upload, AuditOutcome.Denied, path, "too many pending uploads");
            throw new LimitExceededException("Too many pending uploads.") { ErrorCode = TransferHost.PendingUploadLimitErrorCode };
        }

        VirtualPath storePath = StorePath(path);
        string id = await StoreCallAsync(
            () => store.CreateMultipartUploadAsync(storePath, WriteOptions(Permitted(options, existing)), cancellationToken),
            AuditAction.Upload,
            path).ConfigureAwait(false);
        lock (Ledger.SyncRoot)
        {
            Ledger.Multipart[id] = new MultipartRecord(User.Name, storePath);
        }

        Audit(AuditAction.Upload, AuditOutcome.Started, path, "multipart");
        return id;
    }

    /// <summary>Uploads or replaces one part. Needs <see cref="Permissions.Write"/>. Parts hold quota until the upload ends.</summary>
    /// <param name="path">The destination the upload was created for.</param>
    /// <param name="uploadId">The id from creation.</param>
    /// <param name="partNumber">From 1 to <see cref="Limits.TransferLimits.MaxPartsPerUpload"/>.</param>
    /// <param name="content">The part, read to its end.</param>
    /// <param name="cancellationToken">Cancels the operation.</param>
    /// <exception cref="PathNotFoundException">There is no such upload for this path.</exception>
    public ValueTask<UploadPart> UploadPartAsync(VirtualPath path, string uploadId, int partNumber, Stream content, CancellationToken cancellationToken = default) =>
        UploadPartAsync(path, uploadId, partNumber, content, declared: null, cancellationToken);

    // declared: the length the peer says the part has, where the protocol has it say so.
    internal async ValueTask<UploadPart> UploadPartAsync(
        VirtualPath path, string uploadId, int partNumber, Stream content, long? declared, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);
        Demand(Permissions.Write, AuditAction.Upload, path);
        IMultipartFileStore store = Multipart();
        if (partNumber < 1 || partNumber > Host.Limits.MaxPartsPerUpload)
        {
            throw new TransferProtocolException("The part number is out of range.");
        }

        if (User.QuotaBytes is not null)
        {
            await CountUsageAsync(cancellationToken).ConfigureAwait(false);
        }

        MultipartRecord record = await RecordAsync(store, path, uploadId, cancellationToken).ConfigureAwait(false);
        long others;
        long replacing;
        lock (Ledger.SyncRoot)
        {
            long before = record.Parts.GetValueOrDefault(partNumber);
            others = record.Total - before;
            replacing = Math.Min(before, record.Charged);
        }

        if (declared is { } length)
        {
            RefuseDeclared(path, length, Host.Limits.MaxFileBytes - others, replacing);
        }

        var meter = new PartStream(content, this, path, Host.Limits.MaxFileBytes - others);
        UploadPart part;
        try
        {
            part = await StoreCallAsync(
                () => store.UploadPartAsync(StorePath(path), uploadId, partNumber, meter, cancellationToken),
                AuditAction.Upload,
                path).ConfigureAwait(false);
        }
        catch
        {
            Ledger.Release(meter.Charged);

            // Report why the content was cut off even if the store wrapped it.
            if (meter.Failure is { } failure)
            {
                throw failure;
            }

            throw;
        }

        lock (Ledger.SyncRoot)
        {
            // The upload may have ended while this part was arriving; its reservations are gone with it.
            if (!Ledger.Multipart.ContainsKey(uploadId))
            {
                Ledger.Release(meter.Charged);
                return part;
            }

            // The part this one replaced no longer holds quota.
            long replaced = Math.Min(record.Parts.GetValueOrDefault(partNumber), record.Charged);
            record.Parts[partNumber] = part.Length;
            record.Charged += meter.Charged - replaced;
            Ledger.Release(replaced);
        }

        return part;
    }

    /// <summary>
    /// Uploads one part taken from a range of an existing file. Needs <see cref="Permissions.Read"/> and
    /// <see cref="Permissions.Write"/>. No download event is raised.
    /// </summary>
    /// <exception cref="PathNotFoundException">There is no such source file, or no such upload for this path.</exception>
    /// <exception cref="TransferProtocolException">The range is not inside the source.</exception>
    public ValueTask<UploadPart> CopyPartAsync(
        VirtualPath source,
        ByteRange range,
        VirtualPath destination,
        string uploadId,
        int partNumber,
        CancellationToken cancellationToken = default) =>
        CopyPartAsync(source, range, destination, uploadId, partNumber, null, cancellationToken);

    /// <summary>
    /// As the other overload, and shows the caller the bytes of the part as they are copied, in order, for instance to compute a
    /// checksum of them. Each block is valid only during the call, which must not change it. The part is stored only if this
    /// method returns.
    /// </summary>
    public async ValueTask<UploadPart> CopyPartAsync(
        VirtualPath source,
        ByteRange range,
        VirtualPath destination,
        string uploadId,
        int partNumber,
        Action<ReadOnlyMemory<byte>>? onContent,
        CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Read | Permissions.Write, AuditAction.Copy, source);
        FileEntry? from = await FindAsync(source, AuditAction.Copy, source, cancellationToken).ConfigureAwait(false);
        if (from is null || from.IsDirectory)
        {
            throw new PathNotFoundException("No such file.");
        }

        if (range.Offset < 0 || range.Offset > from.Length || range.Length is { } length && (length < 0 || length > from.Length - range.Offset))
        {
            throw new TransferProtocolException("The range is not inside the source file.") { ReplyCode = 416 };
        }

        Stream content = await StoreCallAsync(
            () => Store.OpenReadAsync(StorePath(source), range, cancellationToken),
            AuditAction.Copy,
            source).ConfigureAwait(false);
        await using (content.ConfigureAwait(false))
        {
            Stream read = onContent is null ? content : new ObservedStream(content, onContent);
            UploadPart part = await UploadPartAsync(destination, uploadId, partNumber, read, cancellationToken).ConfigureAwait(false);
            Audit(AuditAction.Copy, AuditOutcome.Succeeded, source, destination, "part");
            return part;
        }
    }

    /// <summary>
    /// The multipart uploads this user has pending that this process has seen, ordered by path and then id. Uploads left over
    /// from an earlier process are not listed until a part is added to them. Needs <see cref="Permissions.Write"/>.
    /// </summary>
    public IReadOnlyList<PendingUpload> ListMultipartUploads()
    {
        Demand(Permissions.Write, AuditAction.Upload, VirtualPath.Root);
        List<PendingUpload> uploads = [];
        lock (Ledger.SyncRoot)
        {
            foreach ((string id, MultipartRecord record) in Ledger.Multipart)
            {
                if (record.UserName == User.Name && record.StorePath.IsWithin(User.Root))
                {
                    uploads.Add(new PendingUpload(record.StorePath.RelativeTo(User.Root), id));
                }
            }
        }

        uploads.Sort(static (a, b) =>
        {
            int byPath = string.CompareOrdinal(a.Path.Value, b.Path.Value);
            return byPath != 0 ? byPath : string.CompareOrdinal(a.UploadId, b.UploadId);
        });
        return uploads;
    }

    /// <summary>The parts received so far. Needs <see cref="Permissions.Write"/>.</summary>
    public async ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Upload, path);
        IMultipartFileStore store = Multipart();
        return await StoreCallAsync(() => store.ListPartsAsync(StorePath(path), uploadId, cancellationToken), AuditAction.Upload, path).ConfigureAwait(false);
    }

    /// <summary>
    /// Joins the parts into the file, with the same pre-commit hook, quota check and single upload event as any upload. Needs
    /// <see cref="Permissions.Write"/>. A rejected upload is discarded; after other failures it stays pending.
    /// </summary>
    /// <exception cref="TransferProtocolException">The part list does not match what was uploaded.</exception>
    public async ValueTask<FileEntry> CompleteMultipartUploadAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        Demand(Permissions.Write, AuditAction.Upload, path);
        IMultipartFileStore store = Multipart();
        MultipartRecord record = await RecordAsync(store, path, uploadId, cancellationToken).ConfigureAwait(false);
        VirtualPath storePath = StorePath(path);
        FileEntry entry;
        long length;
        try
        {
            IFileUpload assembled = await StoreCallAsync(
                () => store.AssembleAsync(storePath, uploadId, parts, cancellationToken),
                AuditAction.Upload,
                path).ConfigureAwait(false);
            Task? stillRunning = null;
            try
            {
                length = assembled.Length;
                if (length > Host.Limits.MaxFileBytes)
                {
                    throw new LimitExceededException("The file is too large.");
                }

                entry = await CommitAsync(assembled, path, cancellationToken).ConfigureAwait(false);
            }
            catch (StoreAbandonedException e)
            {
                stillRunning = e.Running;
                throw;
            }
            finally
            {
                if (stillRunning is null)
                {
                    await assembled.DisposeAsync().ConfigureAwait(false);
                }
                else
                {
                    _ = DisposeAfterAsync(stillRunning, assembled);
                }
            }
        }
        catch (UploadRejectedException)
        {
            await AbortRecordAsync(store, path, uploadId, AuditOutcome.Denied, "rejected", CancellationToken.None).ConfigureAwait(false);
            throw;
        }
        catch (FileTransferException e)
        {
            Audit(AuditAction.Upload, e is QuotaExceededException or LimitExceededException ? AuditOutcome.Denied : AuditOutcome.Failed, path, e.GetType().Name);
            throw;
        }

        Forget(uploadId, record);
        Audit(AuditAction.Upload, AuditOutcome.Succeeded, path, null, "multipart", length);
        await NotifyUploadAsync(entry).ConfigureAwait(false);
        return entry;
    }

    /// <summary>Discards a multipart upload. Needs <see cref="Permissions.Write"/>.</summary>
    public async ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Demand(Permissions.Write, AuditAction.Upload, path);
        using Publication publication = BeginPublishing();
        await AbortRecordAsync(Multipart(), path, uploadId, AuditOutcome.Aborted, "multipart", cancellationToken).ConfigureAwait(false);
    }

    private IMultipartFileStore Multipart() =>
        Store as IMultipartFileStore ?? throw new OperationNotSupportedException("This storage target has no multipart support.");

    private async ValueTask AbortRecordAsync(IMultipartFileStore store, VirtualPath path, string uploadId, AuditOutcome outcome, string detail, CancellationToken cancellationToken)
    {
        VirtualPath storePath = StorePath(path);
        await AwaitChangeAsync(() => store.AbortMultipartUploadAsync(storePath, uploadId, cancellationToken), AuditAction.Upload, path).ConfigureAwait(false);
        MultipartRecord? record;
        lock (Ledger.SyncRoot)
        {
            Ledger.Multipart.TryGetValue(uploadId, out record);
        }

        if (record is not null)
        {
            Forget(uploadId, record);
        }

        Audit(AuditAction.Upload, outcome, path, detail);
    }

    private void Forget(string uploadId, MultipartRecord record)
    {
        lock (Ledger.SyncRoot)
        {
            if (Ledger.Multipart.Remove(uploadId))
            {
                Ledger.Release(record.Charged);
            }
        }
    }

    // The store is asked every time: it alone knows that the id belongs to the path. It also knows about uploads that outlived
    // this process.
    private async ValueTask<MultipartRecord> RecordAsync(IMultipartFileStore store, VirtualPath path, string uploadId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(uploadId);
        VirtualPath storePath = StorePath(path);
        IReadOnlyList<UploadPart> parts = await StoreCallAsync(
            () => store.ListPartsAsync(storePath, uploadId, cancellationToken),
            AuditAction.Upload,
            path).ConfigureAwait(false);
        lock (Ledger.SyncRoot)
        {
            if (!Ledger.Multipart.TryGetValue(uploadId, out MultipartRecord? record))
            {
                record = new MultipartRecord(User.Name, storePath);
                foreach (UploadPart part in parts)
                {
                    record.Parts[part.Number] = part.Length;
                }

                // Already stored, so held against the quota even if that now exceeds it.
                if (User.QuotaBytes is not null)
                {
                    record.Charged = record.Total;
                    Ledger.TryReserve(record.Charged, long.MaxValue);
                }

                Ledger.Multipart.Add(uploadId, record);
            }

            return record;
        }
    }

    // Shows each block to a caller as it is read.
    private sealed class ObservedStream(Stream inner, Action<ReadOnlyMemory<byte>> onContent) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            onContent(buffer[..count]);
            return count;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    // Holds a part to the size limit and the quota while the store reads it.
    private sealed class PartStream(Stream inner, TransferSession session, VirtualPath path, long room) : Stream, IDeclaredLength
    {
        private long _read;

        public long Charged { get; private set; }

        public FileTransferException? Failure { get; private set; }

        public long? DeclaredLength => DeclaredLengths.Of(inner);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _read;
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count;
            try
            {
                count = await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not (FileTransferException or OperationCanceledException))
            {
                throw Failure = new TransferProtocolException("The transfer was interrupted.", e);
            }

            return Count(count);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        // Synchronous reads are not offered: request bodies are read asynchronously.
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        private int Count(int count)
        {
            _read += count;
            if (_read > room)
            {
                session.Audit(AuditAction.Upload, AuditOutcome.Denied, path, "file too large");
                throw Failure = new LimitExceededException("The file is too large.");
            }

            if (session.User.QuotaBytes is { } quota)
            {
                if (!session.Ledger.TryReserve(count, quota))
                {
                    session.Audit(AuditAction.Upload, AuditOutcome.Denied, path, "quota exceeded");
                    throw Failure = new QuotaExceededException();
                }

                Charged += count;
            }

            return count;
        }
    }
}
