using System.Linq;
using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// A bucket as a storage target. Directories are key prefixes (see <see cref="ObjectFileStore"/>). Uploads of up to one part are
/// a single request; larger ones are multipart uploads that stream with about <see cref="S3ClientSettings.UploadConcurrency"/>
/// + 1 parts in memory, and are aborted on failure. Interrupted uploads can be suspended and resumed for as long as this object
/// lives, keeping whole parts. Objects cannot have their modification time set.
/// </summary>
public sealed class S3FileStore : ObjectFileStore, IResumableFileStore, IMultipartFileStore
{
    private const int MaxParts = 10_000;

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Key, string Owner), Upload> _suspended = [];
    private readonly Dictionary<string, Multipart> _multipart = new(StringComparer.Ordinal);

    /// <summary>Creates a store over a bucket.</summary>
    /// <param name="bucket">The bucket, which must exist.</param>
    /// <param name="settings">How to reach it.</param>
    public S3FileStore(string bucket, S3ClientSettings? settings = null)
        : this(new S3Client(settings), bucket)
    {
    }

    /// <summary>Creates a store over a bucket, sharing a client.</summary>
    public S3FileStore(S3Client client, string bucket)
    {
        ArgumentNullException.ThrowIfNull(client);
        Client = client;
        Bucket = S3Client.RequireBucket(bucket);
    }

    /// <summary>The client.</summary>
    public S3Client Client { get; }

    /// <summary>The bucket.</summary>
    public string Bucket { get; }

    internal static IComparer<string> Utf8Order => KeyOrder;

    private S3ClientSettings Settings => Client.Settings;

    /// <inheritdoc/>
    public ValueTask<long?> GetSuspendedLengthAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return new(_suspended.TryGetValue((KeyOf(path), owner), out Upload? upload) ? upload.Length : null);
        }
    }

    /// <inheritdoc/>
    public ValueTask<IResumableUpload?> ResumeWriteAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_suspended.Remove((KeyOf(path), owner), out Upload? upload))
            {
                upload.State = UploadState.Writing;
                return new(upload);
            }

            return new((IResumableUpload?)null);
        }
    }

    /// <inheritdoc/>
    public async ValueTask DiscardSuspendedAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default)
    {
        Upload? upload;
        lock (_lock)
        {
            _suspended.Remove((KeyOf(path), owner), out upload);
        }

        if (upload is not null)
        {
            upload.State = UploadState.Writing;
            await upload.AbortAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public async ValueTask<string> CreateMultipartUploadAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // The ordinary checks on the destination; this sends nothing that stores anything.
        await (await BeginWriteAsync(path, options, cancellationToken).ConfigureAwait(false)).DisposeAsync().ConfigureAwait(false);
        string key = KeyOf(path);
        string target = options.Inspectable ? StagingKey() : key;
        string id = await Client.CreateMultipartUploadAsync(Bucket, target, PutOptions(options), cancellationToken).ConfigureAwait(false);
        lock (_lock)
        {
            _multipart.Add(id, new Multipart(key, target, options));
        }

        return id;
    }

    /// <inheritdoc/>
    public async ValueTask<UploadPart> UploadPartAsync(VirtualPath path, string uploadId, int partNumber, Stream content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        Multipart upload = Find(path, uploadId);
        if (partNumber is < 1 or > MaxParts)
        {
            throw new TransferProtocolException("The part number is out of range.");
        }

        // Room is taken as the part arrives. What is said about its length only bounds how far it may grow.
        long? declared = DeclaredLengths.Of(content);
        using UploadBudget.Share share = Client.UploadBudget.Open(
            Math.Clamp(declared ?? Settings.MaxPartBytes, 0, Settings.MaxPartBytes), upload.Options.Owner);
        var buffer = new SegmentBuffer { Share = share };
        byte[] chunk = new byte[64 * 1024];
        int read;
        while ((read = await content.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > Settings.MaxPartBytes)
            {
                throw new LimitExceededException("The part is too large.");
            }

            if (buffer.Length + read > declared)
            {
                throw new TransferProtocolException("The part is longer than it was said to be.");
            }

            await share.GrowAsync(buffer.Length + read, cancellationToken).ConfigureAwait(false);
            buffer.Append(chunk.AsSpan(0, read));
        }

        share.Complete();

        UploadPart part = await Client.UploadPartAsync(Bucket, upload.Target, uploadId, partNumber, buffer, cancellationToken).ConfigureAwait(false);
        buffer.Release();
        return part;
    }

    /// <inheritdoc/>
    public async ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Multipart upload = Find(path, uploadId);
        return upload.Completed ?? await Client.ListPartsAsync(Bucket, upload.Target, uploadId, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public async ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        Multipart upload = Find(path, uploadId);
        IReadOnlyList<UploadPart> held = await ListPartsAsync(path, uploadId, cancellationToken).ConfigureAwait(false);
        Dictionary<int, UploadPart> byNumber = held.ToDictionary(static p => p.Number);
        List<UploadPart> chosen = [];
        long length = 0;
        foreach (UploadPart part in parts)
        {
            if ((chosen.Count > 0 && part.Number <= chosen[^1].Number)
                || !byNumber.TryGetValue(part.Number, out UploadPart stored)
                || stored.ETag != part.ETag)
            {
                throw new TransferProtocolException("The part list does not match the uploaded parts.");
            }

            chosen.Add(stored);
            length += stored.Length;
        }

        if (chosen.Count == 0)
        {
            throw new TransferProtocolException("The part list is empty.");
        }

        // A staged object made from a different list cannot be remade: its parts are gone.
        if (upload.Completed is { } completed && !completed.SequenceEqual(chosen))
        {
            throw new TransferProtocolException("The upload was already assembled from a different part list.");
        }

        return new Assembled(this, uploadId, upload, chosen, length);
    }

    /// <inheritdoc/>
    public async ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Multipart upload = Find(path, uploadId);
        if (upload.Completed is null)
        {
            await Client.AbortMultipartUploadAsync(Bucket, upload.Target, uploadId, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await Client.DeleteObjectAsync(Bucket, upload.Target, cancellationToken).ConfigureAwait(false);
        }

        lock (_lock)
        {
            _multipart.Remove(uploadId);
        }
    }

    /// <inheritdoc/>
    protected override async ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken) =>
        await Client.HeadObjectAsync(Bucket, key, cancellationToken).ConfigureAwait(false) is { } info
            ? new FileEntry(VirtualPath.Root, FileEntryKind.File, info.Length, info.LastModified)
            {
                ETag = info.ETag,
                ContentType = info.ContentType,
                Metadata = info.Metadata,
            }
            : null;

    /// <inheritdoc/>
    protected override async ValueTask<ObjectPage> ListObjectsAsync(string prefix, bool delimited, string? continuationToken, int maxItems, CancellationToken cancellationToken)
    {
        // Callers take an empty last page to mean there is nothing, so empty pages in between are skipped.
        for (int empty = 0; ; empty++)
        {
            ObjectPage page = await Client.ListObjectsAsync(Bucket, prefix, delimited ? "/" : null, continuationToken, maxItems, cancellationToken).ConfigureAwait(false);
            if (page.Items.Count > 0 || page.ContinuationToken is null)
            {
                return page;
            }

            if (empty > 1000 || page.ContinuationToken == continuationToken)
            {
                throw new RemoteStorageException("The service sent endless empty listing pages.");
            }

            continuationToken = page.ContinuationToken;
        }
    }

    /// <inheritdoc/>
    protected override ValueTask<Stream> OpenObjectAsync(string key, ByteRange range, CancellationToken cancellationToken) =>
        Client.GetObjectAsync(Bucket, key, range, cancellationToken);

    /// <inheritdoc/>
    protected override ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return new(new Upload(this, key, options));
    }

    /// <inheritdoc/>
    protected override async ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken) =>
        await Client.PutObjectAsync(Bucket, key, default, null, cancellationToken).ConfigureAwait(false);

    /// <inheritdoc/>
    protected override ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken) =>
        Client.DeleteObjectAsync(Bucket, key, cancellationToken);

    /// <inheritdoc/>
    protected override async ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken)
    {
        // A directory marker is made anew: some services that keep directories cannot copy one.
        if (sourceKey.EndsWith('/') && await Client.HeadObjectAsync(Bucket, sourceKey, cancellationToken).ConfigureAwait(false) is { Length: 0 })
        {
            await PutDirectoryMarkerAsync(destinationKey, cancellationToken).ConfigureAwait(false);
            return;
        }

        await Client.CopyObjectAsync(Bucket, sourceKey, Bucket, destinationKey, !overwrite, cancellationToken).ConfigureAwait(false);
    }

    private static S3PutOptions PutOptions(FileWriteOptions options) => new() { ContentType = options.ContentType, Metadata = options.Metadata };

    private string StagingKey() => Settings.StagingPrefix + RandomNumberGenerator.GetHexString(32, lowercase: true);

    private Multipart Find(VirtualPath path, string uploadId)
    {
        ArgumentNullException.ThrowIfNull(uploadId);
        lock (_lock)
        {
            return _multipart.TryGetValue(uploadId, out Multipart? upload) && upload.Key == KeyOf(path)
                ? upload
                : throw new PathNotFoundException("No such upload.");
        }
    }

    private async ValueTask CheckNotThereAsync(string key, CancellationToken cancellationToken)
    {
        if (await Client.HeadObjectAsync(Bucket, key, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("The file already exists.");
        }
    }

    // Moves a staged object to its destination.
    private async ValueTask PublishAsync(string staged, string key, bool overwrite, CancellationToken cancellationToken)
    {
        await Client.CopyObjectAsync(Bucket, staged, Bucket, key, !overwrite, cancellationToken).ConfigureAwait(false);
        await TryDeleteAsync(staged).ConfigureAwait(false);
    }

    private async ValueTask TryDeleteAsync(string key)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            await Client.DeleteObjectAsync(Bucket, key, deadline.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is FileTransferException or OperationCanceledException)
        {
            // Only a staged copy is left behind, for the lifecycle rule.
        }
    }

    private FileEntry Entry(string key, long length, string? etag) =>
        new(VirtualPath.ParseRelative(key), FileEntryKind.File, length, Settings.TimeProvider.GetUtcNow()) { ETag = etag };

    private sealed class Multipart(string key, string target, FileWriteOptions options)
    {
        public string Key { get; } = key;

        // Where the parts go: the key itself, or a staging key when the content must be readable before it is published.
        public string Target { get; } = target;

        public FileWriteOptions Options { get; } = options;

        // Set once the parts have been joined into the staging object.
        public IReadOnlyList<UploadPart>? Completed { get; set; }
    }

    private enum UploadState
    {
        Writing,
        Staged,
        Suspended,
        Done,
    }

    // The staged result of a multipart upload passed through to S3.
    private sealed class Assembled(S3FileStore store, string uploadId, Multipart upload, List<UploadPart> parts, long length) : IFileUpload
    {
        private bool _ended;

        public long Length => length;

        public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("An assembled upload takes no more data.");

        public async ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default)
        {
            Require();
            if (!upload.Options.Inspectable)
            {
                throw new InvalidOperationException("The upload was not begun as inspectable.");
            }

            if (upload.Completed is null)
            {
                await store.Client.CompleteMultipartUploadAsync(store.Bucket, upload.Target, uploadId, parts, false, cancellationToken).ConfigureAwait(false);
                upload.Completed = parts;
            }

            return await store.Client.GetObjectAsync(store.Bucket, upload.Target, ByteRange.All, cancellationToken).ConfigureAwait(false);
        }

        public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default)
        {
            Require();
            bool overwrite = upload.Options.Overwrite;
            if (!overwrite)
            {
                await store.CheckNotThereAsync(upload.Key, cancellationToken).ConfigureAwait(false);
            }

            string? etag = null;
            if (upload.Target == upload.Key)
            {
                etag = await store.Client.CompleteMultipartUploadAsync(store.Bucket, upload.Key, uploadId, parts, !overwrite, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                if (upload.Completed is null)
                {
                    await store.Client.CompleteMultipartUploadAsync(store.Bucket, upload.Target, uploadId, parts, false, cancellationToken).ConfigureAwait(false);
                    upload.Completed = parts;
                }

                await store.PublishAsync(upload.Target, upload.Key, overwrite, cancellationToken).ConfigureAwait(false);
            }

            lock (store._lock)
            {
                store._multipart.Remove(uploadId);
            }

            _ended = true;
            return store.Entry(upload.Key, length, etag);
        }

        // The parts, or the staged object made of them, stay until the multipart upload itself is aborted.
        public ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            _ended = true;
            return default;
        }

        public ValueTask DisposeAsync() => AbortAsync();

        private void Require()
        {
            if (_ended)
            {
                throw new InvalidOperationException("The upload has already ended.");
            }
        }
    }

    // One streamed upload: a single request if it fits in one part, otherwise a multipart upload.
    private sealed class Upload(S3FileStore store, string key, FileWriteOptions options) : IResumableUpload
    {
        private readonly List<UploadPart> _parts = [];
        private readonly Queue<Task<UploadPart>> _sending = [];
        private SegmentBuffer _buffer = new();
        private CancellationTokenSource _cancel = new();
        private string? _uploadId;
        private string _target = "";
        private bool _staged;
        private Exception? _failure;

        // Bytes in the parts sent or on their way.
        private long _sent;

        // The size of the part being filled.
        private int PartSize => PartSizes.Of(_parts.Count + _sending.Count + 1, store.Settings.PartSize, options.LengthHint, MaxParts);

        public UploadState State { get; set; }

        public long Length { get; private set; }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            Require(UploadState.Writing);
            while (!data.IsEmpty)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // A full part is sent only once more data follows it, so the last part is never empty.
                if (_buffer.Length == PartSize)
                {
                    await SendPartAsync(cancellationToken).ConfigureAwait(false);
                }

                int count = (int)Math.Min(data.Length, PartSize - _buffer.Length);
                _buffer.Share ??= store.Client.UploadBudget.Open(PartSize, options.Owner);
                await _buffer.Share.GrowAsync(_buffer.Length + count, cancellationToken).ConfigureAwait(false);
                Require(UploadState.Writing);
                _buffer.Append(data.Span[..count]);
                data = data[count..];
                Length += count;
            }
        }

        public async ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default)
        {
            _buffer.Share?.Complete();
            if (!options.Inspectable)
            {
                throw new InvalidOperationException("The upload was not begun as inspectable.");
            }

            if (State != UploadState.Staged)
            {
                Require(UploadState.Writing);
                if (_uploadId is not null)
                {
                    await CompletePartsAsync(cancellationToken).ConfigureAwait(false);
                    _staged = true;
                }

                State = UploadState.Staged;
            }

            return _staged
                ? await store.Client.GetObjectAsync(store.Bucket, _target, ByteRange.All, cancellationToken).ConfigureAwait(false)
                : _buffer.OpenRead();
        }

        public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default)
        {
            _buffer.Share?.Complete();
            if (State != UploadState.Staged)
            {
                Require(UploadState.Writing);
            }

            if (!options.Overwrite)
            {
                await store.CheckNotThereAsync(key, cancellationToken).ConfigureAwait(false);
            }

            string? etag = null;
            if (_staged)
            {
                await store.PublishAsync(_target, key, options.Overwrite, cancellationToken).ConfigureAwait(false);
            }
            else if (_uploadId is null)
            {
                S3PutOptions put = PutOptions(options) with { IfNoneExists = !options.Overwrite };
                etag = await store.Client.PutAsync(store.Bucket, key, _buffer, put, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                etag = await CompletePartsAsync(cancellationToken).ConfigureAwait(false);
                if (_target != key)
                {
                    _staged = true;
                    await store.PublishAsync(_target, key, options.Overwrite, cancellationToken).ConfigureAwait(false);
                }
            }

            State = UploadState.Done;
            _buffer.Release();
            return store.Entry(key, Length, etag);
        }

        public async ValueTask SuspendAsync(string owner, CancellationToken cancellationToken = default)
        {
            Require(UploadState.Writing);

            // Only whole parts can be kept: some services require all parts but the last to be the same size.
            if (_buffer.Length == PartSize)
            {
                await SendPartAsync(cancellationToken).ConfigureAwait(false);
            }

            while (_sending.Count > 0)
            {
                await ReapAsync(cancellationToken).ConfigureAwait(false);
            }

            _buffer.Release();
            Length = _sent;

            Upload? previous;
            lock (store._lock)
            {
                store._suspended.Remove((key, owner), out previous);
                State = UploadState.Suspended;
                store._suspended[(key, owner)] = this;
            }

            if (previous is not null)
            {
                previous.State = UploadState.Writing;
                await previous.AbortAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public async ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            if (State is UploadState.Done or UploadState.Suspended)
            {
                return;
            }

            State = UploadState.Done;
            await DiscardAsync().ConfigureAwait(false);
        }

        public ValueTask DisposeAsync() => AbortAsync();

        // Leaves nothing behind in the bucket. Parts still being sent are waited for first: one that arrived after the abort
        // could stay stored.
        private async ValueTask DiscardAsync()
        {
            _cancel.CancelAfter(TimeSpan.FromMinutes(1));
            while (_sending.Count > 0)
            {
                Task<UploadPart> task = _sending.Dequeue();
                await ((Task)task).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                _ = task.Exception;
            }

            if (_staged)
            {
                await store.TryDeleteAsync(_target).ConfigureAwait(false);
            }
            else if (_uploadId is not null)
            {
                await store.Client.TryAbortAsync(store.Bucket, _target, _uploadId).ConfigureAwait(false);
            }

            _uploadId = null;
            _staged = false;
            _buffer.Release();
            _cancel.Dispose();
        }

        private async ValueTask SendPartAsync(CancellationToken cancellationToken)
        {
            if (_uploadId is null)
            {
                _target = options.Inspectable ? store.StagingKey() : key;
                _uploadId = await store.Client.CreateMultipartUploadAsync(store.Bucket, _target, PutOptions(options), cancellationToken).ConfigureAwait(false);
            }

            int number = _parts.Count + _sending.Count + 1;
            if (number > MaxParts)
            {
                throw new LimitExceededException("The file needs more parts than S3 allows.");
            }

            while (_sending.Count >= store.Settings.UploadConcurrency)
            {
                await ReapAsync(cancellationToken).ConfigureAwait(false);
            }

            SegmentBuffer full = _buffer;
            full.Share?.Complete();
            _buffer = new SegmentBuffer();
            _sent += full.Length;
            _sending.Enqueue(Send(number, full, _uploadId, _cancel.Token));

            async Task<UploadPart> Send(int part, SegmentBuffer content, string uploadId, CancellationToken token)
            {
                try
                {
                    UploadPart sent = await store.Client.UploadPartAsync(store.Bucket, _target, uploadId, part, content, token).ConfigureAwait(false);
                    content.Release();
                    return sent;
                }
                finally
                {
                    content.ReturnShare();
                }
            }
        }

        // Waits for the oldest part being sent. A failed part ends the upload, so that no parts are left behind.
        private async ValueTask ReapAsync(CancellationToken cancellationToken)
        {
            Task<UploadPart> oldest = _sending.Peek();
            try
            {
                UploadPart part = await oldest.WaitAsync(cancellationToken).ConfigureAwait(false);
                _ = _sending.Dequeue();
                _parts.Add(part);
            }
            catch (Exception e) when (oldest.IsCompleted && !oldest.IsCompletedSuccessfully)
            {
                _failure = e;
                State = UploadState.Done;
                await DiscardAsync().ConfigureAwait(false);
                throw;
            }
        }

        private async ValueTask<string?> CompletePartsAsync(CancellationToken cancellationToken)
        {
            if (_buffer.Length > 0)
            {
                await SendPartAsync(cancellationToken).ConfigureAwait(false);
            }

            while (_sending.Count > 0)
            {
                await ReapAsync(cancellationToken).ConfigureAwait(false);
            }

            bool conditional = !options.Overwrite && _target == key;
            string? etag = await store.Client.CompleteMultipartUploadAsync(store.Bucket, _target, _uploadId!, _parts, conditional, cancellationToken).ConfigureAwait(false);
            _uploadId = null;
            return etag;
        }

        private void Require(UploadState state)
        {
            if (_failure is not null)
            {
                throw new RemoteStorageException("The upload failed earlier and was discarded.", _failure)
                {
                    ErrorCode = (_failure as FileTransferException)?.ErrorCode,
                };
            }

            if (State != state)
            {
                throw new InvalidOperationException("The upload is not in a state that allows this.");
            }
        }
    }
}
