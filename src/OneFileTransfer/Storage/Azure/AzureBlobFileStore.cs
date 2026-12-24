using System.Linq;
using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// A blob container as a storage target. Directories are name prefixes (see <see cref="ObjectFileStore"/>). Uploads of up to
/// one block are a single request; larger ones are block uploads that stream with about
/// <see cref="AzureBlobClientSettings.UploadConcurrency"/> + 1 blocks in memory. Uncommitted blocks are invisible, and the
/// service drops them after a week, or as soon as another write to the same name commits; an upload overtaken like that fails
/// with <see cref="PathConflictException"/>. Interrupted uploads can be suspended and resumed for as long as this object lives.
/// Blobs cannot have their modification time set.
/// </summary>
public sealed class AzureBlobFileStore : ObjectFileStore, IResumableFileStore, IMultipartFileStore
{
    private const int MaxParts = 10_000;

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Key, string Owner), Upload> _suspended = [];
    private readonly Dictionary<string, Multipart> _multipart = new(StringComparer.Ordinal);

    /// <summary>Creates a store over a container.</summary>
    /// <param name="container">The container, which must exist.</param>
    /// <param name="settings">How to reach it.</param>
    public AzureBlobFileStore(string container, AzureBlobClientSettings? settings = null)
        : this(new AzureBlobClient(settings), container)
    {
    }

    /// <summary>Creates a store over a container, sharing a client.</summary>
    public AzureBlobFileStore(AzureBlobClient client, string container)
    {
        ArgumentNullException.ThrowIfNull(client);
        Client = client;
        Container = AzureBlobClient.RequireContainer(container);
    }

    /// <summary>The client.</summary>
    public AzureBlobClient Client { get; }

    /// <summary>The container.</summary>
    public string Container { get; }

    internal static IComparer<string> Utf8Order => KeyOrder;

    private AzureBlobClientSettings Settings => Client.Settings;

    /// <inheritdoc/>
    public ValueTask<long?> GetSuspendedLengthAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return new(_suspended.TryGetValue((KeyOf(path), owner), out Upload? upload) ? upload.Length : null);
        }
    }

    /// <inheritdoc/>
    public async ValueTask<IResumableUpload?> ResumeWriteAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default)
    {
        Upload? upload;
        lock (_lock)
        {
            if (!_suspended.Remove((KeyOf(path), owner), out upload))
            {
                return null;
            }
        }

        // The service may have dropped the blocks in the meantime.
        bool remain;
        try
        {
            remain = await upload.BlocksRemainAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            // Not known either way, so it stays suspended for another try.
            lock (_lock)
            {
                _suspended.TryAdd((KeyOf(path), owner), upload);
            }

            throw;
        }

        if (!remain)
        {
            return null;
        }

        upload.State = UploadState.Writing;
        return upload;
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
        var upload = new Multipart(key, options.Inspectable ? StagingName() : key, options);
        string id = Convert.ToHexStringLower(upload.Id);
        lock (_lock)
        {
            _multipart.Add(id, upload);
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

        // The hash is in the block id and is the part's tag, so a completion gets exactly the content it names.
#pragma warning disable CA5351
        byte[] md5 = Convert.FromHexString(buffer.Hash(HashAlgorithmName.MD5));
#pragma warning restore CA5351
        var part = new UploadPart(partNumber, buffer.Length, Convert.ToHexStringLower(md5));
        if (part.Length > 0)
        {
            await Client.PutBlockAsync(Container, upload.Target, AzureBlobClient.BlockId(upload.Id, partNumber, md5), buffer, cancellationToken).ConfigureAwait(false);
        }

        buffer.Release();
        lock (_lock)
        {
            upload.Parts[partNumber] = part;
        }

        return part;
    }

    /// <inheritdoc/>
    public ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Multipart upload = Find(path, uploadId);
        lock (_lock)
        {
            return new([.. upload.Parts.Values]);
        }
    }

    /// <inheritdoc/>
    public async ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        Multipart upload = Find(path, uploadId);
        Dictionary<int, UploadPart> byNumber = (await ListPartsAsync(path, uploadId, cancellationToken).ConfigureAwait(false)).ToDictionary(static p => p.Number);
        List<UploadPart> chosen = [];
        foreach (UploadPart part in parts)
        {
            if ((chosen.Count > 0 && part.Number <= chosen[^1].Number)
                || !byNumber.TryGetValue(part.Number, out UploadPart stored)
                || stored.ETag != part.ETag)
            {
                throw new TransferProtocolException("The part list does not match the uploaded parts.");
            }

            chosen.Add(stored);
        }

        if (chosen.Count == 0)
        {
            throw new TransferProtocolException("The part list is empty.");
        }

        // Once the blocks have made the staged blob, the ones left out are gone.
        if (upload.Completed is { } completed && !completed.SequenceEqual(chosen))
        {
            throw new TransferProtocolException("The upload was already assembled from a different part list.");
        }

        return new Assembled(this, uploadId, upload, chosen);
    }

    /// <inheritdoc/>
    public async ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Multipart upload = Find(path, uploadId);
        if (upload.Completed is not null)
        {
            await Client.DeleteBlobAsync(Container, upload.Target, cancellationToken).ConfigureAwait(false);
        }

        // The service has no way to delete uncommitted blocks; it drops them itself.
        lock (_lock)
        {
            _multipart.Remove(uploadId);
        }
    }

    /// <inheritdoc/>
    protected override async ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken) =>
        await Client.GetPropertiesAsync(Container, key, cancellationToken).ConfigureAwait(false) is { } info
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
            ObjectPage page = await Client.ListBlobsAsync(Container, prefix, delimited ? "/" : null, continuationToken, maxItems, cancellationToken).ConfigureAwait(false);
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
        Client.GetBlobAsync(Container, key, range, cancellationToken);

    /// <inheritdoc/>
    protected override ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return new(new Upload(this, key, options));
    }

    /// <inheritdoc/>
    protected override async ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken) =>
        await Client.PutBlobAsync(Container, key, default, null, cancellationToken).ConfigureAwait(false);

    /// <inheritdoc/>
    protected override ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken) =>
        Client.DeleteBlobAsync(Container, key, cancellationToken);

    /// <inheritdoc/>
    protected override ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken) =>
        Client.CopyBlobAsync(Container, sourceKey, Container, destinationKey, !overwrite, cancellationToken);

    private static AzureBlobPutOptions PutOptions(FileWriteOptions options, bool ifNoneExists) =>
        new() { ContentType = options.ContentType, Metadata = options.Metadata, IfNoneExists = ifNoneExists };

    private string StagingName() => Settings.StagingPrefix + RandomNumberGenerator.GetHexString(32, lowercase: true);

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
        if (await Client.GetPropertiesAsync(Container, key, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("The file already exists.");
        }
    }

    // Moves a staged blob to its destination.
    private async ValueTask PublishAsync(string staged, string key, bool overwrite, CancellationToken cancellationToken)
    {
        await Client.CopyBlobAsync(Container, staged, Container, key, !overwrite, cancellationToken).ConfigureAwait(false);
        await TryDeleteAsync(staged).ConfigureAwait(false);
    }

    private async ValueTask TryDeleteAsync(string key)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        try
        {
            await Client.DeleteBlobAsync(Container, key, deadline.Token).ConfigureAwait(false);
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
        public byte[] Id { get; } = RandomNumberGenerator.GetBytes(16);

        public string Key { get; } = key;

        // Where the blocks go: the name itself, or a staging name when the content must be readable before it is published.
        public string Target { get; } = target;

        public FileWriteOptions Options { get; } = options;

        public SortedDictionary<int, UploadPart> Parts { get; } = [];

        // Set once the blocks have been committed as the staging blob.
        public IReadOnlyList<UploadPart>? Completed { get; set; }

        public List<string> BlockIds(IEnumerable<UploadPart> parts) =>
            [.. parts.Where(static p => p.Length > 0).Select(p => AzureBlobClient.BlockId(Id, p.Number, Convert.FromHexString(p.ETag)))];
    }

    private enum UploadState
    {
        Writing,
        Staged,
        Suspended,
        Done,
    }

    // The staged result of a multipart upload passed through as blocks.
    private sealed class Assembled(AzureBlobFileStore store, string uploadId, Multipart upload, List<UploadPart> parts) : IFileUpload
    {
        private bool _ended;

        public long Length { get; } = parts.Sum(static p => p.Length);

        public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("An assembled upload takes no more data.");

        public async ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default)
        {
            Require();
            if (!upload.Options.Inspectable)
            {
                throw new InvalidOperationException("The upload was not begun as inspectable.");
            }

            await StageAsync(cancellationToken).ConfigureAwait(false);
            return await store.Client.GetBlobAsync(store.Container, upload.Target, ByteRange.All, cancellationToken).ConfigureAwait(false);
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
                etag = await store.Client.PutBlockListAsync(
                    store.Container, upload.Key, upload.BlockIds(parts), PutOptions(upload.Options, !overwrite), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await StageAsync(cancellationToken).ConfigureAwait(false);
                await store.PublishAsync(upload.Target, upload.Key, overwrite, cancellationToken).ConfigureAwait(false);
            }

            lock (store._lock)
            {
                store._multipart.Remove(uploadId);
            }

            _ended = true;
            return store.Entry(upload.Key, Length, etag);
        }

        // The blocks, or the staged blob made of them, stay until the multipart upload itself is aborted.
        public ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            _ended = true;
            return default;
        }

        public ValueTask DisposeAsync() => AbortAsync();

        private async ValueTask StageAsync(CancellationToken cancellationToken)
        {
            if (upload.Completed is null)
            {
                await store.Client.PutBlockListAsync(
                    store.Container, upload.Target, upload.BlockIds(parts), PutOptions(upload.Options, false), cancellationToken).ConfigureAwait(false);
                upload.Completed = parts;
            }
        }

        private void Require()
        {
            if (_ended)
            {
                throw new InvalidOperationException("The upload has already ended.");
            }
        }
    }

    // One streamed upload: a single request if it fits in one block, otherwise blocks and a block list.
    private sealed class Upload(AzureBlobFileStore store, string key, FileWriteOptions options) : IResumableUpload
    {
        private readonly byte[] _id = RandomNumberGenerator.GetBytes(16);
        private readonly List<string> _blocks = [];
        private readonly Queue<(string Id, Task Sent)> _sending = [];
        private readonly CancellationTokenSource _cancel = new();
        private SegmentBuffer _buffer = new();
        private string _target = "";
        private bool _staged;
        private Exception? _failure;

        // The size of the block being filled.
        private int BlockSize => PartSizes.Of(_blocks.Count + _sending.Count + 1, store.Settings.BlockSize, options.LengthHint, AzureBlobClient.MaxBlocks);

        public UploadState State { get; set; }

        public long Length { get; private set; }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            Require();
            while (!data.IsEmpty)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // A full block is sent only once more data follows it, so a file of one block is a single request.
                if (_buffer.Length == BlockSize)
                {
                    await SendBlockAsync(cancellationToken).ConfigureAwait(false);
                }

                int count = (int)Math.Min(data.Length, BlockSize - _buffer.Length);
                _buffer.Share ??= store.Client.UploadBudget.Open(BlockSize, options.Owner);
                await _buffer.Share.GrowAsync(_buffer.Length + count, cancellationToken).ConfigureAwait(false);
                Require();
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
                Require();
                if (_target.Length > 0)
                {
                    await CommitBlocksAsync(cancellationToken).ConfigureAwait(false);
                    _staged = true;
                }

                State = UploadState.Staged;
            }

            return _staged
                ? await store.Client.GetBlobAsync(store.Container, _target, ByteRange.All, cancellationToken).ConfigureAwait(false)
                : _buffer.OpenRead();
        }

        public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default)
        {
            _buffer.Share?.Complete();
            if (State != UploadState.Staged)
            {
                Require();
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
            else if (_target.Length == 0)
            {
                etag = await store.Client.PutAsync(store.Container, key, _buffer, PutOptions(options, !options.Overwrite), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                etag = await CommitBlocksAsync(cancellationToken).ConfigureAwait(false);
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
            Require();

            // Blocks may have any size, so everything written is kept.
            if (_buffer.Length > 0)
            {
                await SendBlockAsync(cancellationToken).ConfigureAwait(false);
            }

            while (_sending.Count > 0)
            {
                await ReapAsync(cancellationToken).ConfigureAwait(false);
            }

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

        public async ValueTask<bool> BlocksRemainAsync(CancellationToken cancellationToken)
        {
            if (_blocks.Count == 0)
            {
                return true;
            }

            HashSet<string> held = [.. (await store.Client.GetBlockListAsync(store.Container, _target, committed: false, cancellationToken).ConfigureAwait(false)).Select(b => b.Id)];
            return _blocks.TrueForAll(held.Contains);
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

        // Uncommitted blocks cannot be deleted and are invisible; only a staged blob has to be removed.
        private async ValueTask DiscardAsync()
        {
            await _cancel.CancelAsync().ConfigureAwait(false);
            while (_sending.Count > 0)
            {
                Task task = _sending.Dequeue().Sent;
                await task.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                _ = task.Exception;
            }

            if (_staged)
            {
                await store.TryDeleteAsync(_target).ConfigureAwait(false);
                _staged = false;
            }

            _buffer.Release();
            _cancel.Dispose();
        }

        private async ValueTask SendBlockAsync(CancellationToken cancellationToken)
        {
            if (_target.Length == 0)
            {
                _target = options.Inspectable ? store.StagingName() : key;
            }

            int number = _blocks.Count + _sending.Count + 1;
            if (number > AzureBlobClient.MaxBlocks)
            {
                throw new LimitExceededException("The file needs more blocks than a blob may have.");
            }

            while (_sending.Count >= store.Settings.UploadConcurrency)
            {
                await ReapAsync(cancellationToken).ConfigureAwait(false);
            }

            SegmentBuffer full = _buffer;
            full.Share?.Complete();
            _buffer = new SegmentBuffer();
            string id = AzureBlobClient.BlockId(_id, number, []);
            _sending.Enqueue((id, Send(full, _cancel.Token)));

            async Task Send(SegmentBuffer content, CancellationToken token)
            {
                try
                {
                    await store.Client.PutBlockAsync(store.Container, _target, id, content, token).ConfigureAwait(false);
                    content.Release();
                }
                finally
                {
                    content.ReturnShare();
                }
            }
        }

        // Waits for the oldest block being sent. A failed block ends the upload.
        private async ValueTask ReapAsync(CancellationToken cancellationToken)
        {
            (string id, Task oldest) = _sending.Peek();
            try
            {
                await oldest.WaitAsync(cancellationToken).ConfigureAwait(false);
                _ = _sending.Dequeue();
                _blocks.Add(id);
            }
            catch (Exception e) when (oldest.IsCompleted && !oldest.IsCompletedSuccessfully)
            {
                _failure = e;
                State = UploadState.Done;
                await DiscardAsync().ConfigureAwait(false);
                throw;
            }
        }

        private async ValueTask<string?> CommitBlocksAsync(CancellationToken cancellationToken)
        {
            if (_buffer.Length > 0)
            {
                await SendBlockAsync(cancellationToken).ConfigureAwait(false);
            }

            while (_sending.Count > 0)
            {
                await ReapAsync(cancellationToken).ConfigureAwait(false);
            }

            bool conditional = !options.Overwrite && _target == key;
            return await store.Client.PutBlockListAsync(store.Container, _target, _blocks, PutOptions(options, conditional), cancellationToken).ConfigureAwait(false);
        }

        private void Require()
        {
            if (_failure is not null)
            {
                throw new RemoteStorageException("The upload failed earlier and was discarded.", _failure)
                {
                    ErrorCode = (_failure as FileTransferException)?.ErrorCode,
                };
            }

            if (State != UploadState.Writing)
            {
                throw new InvalidOperationException("The upload is not in a state that allows this.");
            }
        }
    }
}
