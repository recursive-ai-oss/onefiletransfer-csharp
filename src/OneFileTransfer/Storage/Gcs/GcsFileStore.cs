using System.Globalization;
using System.Linq;
using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// A Cloud Storage bucket as a storage target. Directories are name prefixes (see <see cref="ObjectFileStore"/>). Uploads of up
/// to one chunk are a single request; larger ones are resumable uploads that stream with about two chunks in memory, and are
/// cancelled on failure. Interrupted uploads can be suspended and resumed for as long as this object lives and the service
/// keeps the session (a week), keeping whole 256 KiB blocks. The parts of multipart uploads are objects under
/// <see cref="GcsClientSettings.StagingPrefix"/> that are composed at the end. Objects cannot have their modification time set.
/// </summary>
public sealed class GcsFileStore : ObjectFileStore, IResumableFileStore, IMultipartFileStore
{
    private const int MaxParts = 10_000;
    private const int MaxSources = 32;
    private static readonly TimeSpan SessionLifetime = TimeSpan.FromDays(7);

    private readonly Lock _lock = new();
    private readonly Dictionary<(string Key, string Owner), Upload> _suspended = [];
    private readonly Dictionary<string, Multipart> _multipart = new(StringComparer.Ordinal);

    /// <summary>Creates a store over a bucket.</summary>
    /// <param name="bucket">The bucket, which must exist.</param>
    /// <param name="settings">How to reach it.</param>
    public GcsFileStore(string bucket, GcsClientSettings? settings = null)
        : this(new GcsClient(settings), bucket)
    {
    }

    /// <summary>Creates a store over a bucket, sharing a client.</summary>
    public GcsFileStore(GcsClient client, string bucket)
    {
        ArgumentNullException.ThrowIfNull(client);
        Client = client;
        Bucket = GcsClient.RequireBucket(bucket);
    }

    /// <summary>The client.</summary>
    public GcsClient Client { get; }

    /// <summary>The bucket.</summary>
    public string Bucket { get; }

    internal static IComparer<string> Utf8Order => KeyOrder;

    private GcsClientSettings Settings => Client.Settings;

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
            if (!_suspended.Remove((KeyOf(path), owner), out Upload? upload) || upload.SessionExpired)
            {
                return new((IResumableUpload?)null);
            }

            upload.State = UploadState.Writing;
            return new(upload);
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
        string id = RandomNumberGenerator.GetHexString(32, lowercase: true);
        lock (_lock)
        {
            _multipart.Add(id, new Multipart(KeyOf(path), Settings.StagingPrefix + id + "/", options));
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

        // S3 clients take a part's tag to be the MD5 of its content and compare it.
        string md5 = buffer.Hash(HashAlgorithmName.MD5).ToLowerInvariant();
        GcsObjectInfo stored = await Client.PutAsync(
            Bucket, upload.Prefix + partNumber.ToString("D5", CultureInfo.InvariantCulture), buffer, new GcsPutOptions(), cancellationToken).ConfigureAwait(false);
        buffer.Release();
        return new UploadPart(partNumber, stored.Length, md5);
    }

    /// <inheritdoc/>
    public async ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        IReadOnlyList<StagedPart> staged = await ListStagedPartsAsync(Find(path, uploadId), cancellationToken).ConfigureAwait(false);
        return [.. staged.Select(static p => p.Part)];
    }

    /// <inheritdoc/>
    public async ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        Multipart upload = Find(path, uploadId);
        Dictionary<int, StagedPart> byNumber = (await ListStagedPartsAsync(upload, cancellationToken).ConfigureAwait(false)).ToDictionary(static p => p.Part.Number);
        List<StagedPart> chosen = [];
        foreach (UploadPart part in parts)
        {
            if ((chosen.Count > 0 && part.Number <= chosen[^1].Part.Number)
                || !byNumber.TryGetValue(part.Number, out StagedPart stored)
                || stored.Part.ETag != part.ETag)
            {
                throw new TransferProtocolException("The part list does not match the uploaded parts.");
            }

            chosen.Add(stored);
        }

        return chosen.Count > 0
            ? new Assembled(this, uploadId, upload, chosen)
            : throw new TransferProtocolException("The part list is empty.");
    }

    /// <inheritdoc/>
    public async ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        Multipart upload = Find(path, uploadId);
        await ForEachStagedAsync(upload, item => Client.DeleteObjectAsync(Bucket, item.Key, cancellationToken), cancellationToken)
            .ConfigureAwait(false);
        lock (_lock)
        {
            _multipart.Remove(uploadId);
        }
    }

    /// <inheritdoc/>
    protected override async ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken) =>
        await Client.GetMetadataAsync(Bucket, key, cancellationToken).ConfigureAwait(false) is { } info
            ? new FileEntry(VirtualPath.Root, FileEntryKind.File, info.Length, info.Updated)
            {
                ETag = GcsClient.Generation(info.Generation),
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
    protected override async ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken) =>
        await Client.RewriteObjectAsync(Bucket, sourceKey, Bucket, destinationKey, !overwrite, cancellationToken).ConfigureAwait(false);

    private static GcsPutOptions PutOptions(FileWriteOptions options, bool ifNoneExists) =>
        new() { ContentType = options.ContentType, Metadata = options.Metadata, IfNoneExists = ifNoneExists };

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

    // The parts as the bucket has them: the tag is the MD5 of the content, and composing names the generation.
    private async ValueTask<IReadOnlyList<StagedPart>> ListStagedPartsAsync(Multipart upload, CancellationToken cancellationToken)
    {
        List<StagedPart> parts = [];
        await ForEachStagedAsync(
            upload,
            item =>
            {
                // Part objects are the five-digit names; the others are what completion made of them.
                string name = item.Key[upload.Prefix.Length..];
                if (name.Length == 5 && int.TryParse(name, NumberStyles.None, CultureInfo.InvariantCulture, out int number))
                {
                    Span<byte> md5 = stackalloc byte[16]; // One MD5.
                    if (item.ContentMd5 is not { } listed || !Convert.TryFromBase64String(listed, md5, out int written) || written != md5.Length
                        || !long.TryParse(item.ETag, NumberStyles.None, CultureInfo.InvariantCulture, out long generation))
                    {
                        throw new RemoteStorageException("The service listed a part without its checksum or generation.");
                    }

                    parts.Add(new StagedPart(new UploadPart(number, item.Length, Convert.ToHexStringLower(md5)), generation));
                }

                return default;
            },
            cancellationToken).ConfigureAwait(false);
        return parts;
    }

    private ValueTask ForEachStagedAsync(Multipart upload, Func<ObjectItem, ValueTask> action, CancellationToken cancellationToken) =>
        ForEachObjectAsync(upload.Prefix, action, cancellationToken);

    private async ValueTask CheckNotThereAsync(string key, CancellationToken cancellationToken)
    {
        if (await Client.GetMetadataAsync(Bucket, key, cancellationToken).ConfigureAwait(false) is not null)
        {
            throw new PathConflictException("The file already exists.");
        }
    }

    // Moves a staged object to its destination.
    private async ValueTask<GcsObjectInfo> PublishAsync(string staged, string key, bool overwrite, CancellationToken cancellationToken)
    {
        GcsObjectInfo published = await Client.RewriteObjectAsync(Bucket, staged, Bucket, key, !overwrite, cancellationToken).ConfigureAwait(false);
        await TryDeleteAsync(staged).ConfigureAwait(false);
        return published;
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
            // Only a staged object is left behind, for the lifecycle rule.
        }
    }

    private FileEntry Entry(string key, long length, long? generation) =>
        new(VirtualPath.ParseRelative(key), FileEntryKind.File, length, Settings.TimeProvider.GetUtcNow())
        {
            ETag = generation is { } g ? GcsClient.Generation(g) : null,
        };

    private readonly record struct StagedPart(UploadPart Part, long Generation);

    private sealed class Multipart(string key, string prefix, FileWriteOptions options)
    {
        public string Key { get; } = key;

        // Under this the parts are kept, and what is made of them on the way to the destination.
        public string Prefix { get; } = prefix;

        public FileWriteOptions Options { get; } = options;
    }

    private enum UploadState
    {
        Writing,
        Staged,
        Suspended,
        Done,
    }

    // The staged result of a multipart upload. A compose takes 32 sources, so more parts are joined in rounds.
    private sealed class Assembled(GcsFileStore store, string uploadId, Multipart upload, List<StagedPart> parts) : IFileUpload
    {
        private readonly List<string> _made = [];
        private GcsObjectInfo? _whole;
        private bool _ended;

        public long Length { get; } = parts.Sum(static p => p.Part.Length);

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
            return await store.Client.GetObjectAsync(store.Bucket, _whole!.Name, ByteRange.All, cancellationToken).ConfigureAwait(false);
        }

        public async ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default)
        {
            Require();
            bool overwrite = upload.Options.Overwrite;
            if (!overwrite)
            {
                await store.CheckNotThereAsync(upload.Key, cancellationToken).ConfigureAwait(false);
            }

            GcsObjectInfo published;
            if (_whole is null)
            {
                List<(string, long)> sources = await ReduceAsync(cancellationToken).ConfigureAwait(false);
                published = await store.Client.ComposeObjectAsync(
                    store.Bucket, sources, upload.Key, PutOptions(upload.Options, !overwrite), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                published = await store.PublishAsync(_whole.Name, upload.Key, overwrite, cancellationToken).ConfigureAwait(false);
            }

            _ended = true;

            // The file is published; what was staged only has to go.
            try
            {
                await store.AbortMultipartUploadAsync(VirtualPath.ParseRelative(upload.Key), uploadId, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is FileTransferException or OperationCanceledException)
            {
                lock (store._lock)
                {
                    store._multipart.Remove(uploadId);
                }
            }

            return store.Entry(upload.Key, Length, published.Generation);
        }

        // The parts stay until the multipart upload itself is aborted; what was made of them can be made again.
        public async ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            if (_ended)
            {
                return;
            }

            _ended = true;
            foreach (string name in _made)
            {
                await store.TryDeleteAsync(name).ConfigureAwait(false);
            }
        }

        public ValueTask DisposeAsync() => AbortAsync();

        private async ValueTask StageAsync(CancellationToken cancellationToken)
        {
            if (_whole is null)
            {
                List<(string, long)> sources = await ReduceAsync(cancellationToken).ConfigureAwait(false);
                string name = upload.Prefix + "whole";
                _made.Add(name);
                _whole = await store.Client.ComposeObjectAsync(
                    store.Bucket, sources, name, PutOptions(upload.Options, false), cancellationToken).ConfigureAwait(false);
            }
        }

        // Joins the parts until at most 32 sources are left.
        private async ValueTask<List<(string, long)>> ReduceAsync(CancellationToken cancellationToken)
        {
            List<(string, long)> sources =
                [.. parts.Select(p => (upload.Prefix + p.Part.Number.ToString("D5", CultureInfo.InvariantCulture), p.Generation))];
            for (int round = 0; sources.Count > MaxSources; round++)
            {
                List<(string, long)> next = [];
                foreach ((string, long)[] group in sources.Chunk(MaxSources))
                {
                    string name = $"{upload.Prefix}c{round}-{next.Count}";
                    _made.Add(name);
                    GcsObjectInfo made = await store.Client.ComposeObjectAsync(store.Bucket, group, name, null, cancellationToken).ConfigureAwait(false);
                    next.Add((name, made.Generation));
                }

                sources = next;
            }

            return sources;
        }

        private void Require()
        {
            if (_ended)
            {
                throw new InvalidOperationException("The upload has already ended.");
            }
        }
    }

    // One streamed upload: a single request if it fits in one chunk, otherwise a resumable upload whose last chunk is held back
    // until commit, because the object appears when the last chunk arrives.
    private sealed class Upload(GcsFileStore store, string key, FileWriteOptions options) : IResumableUpload
    {
        private readonly int _chunkSize = store.Settings.ChunkSize;
        private readonly CancellationTokenSource _cancel = new();
        private SegmentBuffer _buffer = new();
        private Task? _sending;
        private Uri? _session;
        private string _target = "";
        private long _sent;
        private DateTimeOffset _started;
        private GcsObjectInfo? _staged;
        private Exception? _failure;

        public UploadState State { get; set; }

        public long Length { get; private set; }

        public async ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            Require();
            while (!data.IsEmpty)
            {
                cancellationToken.ThrowIfCancellationRequested();

                // A full chunk is sent only once more data follows it.
                if (_buffer.Length == _chunkSize)
                {
                    await SendAsync(cancellationToken).ConfigureAwait(false);
                }

                int count = (int)Math.Min(data.Length, _chunkSize - _buffer.Length);
                _buffer.Share ??= store.Client.UploadBudget.Open(_chunkSize, options.Owner);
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
                if (_session is not null)
                {
                    _staged = await FinishAsync(cancellationToken).ConfigureAwait(false);
                }

                State = UploadState.Staged;
            }

            return _staged is not null
                ? await store.Client.GetObjectAsync(store.Bucket, _target, ByteRange.All, cancellationToken).ConfigureAwait(false)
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

            GcsObjectInfo published;
            if (_staged is not null)
            {
                published = await store.PublishAsync(_target, key, options.Overwrite, cancellationToken).ConfigureAwait(false);
            }
            else if (_session is null)
            {
                published = await store.Client.PutAsync(store.Bucket, key, _buffer, PutOptions(options, !options.Overwrite), cancellationToken).ConfigureAwait(false);
            }
            else
            {
                published = await FinishAsync(cancellationToken).ConfigureAwait(false);
                if (_target != key)
                {
                    _staged = published;
                    published = await store.PublishAsync(_target, key, options.Overwrite, cancellationToken).ConfigureAwait(false);
                }
            }

            State = UploadState.Done;
            _buffer.Release();
            return store.Entry(key, Length, published.Generation);
        }

        public async ValueTask SuspendAsync(string owner, CancellationToken cancellationToken = default)
        {
            Require();

            // A chunk that does not end the file has to be a multiple of 256 KiB; the rest is sent again after resuming.
            long whole = _buffer.Length - (_buffer.Length % GcsClient.ChunkAlignment);
            if (whole > 0)
            {
                var head = new SegmentBuffer();
                using (Stream content = _buffer.OpenRead())
                {
                    byte[] copy = new byte[GcsClient.ChunkAlignment];
                    for (long at = 0; at < whole; at += copy.Length)
                    {
                        content.ReadExactly(copy);
                        head.Append(copy);
                    }
                }

                head.Share = _buffer.Share;
                _buffer = head;
                await SendAsync(cancellationToken).ConfigureAwait(false);
            }

            await ReapAsync(cancellationToken).ConfigureAwait(false);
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

        // A session lasts a week. An hour is left for what remains to be sent.
        public bool SessionExpired => _session is not null && store.Settings.TimeProvider.GetUtcNow() - _started > SessionLifetime - TimeSpan.FromHours(1);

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

        // Leaves nothing behind in the bucket. A chunk still being sent is stopped first, so that it cannot finish anything.
        private async ValueTask DiscardAsync()
        {
            await _cancel.CancelAsync().ConfigureAwait(false);
            if (_sending is { } sending)
            {
                _sending = null;
                await sending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                _ = sending.Exception;
            }

            if (_staged is not null)
            {
                await store.TryDeleteAsync(_target).ConfigureAwait(false);
                _staged = null;
            }
            else if (_session is not null)
            {
                await store.Client.TryCancelSessionAsync(_session).ConfigureAwait(false);
            }

            _session = null;
            _buffer.Release();
            _cancel.Dispose();
        }

        private async ValueTask StartAsync(CancellationToken cancellationToken)
        {
            if (_session is null)
            {
                _target = options.Inspectable ? store.Settings.StagingPrefix + RandomNumberGenerator.GetHexString(32, lowercase: true) : key;
                GcsPutOptions put = PutOptions(options, !options.Overwrite && _target == key);
                _started = store.Settings.TimeProvider.GetUtcNow();
                _session = await store.Client.StartResumableAsync(store.Bucket, _target, put, cancellationToken).ConfigureAwait(false);
            }
        }

        // Chunks go one after another; one is on its way while the next fills.
        private async ValueTask SendAsync(CancellationToken cancellationToken)
        {
            await StartAsync(cancellationToken).ConfigureAwait(false);
            await ReapAsync(cancellationToken).ConfigureAwait(false);
            SegmentBuffer full = _buffer;
            full.Share?.Complete();
            _buffer = new SegmentBuffer();

            // Counted before sending: the buffer is emptied as soon as the service has it.
            long start = _sent;
            _sent += full.Length;
            _sending = Send(full, _session!, start, _cancel.Token);

            async Task Send(SegmentBuffer chunk, Uri session, long start, CancellationToken token)
            {
                try
                {
                    await store.Client.SendChunkAsync(session, chunk, start, final: false, token).ConfigureAwait(false);
                    chunk.Release();
                }
                finally
                {
                    chunk.ReturnShare();
                }
            }
        }

        private async ValueTask ReapAsync(CancellationToken cancellationToken)
        {
            if (_sending is not { } sending)
            {
                return;
            }

            try
            {
                await sending.WaitAsync(cancellationToken).ConfigureAwait(false);
                _sending = null;
            }
            catch (Exception e) when (sending.IsCompleted && !sending.IsCompletedSuccessfully)
            {
                await FailAsync(e).ConfigureAwait(false);
                throw;
            }
        }

        private async ValueTask FailAsync(Exception failure)
        {
            _failure = failure;
            State = UploadState.Done;
            await DiscardAsync().ConfigureAwait(false);
        }

        private async ValueTask<GcsObjectInfo> FinishAsync(CancellationToken cancellationToken)
        {
            await ReapAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return (await store.Client.SendChunkAsync(_session!, _buffer, _sent, final: true, cancellationToken).ConfigureAwait(false))!;
            }
            catch (FileTransferException e)
            {
                await FailAsync(e).ConfigureAwait(false);
                throw;
            }
        }

        private void Require()
        {
            if (_failure is not null)
            {
                // A file that appeared meanwhile stays a conflict.
                throw _failure is PathConflictException
                    ? new PathConflictException("The upload failed earlier and was discarded.", _failure)
                    : new RemoteStorageException("The upload failed earlier and was discarded.", _failure) { ErrorCode = (_failure as FileTransferException)?.ErrorCode };
            }

            if (State != UploadState.Writing)
            {
                throw new InvalidOperationException("The upload is not in a state that allows this.");
            }
        }
    }
}
