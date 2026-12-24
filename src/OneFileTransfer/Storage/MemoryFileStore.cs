using System.Security.Cryptography;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>
/// A store held in memory: the reference implementation of the storage contract, and a test double. Content is kept in chunks
/// and lost when the object goes. Files, unfinished uploads and parts together are bounded by the capacity, against which
/// each entry (a file, a directory kept while empty, a suspended or multipart upload) also counts 300 bytes and two for every
/// character of its name, and each part 300 bytes, so that empty files are not free.
/// </summary>
public sealed class MemoryFileStore : ObjectFileStore, IResumableFileStore, IMultipartFileStore
{
    /// <inheritdoc/>
    public bool KeepsSuspendedUploads => true;

    /// <summary>The default capacity, 256 MiB.</summary>
    public const long DefaultCapacityBytes = 256L * 1024 * 1024;

    private const int ChunkBytes = 64 * 1024;

    // About what an entry costs besides its content and name.
    private const int EntryBytes = 300;

    private readonly Lock _lock = new();
    private readonly SortedSet<string> _keys = new(KeyOrder);
    private readonly Dictionary<string, Blob> _objects = new(StringComparer.Ordinal);
    private readonly Dictionary<(string Key, string Owner), Upload> _suspended = [];

    // When an interrupted upload was last dropped, by key.
    private readonly Dictionary<string, DateTimeOffset> _lost = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Multipart> _multipart = new(StringComparer.Ordinal);
    private readonly long _capacity;
    private readonly TimeProvider _time;
    private long _used;

    // What the entries themselves count against the capacity.
    private long _entries;

    /// <summary>Creates an empty store.</summary>
    /// <param name="capacityBytes">The most content it holds; writing more throws <see cref="QuotaExceededException"/>.</param>
    /// <param name="timeProvider">The clock for modification times; the system clock by default.</param>
    public MemoryFileStore(long capacityBytes = DefaultCapacityBytes, TimeProvider? timeProvider = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(capacityBytes);
        _capacity = capacityBytes;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>The bytes of content held now, including unfinished uploads.</summary>
    public long UsedBytes
    {
        get
        {
            lock (_lock)
            {
                return _used;
            }
        }
    }

    /// <inheritdoc/>
    public bool CanSetLastModified => true;

    /// <inheritdoc/>
    public ValueTask SetLastModifiedAsync(VirtualPath path, DateTimeOffset lastModified, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            string key = KeyOf(path);
            Blob file = Find(key);

            // A loss the file has since been written after stays settled, however far back its time is now put.
            if (_lost.TryGetValue(key, out DateTimeOffset cut) && cut < file.LastModified)
            {
                _lost.Remove(key);
            }

            _objects[key] = file with { LastModified = lastModified };
        }

        return default;
    }

    /// <inheritdoc/>
    public ValueTask<bool> HasLostUploadAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        string key = KeyOf(path);
        lock (_lock)
        {
            return new(_lost.TryGetValue(key, out DateTimeOffset cut) && _objects.TryGetValue(key, out Blob? file) && cut >= file.LastModified);
        }
    }

    /// <inheritdoc/>
    public ValueTask RecordLostUploadAsync(VirtualPath path, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            // Without a file there is nothing a lost upload could be taken for: a later one is written after it.
            string key = KeyOf(path);
            if (_objects.ContainsKey(key))
            {
                _lost[key] = _time.GetUtcNow();
            }
        }

        return default;
    }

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
            string key = KeyOf(path);
            if (_suspended.Remove((key, owner), out Upload? upload))
            {
                _entries -= Cost(key);
                upload.State = UploadState.Writing;
                return new(upload);
            }

            return new((IResumableUpload?)null);
        }
    }

    /// <inheritdoc/>
    public ValueTask DiscardSuspendedAsync(VirtualPath path, string owner, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            Discard((KeyOf(path), owner));
        }

        return default;
    }

    /// <inheritdoc/>
    public async ValueTask<string> CreateMultipartUploadAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Reuse the ordinary checks on the destination.
        await (await BeginWriteAsync(path, options, cancellationToken).ConfigureAwait(false)).DisposeAsync().ConfigureAwait(false);
        string id = RandomNumberGenerator.GetHexString(32, lowercase: true);
        lock (_lock)
        {
            string key = KeyOf(path);
            Charge(Cost(key));
            _multipart.Add(id, new Multipart(key, options));
        }

        return id;
    }

    /// <inheritdoc/>
    public async ValueTask<UploadPart> UploadPartAsync(VirtualPath path, string uploadId, int partNumber, Stream content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentOutOfRangeException.ThrowIfLessThan(partNumber, 1);
        lock (_lock)
        {
            FindMultipart(path, uploadId);
        }

        var buffer = new Upload(this, "", new FileWriteOptions());
        try
        {
            byte[] chunk = new byte[ChunkBytes];
            int read;
            while ((read = await content.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }

            Blob blob = buffer.ToBlob();
            lock (_lock)
            {
                Multipart upload = FindMultipart(path, uploadId);
                if (upload.Parts.TryGetValue(partNumber, out Blob? old))
                {
                    _used -= old.Length;
                }
                else
                {
                    Charge(EntryBytes);
                }

                upload.Parts[partNumber] = blob;
                buffer.State = UploadState.Done;
            }

            return new UploadPart(partNumber, blob.Length, blob.ETag);
        }
        finally
        {
            await buffer.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <inheritdoc/>
    public ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            List<UploadPart> parts = [];
            foreach ((int number, Blob blob) in FindMultipart(path, uploadId).Parts)
            {
                parts.Add(new UploadPart(number, blob.Length, blob.ETag));
            }

            return new(parts);
        }
    }

    /// <inheritdoc/>
    public async ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(parts);
        List<Blob> chosen = [];
        FileWriteOptions options;
        lock (_lock)
        {
            Multipart upload = FindMultipart(path, uploadId);
            options = upload.Options;
            int previous = 0;
            foreach (UploadPart part in parts)
            {
                if (part.Number <= previous || !upload.Parts.TryGetValue(part.Number, out Blob? blob) || blob.ETag != part.ETag)
                {
                    throw new TransferProtocolException("The part list does not match the uploaded parts.");
                }

                chosen.Add(blob);
                previous = part.Number;
            }
        }

        if (chosen.Count == 0)
        {
            throw new TransferProtocolException("The part list is empty.");
        }

        var assembled = new Upload(this, KeyOf(path), options) { MultipartId = uploadId };
        try
        {
            foreach (Blob blob in chosen)
            {
                foreach (ReadOnlyMemory<byte> chunk in blob.Chunks)
                {
                    await assembled.WriteAsync(chunk, cancellationToken).ConfigureAwait(false);
                }
            }
        }
        catch
        {
            await assembled.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        assembled.State = UploadState.Staged;
        return assembled;
    }

    /// <inheritdoc/>
    public ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            FindMultipart(path, uploadId);
            RemoveMultipart(uploadId);
        }

        return default;
    }

    /// <inheritdoc/>
    protected override ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_lock)
        {
            return new(_objects.TryGetValue(key, out Blob? blob) ? Entry(VirtualPath.Root, blob) : null);
        }
    }

    /// <inheritdoc/>
    protected override ValueTask<ObjectPage> ListObjectsAsync(string prefix, bool delimited, string? continuationToken, int maxItems, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(prefix);
        lock (_lock)
        {
            // The token is the last item returned; a prefix token also skips every key under it.
            string lower = continuationToken ?? prefix;
            bool skipUnder = delimited && continuationToken is not null && continuationToken.EndsWith('/') && continuationToken != prefix;
            List<ObjectItem> items = [];
            string? lastPrefix = null;
            if (_keys.Count > 0 && KeyOrder.Compare(lower, _keys.Max!) <= 0)
            {
                foreach (string key in _keys.GetViewBetween(lower, _keys.Max!))
                {
                    if (key == continuationToken || (skipUnder && key.StartsWith(continuationToken!, StringComparison.Ordinal)))
                    {
                        continue;
                    }

                    if (!key.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        break;
                    }

                    int slash = delimited ? key.IndexOf('/', prefix.Length) : -1;
                    if (slash >= 0 && lastPrefix is not null && key.StartsWith(lastPrefix, StringComparison.Ordinal))
                    {
                        continue;
                    }

                    if (items.Count == maxItems)
                    {
                        return new(new ObjectPage(items, items[^1].Key));
                    }

                    if (slash >= 0)
                    {
                        lastPrefix = key[..(slash + 1)];
                        items.Add(new ObjectItem(lastPrefix, IsPrefix: true));
                    }
                    else
                    {
                        Blob blob = _objects[key];
                        items.Add(new ObjectItem(key, false, blob.Length, blob.LastModified, blob.ETag));
                    }
                }
            }

            return new(new ObjectPage(items, null));
        }
    }

    /// <inheritdoc/>
    protected override ValueTask<Stream> OpenObjectAsync(string key, ByteRange range, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_lock)
        {
            return new(new BlobStream(Find(key), range));
        }
    }

    /// <inheritdoc/>
    protected override ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return new(new Upload(this, key, options));
    }

    /// <inheritdoc/>
    protected override ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            Put(key, new Blob([], 0, "", _time.GetUtcNow(), null, null));
        }

        return default;
    }

    /// <inheritdoc/>
    protected override ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (_objects.Remove(key, out Blob? blob))
            {
                _keys.Remove(key);
                _lost.Remove(key);
                _entries -= Cost(key);
                _used -= blob.Length;
            }
        }

        return default;
    }

    /// <inheritdoc/>
    protected override ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            Blob source = Find(sourceKey);
            if (!overwrite && _objects.ContainsKey(destinationKey))
            {
                throw new PathConflictException("The file already exists.");
            }

            // Chunks are immutable and shared, but each copy counts towards the capacity.
            long replaced = _objects.TryGetValue(destinationKey, out Blob? old) ? old.Length : 0;
            long entry = old is null ? Cost(destinationKey) : 0;
            if (source.Length - replaced + entry > _capacity - _used - _entries)
            {
                throw new QuotaExceededException("The memory store is full.");
            }

            _entries += entry;
            _used += source.Length - replaced;
            _objects[destinationKey] = source with { LastModified = _time.GetUtcNow() };
            _keys.Add(destinationKey);
        }

        return default;
    }

    private static FileEntry Entry(VirtualPath path, Blob blob) => new(path, FileEntryKind.File, blob.Length, blob.LastModified)
    {
        ETag = blob.ETag,
        ContentType = blob.ContentType,
        Metadata = blob.Metadata,
    };

    private Blob Find(string key) => _objects.TryGetValue(key, out Blob? blob) ? blob : throw new PathNotFoundException();

    private Multipart FindMultipart(VirtualPath path, string uploadId) =>
        _multipart.TryGetValue(uploadId, out Multipart? upload) && upload.Key == KeyOf(path)
            ? upload
            : throw new PathNotFoundException("No such upload.");

    private void RemoveMultipart(string uploadId)
    {
        if (_multipart.Remove(uploadId, out Multipart? upload))
        {
            _entries -= Cost(upload.Key);
            foreach (Blob part in upload.Parts.Values)
            {
                _used -= part.Length;
                _entries -= EntryBytes;
            }
        }
    }

    // Callers hold the lock.
    private void Grow(long bytes)
    {
        if (bytes > 0 && bytes > _capacity - _used - _entries)
        {
            throw new QuotaExceededException("The memory store is full.");
        }

        _used += bytes;
    }

    private static long Cost(string key) => EntryBytes + (2L * key.Length);

    // Callers hold the lock.
    private void Charge(long bytes)
    {
        if (bytes > _capacity - _used - _entries)
        {
            throw new QuotaExceededException("The memory store is full.");
        }

        _entries += bytes;
    }

    // The new content's bytes are already counted; only what it replaces is released. Callers hold the lock.
    private void Put(string key, Blob blob)
    {
        if (_objects.TryGetValue(key, out Blob? old))
        {
            _used -= old.Length;
        }
        else
        {
            Charge(Cost(key));
        }

        _objects[key] = blob;
        _keys.Add(key);
    }

    private void Discard((string Key, string Owner) suspended)
    {
        if (_suspended.Remove(suspended, out Upload? upload))
        {
            _used -= upload.Length;
            _entries -= Cost(suspended.Key);
            upload.State = UploadState.Done;
        }
    }

    private sealed record Blob(IReadOnlyList<ReadOnlyMemory<byte>> Chunks, long Length, string ETag, DateTimeOffset LastModified, string? ContentType, IReadOnlyDictionary<string, string>? Metadata);

    private sealed class Multipart(string key, FileWriteOptions options)
    {
        public string Key { get; } = key;

        public FileWriteOptions Options { get; } = options;

        public SortedDictionary<int, Blob> Parts { get; } = [];
    }

    private enum UploadState
    {
        Writing,
        Staged,
        Suspended,
        Done,
    }

    private sealed class Upload(MemoryFileStore store, string key, FileWriteOptions options) : IResumableUpload
    {
        private readonly List<byte[]> _chunks = [];

        public UploadState State { get; set; }

        public string? MultipartId { get; init; }

        public long Length { get; private set; }

        public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (store._lock)
            {
                Require(UploadState.Writing);
                store.Grow(data.Length);
                ReadOnlySpan<byte> rest = data.Span;
                while (!rest.IsEmpty)
                {
                    int offset = (int)(Length % ChunkBytes);
                    if (offset == 0)
                    {
                        _chunks.Add(new byte[ChunkBytes]);
                    }

                    int count = Math.Min(rest.Length, ChunkBytes - offset);
                    rest[..count].CopyTo(_chunks[^1].AsSpan(offset));
                    rest = rest[count..];
                    Length += count;
                }
            }

            return default;
        }

        public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default)
        {
            lock (store._lock)
            {
                if (State != UploadState.Staged)
                {
                    Require(UploadState.Writing);
                    State = UploadState.Staged;
                }

                return new(new BlobStream(ToBlob(), ByteRange.All));
            }
        }

        public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Blob blob = ToBlob();
            lock (store._lock)
            {
                if (State is not (UploadState.Writing or UploadState.Staged))
                {
                    throw new InvalidOperationException("The upload has already ended.");
                }

                if (!options.Overwrite && store._objects.ContainsKey(key))
                {
                    throw new PathConflictException("The file already exists.");
                }

                if (store._keys.Count > 0 && store.AnyUnder(key + "/"))
                {
                    throw new PathConflictException("A directory has that name.");
                }

                store.Put(key, blob);
                State = UploadState.Done;
                if (MultipartId is not null)
                {
                    store.RemoveMultipart(MultipartId);
                }

                return new(Entry(VirtualPath.ParseRelative(key), blob));
            }
        }

        public ValueTask AbortAsync(CancellationToken cancellationToken = default)
        {
            lock (store._lock)
            {
                if (State is UploadState.Writing or UploadState.Staged)
                {
                    store._used -= Length;
                    State = UploadState.Done;
                    _chunks.Clear();
                }
            }

            return default;
        }

        public ValueTask SuspendAsync(string owner, CancellationToken cancellationToken = default)
        {
            lock (store._lock)
            {
                Require(UploadState.Writing);
                store.Discard((key, owner));
                store.Charge(Cost(key));
                State = UploadState.Suspended;
                store._suspended[(key, owner)] = this;
            }

            return default;
        }

        public ValueTask DisposeAsync() => AbortAsync();

        public Blob ToBlob()
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            var chunks = new ReadOnlyMemory<byte>[_chunks.Count];
            long left = Length;
            for (int i = 0; i < chunks.Length; i++)
            {
                chunks[i] = _chunks[i].AsMemory(0, (int)Math.Min(left, ChunkBytes));
                left -= chunks[i].Length;
                hash.AppendData(chunks[i].Span);
            }

            // MD5 is the content tag S3 clients expect. It protects nothing.
            string etag = Convert.ToHexStringLower(hash.GetHashAndReset());
            return new Blob(chunks, Length, etag, store._time.GetUtcNow(), options.ContentType, options.Metadata);
        }

        private void Require(UploadState state)
        {
            if (State != state)
            {
                throw new InvalidOperationException("The upload is not in a state that allows this.");
            }
        }
    }

    // Callers hold the lock.
    private bool AnyUnder(string prefix)
    {
        if (KeyOrder.Compare(prefix, _keys.Max!) > 0)
        {
            return false;
        }

        foreach (string key in _keys.GetViewBetween(prefix, _keys.Max!))
        {
            return key.StartsWith(prefix, StringComparison.Ordinal);
        }

        return false;
    }

    private sealed class BlobStream : Stream
    {
        private readonly IReadOnlyList<ReadOnlyMemory<byte>> _chunks;
        private readonly long _start;
        private readonly long _length;
        private long _position;

        public BlobStream(Blob blob, ByteRange range)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(range.Offset, nameof(range));
            _chunks = blob.Chunks;
            _start = Math.Min(range.Offset, blob.Length);
            _length = Math.Min(range.Length ?? long.MaxValue, blob.Length - _start);
        }

        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => _length;

        public override long Position
        {
            get => _position;
            set
            {
                ArgumentOutOfRangeException.ThrowIfNegative(value);
                _position = value;
            }
        }

        public override int Read(Span<byte> buffer)
        {
            int total = 0;
            while (!buffer.IsEmpty && _position < _length)
            {
                long at = _start + _position;

                // Every chunk but the last is full.
                ReadOnlySpan<byte> chunk = _chunks[(int)(at / ChunkBytes)].Span[(int)(at % ChunkBytes)..];
                int count = (int)Math.Min(Math.Min(chunk.Length, buffer.Length), _length - _position);
                chunk[..count].CopyTo(buffer);
                buffer = buffer[count..];
                _position += count;
                total += count;
            }

            return total;
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            cancellationToken.IsCancellationRequested ? ValueTask.FromCanceled<int>(cancellationToken) : new(Read(buffer.Span));

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override long Seek(long offset, SeekOrigin origin) => Position = offset + origin switch
        {
            SeekOrigin.Begin => 0,
            SeekOrigin.Current => _position,
            _ => _length,
        };

        public override void Flush()
        {
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
