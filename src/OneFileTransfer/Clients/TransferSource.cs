using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Clients;

/// <summary>
/// The local side of an upload: a stream, a local file or a file in a storage target. A protocol client calls
/// <see cref="GetLengthAsync"/>, then <see cref="OpenAsync"/>, then <see cref="ReadAsync"/> until it returns 0. A resumed upload
/// that has to start over opens it again.
/// </summary>
public abstract class TransferSource : IAsyncDisposable
{
    private Stream? _stream;
    private bool _ownsStream;

    private protected TransferSource()
    {
    }

    /// <summary>Reads a stream from its current position. The stream stays open and belongs to the caller.</summary>
    public static TransferSource FromStream(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);
        return new StreamSource(stream);
    }

    /// <summary>Reads a local file.</summary>
    public static TransferSource FromFile(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return new FileSource(path);
    }

    /// <summary>Reads a file of a storage target, below the location's root.</summary>
    public static TransferSource FromStorage(StorageLocation location, VirtualPath path)
    {
        ArgumentNullException.ThrowIfNull(location.Store);
        return new StorageSource(location.Store, location.Root.Combine(path));
    }

    /// <summary>The number of bytes the whole source holds, or null if it cannot tell.</summary>
    /// <exception cref="PathNotFoundException">There is no such file.</exception>
    public abstract ValueTask<long?> GetLengthAsync(CancellationToken cancellationToken = default);

    // Whether OpenAsync can be called again and read the same bytes.
    internal virtual bool CanRewind => true;

    /// <summary>Prepares reading, leaving out the first <paramref name="offset"/> bytes.</summary>
    public async ValueTask OpenAsync(long offset = 0, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (_stream is { } previous && _ownsStream)
        {
            _stream = null;
            await previous.DisposeAsync().ConfigureAwait(false);
        }

        (_stream, _ownsStream) = await OpenStreamAsync(offset, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads the next bytes; 0 means the end.</summary>
    public ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        (_stream ?? throw new InvalidOperationException("The source is not open.")).ReadAsync(buffer, cancellationToken);

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (_stream is { } stream && _ownsStream)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }

        _stream = null;
        GC.SuppressFinalize(this);
    }

    private protected abstract ValueTask<(Stream Stream, bool Owned)> OpenStreamAsync(long offset, CancellationToken cancellationToken);

    private sealed class StreamSource(Stream stream) : TransferSource
    {
        private readonly long _start = stream.CanSeek ? stream.Position : 0;

        internal override bool CanRewind => stream.CanSeek;

        public override ValueTask<long?> GetLengthAsync(CancellationToken cancellationToken = default) =>
            new(stream.CanSeek ? Math.Max(0, stream.Length - _start) : null);

        private protected override async ValueTask<(Stream, bool)> OpenStreamAsync(long offset, CancellationToken cancellationToken)
        {
            if (stream.CanSeek)
            {
                stream.Position = _start + offset;
            }
            else if (offset > 0)
            {
                byte[] skipped = new byte[64 * 1024];
                for (long left = offset; left > 0;)
                {
                    int read = await stream.ReadAsync(skipped.AsMemory(0, (int)Math.Min(left, skipped.Length)), cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        break;
                    }

                    left -= read;
                }
            }

            return (stream, false);
        }
    }

    private sealed class FileSource(string path) : TransferSource
    {
        public override ValueTask<long?> GetLengthAsync(CancellationToken cancellationToken = default)
        {
            var file = new FileInfo(path);
            return file.Exists ? new(file.Length) : throw new PathNotFoundException();
        }

        private protected override ValueTask<(Stream, bool)> OpenStreamAsync(long offset, CancellationToken cancellationToken)
        {
            var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.Asynchronous | FileOptions.SequentialScan)
            {
                Position = offset,
            };
            return new((file, true));
        }
    }

    private sealed class StorageSource(IFileStore store, VirtualPath path) : TransferSource
    {
        public override async ValueTask<long?> GetLengthAsync(CancellationToken cancellationToken = default) =>
            await store.StatAsync(path, cancellationToken).ConfigureAwait(false) is { IsDirectory: false } entry
                ? entry.Length
                : throw new PathNotFoundException();

        private protected override async ValueTask<(Stream, bool)> OpenStreamAsync(long offset, CancellationToken cancellationToken) =>
            (await store.OpenReadAsync(path, new ByteRange(offset), cancellationToken).ConfigureAwait(false), true);
    }
}
