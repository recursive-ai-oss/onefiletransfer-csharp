using System.Globalization;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Interop.S3;

// A store that keeps nothing: uploads are counted and dropped, the one download is zeros of a given size. What the process
// then holds is the server's own.
internal sealed class SinkStore(long downloadBytes) : IMultipartFileStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<int, long> _parts = [];

    public long Received { get; private set; }

    public long Sent { get; private set; }

    public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default) =>
        new(path.Name.Length == 0 || !path.Name.Contains('.', StringComparison.Ordinal) ? new FileEntry(path, FileEntryKind.Directory, 0, null)
            : path.Name == "big.bin" ? new FileEntry(path, FileEntryKind.File, downloadBytes, null)
            : null);

    public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default) => new(new ListPage([], null));

    public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range = default, CancellationToken cancellationToken = default)
    {
        long length = range.Length ?? downloadBytes - range.Offset;
        lock (_lock)
        {
            Sent += length;
        }

        return new(new Zeros(length));
    }

    public ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default) =>
        new(new Upload(this, path));

    public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    public ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    public ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) => default;

    public ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) => default;

    public ValueTask<string> CreateMultipartUploadAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default) => new("upload");

    public async ValueTask<UploadPart> UploadPartAsync(VirtualPath path, string uploadId, int partNumber, Stream content, CancellationToken cancellationToken = default)
    {
        byte[] buffer = new byte[64 * 1024];
        long length = 0;
        int read;
        while ((read = await content.ReadAsync(buffer, cancellationToken)) > 0)
        {
            length += read;
        }

        lock (_lock)
        {
            _parts[partNumber] = length;
        }

        return new UploadPart(partNumber, length, Tag(partNumber));
    }

    public ValueTask<IReadOnlyList<UploadPart>> ListPartsAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return new([.. _parts.OrderBy(p => p.Key).Select(p => new UploadPart(p.Key, p.Value, Tag(p.Key)))]);
        }
    }

    public ValueTask<IFileUpload> AssembleAsync(VirtualPath path, string uploadId, IReadOnlyList<UploadPart> parts, CancellationToken cancellationToken = default) =>
        new(new Upload(this, path) { Length = parts.Sum(p => p.Length) });

    public ValueTask AbortMultipartUploadAsync(VirtualPath path, string uploadId, CancellationToken cancellationToken = default) => default;

    private static string Tag(int part) => part.ToString("x32", CultureInfo.InvariantCulture);

    private sealed class Upload(SinkStore store, VirtualPath path) : IFileUpload
    {
        public long Length { get; set; }

        public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
        {
            Length += data.Length;
            return default;
        }

        public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default)
        {
            store.Received = Length;
            return new(new FileEntry(path, FileEntryKind.File, Length, null));
        }

        public ValueTask AbortAsync(CancellationToken cancellationToken = default) => default;

        public ValueTask DisposeAsync() => default;
    }

    private sealed class Zeros(long length) : Stream
    {
        private long _left = length;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length { get; } = length;

        public override long Position
        {
            get => Length - _left;
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int n = (int)Math.Min(buffer.Length, _left);
            buffer.Span[..n].Clear();
            _left -= n;
            return new(n);
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = (int)Math.Min(count, _left);
            Array.Clear(buffer, offset, n);
            _left -= n;
            return n;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
