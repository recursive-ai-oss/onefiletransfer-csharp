using System.Globalization;
using RecursiveAI.OneFileTransfer.Stores;

namespace RecursiveAI.OneFileTransfer.Interop.Ftp;

// A store that keeps nothing: uploads are counted and dropped, the one download is zeros of a given size. What the process
// then holds is the server's own.
internal sealed class SinkStore(long downloadBytes) : IFileStore
{
    public long Received { get; private set; }

    public ValueTask<FileEntry?> StatAsync(VirtualPath path, CancellationToken cancellationToken = default) =>
        new(path.Name.Length == 0 || !path.Name.Contains('.', StringComparison.Ordinal) ? new FileEntry(path, FileEntryKind.Directory, 0, null)
            : path.Name == "big.bin" ? new FileEntry(path, FileEntryKind.File, downloadBytes, null)
            : null);

    public ValueTask<ListPage> ListAsync(VirtualPath directory, ListRequest request, CancellationToken cancellationToken = default) => new(new ListPage([], null));

    public ValueTask<Stream> OpenReadAsync(VirtualPath path, ByteRange range = default, CancellationToken cancellationToken = default) =>
        new(new Zeros(downloadBytes - range.Offset));

    public ValueTask<IFileUpload> BeginWriteAsync(VirtualPath path, FileWriteOptions options, CancellationToken cancellationToken = default) =>
        new(new Upload(this, path));

    public ValueTask CreateDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    public ValueTask DeleteFileAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    public ValueTask DeleteDirectoryAsync(VirtualPath path, CancellationToken cancellationToken = default) => default;

    public ValueTask CopyFileAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) => default;

    public ValueTask MoveAsync(VirtualPath source, VirtualPath destination, bool overwrite, CancellationToken cancellationToken = default) => default;

    private sealed class Upload(SinkStore store, VirtualPath path) : IFileUpload
    {
        public long Length { get; private set; }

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

internal static class ProcessMemory
{
    /// <summary>A figure from /proc/self/status, in MiB; Linux only.</summary>
    public static double Read(string key) =>
        File.ReadLines("/proc/self/status").Where(line => line.StartsWith(key + ":", StringComparison.Ordinal))
            .Select(line => long.Parse(line.Split(' ', StringSplitOptions.RemoveEmptyEntries)[1], CultureInfo.InvariantCulture) / 1024.0)
            .First();
}
