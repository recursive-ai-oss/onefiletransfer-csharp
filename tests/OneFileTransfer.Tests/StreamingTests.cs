using System.Diagnostics;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

// Runs alone, so that the heap it samples is its own.
[CollectionDefinition(nameof(StreamingTests), DisableParallelization = true)]
public class StreamingTests
{
}

[Collection(nameof(StreamingTests))]
public class StreamedUploadTests
{
    [Fact]
    public async Task ALargeUploadStreamsInBoundedMemory()
    {
        const long total = 4L * 1024 * 1024 * 1024;
        var store = new DiscardingStore();
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((n, _) => new User(n, Storage.Custom(store)) { QuotaBytes = total }),
        });
        await using TransferSession session = await host.LoginAsync(new PasswordCredential("a", "b"), Connection());
        var source = new GeneratedStream(total);
        long before = GC.GetTotalMemory(forceFullCollection: true);

        await using FileUpload upload = await session.OpenUploadAsync(P("big"));
        await upload.CopyFromAsync(source);
        FileEntry entry = await upload.CompleteAsync();

        Assert.Equal(total, entry.Length);
        long growth = source.PeakHeapBytes - before;
        TestContext.Current.TestOutputHelper!.WriteLine(
            $"streamed {total} bytes; managed heap before {before}, peak {source.PeakHeapBytes}, growth {growth}; process peak working set {Process.GetCurrentProcess().PeakWorkingSet64}");
        Assert.True(growth < 32 * 1024 * 1024, $"heap grew by {growth} bytes");
    }

    private sealed class GeneratedStream(long length) : MemoryStream
    {
        private long _position;
        private long _nextSample;

        public long PeakHeapBytes { get; private set; }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int count = (int)Math.Min(buffer.Length, length - _position);
            buffer.Span[..count].Fill((byte)_position);
            _position += count;
            if (_position >= _nextSample)
            {
                _nextSample += 1024 * 1024;
                PeakHeapBytes = Math.Max(PeakHeapBytes, GC.GetTotalMemory(forceFullCollection: false));
            }

            return new(count);
        }
    }

    private sealed class DiscardingStore : ObjectFileStore
    {
        protected override ValueTask<FileEntry?> HeadObjectAsync(string key, CancellationToken cancellationToken) => new((FileEntry?)null);

        protected override ValueTask<ObjectPage> ListObjectsAsync(string prefix, bool delimited, string? continuationToken, int maxItems, CancellationToken cancellationToken) =>
            new(new ObjectPage([], null));

        protected override ValueTask<Stream> OpenObjectAsync(string key, ByteRange range, CancellationToken cancellationToken) => new(Stream.Null);

        protected override ValueTask<IFileUpload> BeginObjectAsync(string key, FileWriteOptions options, CancellationToken cancellationToken) => new(new Discard());

        protected override ValueTask PutDirectoryMarkerAsync(string key, CancellationToken cancellationToken) => default;

        protected override ValueTask DeleteObjectAsync(string key, CancellationToken cancellationToken) => default;

        protected override ValueTask CopyObjectAsync(string sourceKey, string destinationKey, bool overwrite, CancellationToken cancellationToken) => default;

        private sealed class Discard : IFileUpload
        {
            public long Length { get; private set; }

            public ValueTask WriteAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
            {
                Length += data.Length;
                return default;
            }

            public ValueTask<Stream> OpenStagedAsync(CancellationToken cancellationToken = default) => new(Stream.Null);

            public ValueTask<FileEntry> CommitAsync(CancellationToken cancellationToken = default) =>
                new(new FileEntry(VirtualPath.Root, FileEntryKind.File, Length, null));

            public ValueTask AbortAsync(CancellationToken cancellationToken = default) => default;

            public ValueTask DisposeAsync() => default;
        }
    }
}
