using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

/// <summary>
/// The storage target cases every cloud service has to pass, run against a local server such as one started by
/// <c>tools/run-cloud-peer.sh</c>. Every test uses a container or bucket of its own.
/// </summary>
public abstract class CloudPeerTests
{
    /// <summary>The block or chunk size the targets under test use.</summary>
    protected const int Block = 1024 * 1024;

    /// <summary>A server named by an environment variable, which must be on this machine; the test is skipped without one.</summary>
    protected static Uri Peer(string variable)
    {
        string? value = Environment.GetEnvironmentVariable(variable);
        Assert.SkipWhen(string.IsNullOrEmpty(value), $"No local server is named by {variable}.");
        var uri = new Uri(value!);
        Assert.True(uri.IsLoopback, "These tests only run against a server on this machine.");
        return uri;
    }

    protected static void Note(string text) => TestContext.Current.TestOutputHelper!.WriteLine(text);

    protected static byte[] Content(int length)
    {
        byte[] content = new byte[length];
        new Random(length).NextBytes(content);
        return content;
    }

    /// <summary>A new, empty container or bucket.</summary>
    protected abstract Task<string> NewContainerAsync();

    protected abstract ObjectFileStore Store(string container, HttpMessageHandler? handler = null);

    protected abstract Storage StorageFor(string container);

    /// <summary>Every name in the container, including what the library hides.</summary>
    protected abstract Task<List<string>> AllKeysAsync(string container);

    /// <summary>Whether a request sends file content after the first block or chunk.</summary>
    protected abstract bool SendsThirdBlock(HttpRequestMessage request);

    /// <summary>A server that puts every later prefix on every page, unlike the services themselves.</summary>
    protected virtual bool PagesRepeatPrefixes => false;

    private async Task<ObjectFileStore> NewStoreAsync(HttpMessageHandler? handler = null) => Store(await NewContainerAsync(), handler);

    protected static async Task<byte[]> ReadAsync(IFileStore store, string path, ByteRange range = default)
    {
        var buffer = new MemoryStream();
        await store.DownloadAsync(P(path), buffer, range);
        return buffer.ToArray();
    }

    protected static Task<FileEntry> WriteAsync(IFileStore store, string path, byte[] content) => store.UploadAsync(P(path), new MemoryStream(content));

    [Fact]
    public async Task PutGetRangeHeadAndDelete()
    {
        ObjectFileStore store = await NewStoreAsync();
        byte[] content = Content(100_000);
        await WriteAsync(store, "dir/file.bin", content);

        Assert.Equal(content, await ReadAsync(store, "dir/file.bin"));
        Assert.Equal(content[10..30], await ReadAsync(store, "dir/file.bin", new ByteRange(10, 20)));
        Assert.Equal(content[99_990..], await ReadAsync(store, "dir/file.bin", new ByteRange(99_990)));
        Assert.Equal(content[99_990..], await ReadAsync(store, "dir/file.bin", new ByteRange(99_990, 1000)));
        Assert.Empty(await ReadAsync(store, "dir/file.bin", new ByteRange(100_000)));
        Assert.Empty(await ReadAsync(store, "dir/file.bin", new ByteRange(5, 0)));
        FileEntry entry = (await store.StatAsync(P("dir/file.bin")))!;
        Assert.Equal(100_000, entry.Length);
        Assert.NotNull(entry.LastModified);
        Assert.NotNull(entry.ETag);
        Assert.True((await store.StatAsync(P("dir")))!.IsDirectory);

        await WriteAsync(store, "empty", []);
        Assert.Empty(await ReadAsync(store, "empty"));

        await store.DeleteFileAsync(P("dir/file.bin"));
        Assert.Null(await store.StatAsync(P("dir/file.bin")));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await ReadAsync(store, "dir/file.bin"));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await store.DeleteFileAsync(P("dir/file.bin")));
    }

    [Theory]
    [InlineData("with space.txt")]
    [InlineData("plus+sign and %41 percent.txt")]
    [InlineData("ünïcode/ファイル 📁.txt")]
    [InlineData("q?and#and&and=and'and(1)!*;@,$.txt")]
    [InlineData("~tilde/dir with + space/x")]
    public async Task AwkwardKeys(string path)
    {
        ObjectFileStore store = await NewStoreAsync();
        await WriteAsync(store, path, "content"u8.ToArray());

        Assert.Equal("content"u8.ToArray(), await ReadAsync(store, path));
        ListPage page = await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true });
        Assert.Equal(P(path), Assert.Single(page.Entries).Path);
        await store.CopyFileAsync(P(path), P(path + ".copy"), overwrite: false);
        await store.MoveAsync(P(path + ".copy"), P(path + ".moved"), overwrite: false);
        Assert.Equal("content"u8.ToArray(), await ReadAsync(store, path + ".moved"));
        await store.DeleteFileAsync(P(path));
        Assert.Null(await store.StatAsync(P(path)));

        // The same name in blocks, through an upload a hook could read.
        byte[] large = Content(Block + 3);
        await using (IFileUpload upload = await store.BeginWriteAsync(P(path), new FileWriteOptions { Inspectable = true }))
        {
            await upload.WriteAsync(large);
            await upload.CommitAsync();
        }

        Assert.Equal(large, await ReadAsync(store, path));
    }

    [Fact]
    public async Task ListingOverSeveralPagesStaysValidWhileDeleting()
    {
        ObjectFileStore store = await NewStoreAsync();
        List<string> expected = [];
        for (int i = 0; i < 23; i++)
        {
            string name = $"f{i:00}";
            await WriteAsync(store, "list/" + name, [1]);
            expected.Add("/list/" + name);
        }

        await WriteAsync(store, "list/sub/a", [1]);
        await WriteAsync(store, "list/sub/b", [1]);
        await store.CreateDirectoryAsync(P("list/z-empty"));
        expected.Add("/list/sub");
        expected.Add("/list/z-empty");

        List<FileEntry> seen = [];
        string? token = null;
        int pages = 0;
        do
        {
            ListPage page = await store.ListAsync(P("list"), new ListRequest { PageSize = 7, ContinuationToken = token });
            pages++;
            seen.AddRange(page.Entries);
            foreach (FileEntry file in page.Entries.Where(e => !e.IsDirectory))
            {
                await store.DeleteFileAsync(file.Path);
            }

            token = page.ContinuationToken;
        }
        while (token is not null);

        Note($"{pages} pages");
        Assert.True(pages >= 4);
        if (PagesRepeatPrefixes)
        {
            Note($"{seen.Count - expected.Count} directories sent again on later pages");
            seen = [.. seen.DistinctBy(e => e.Path).OrderBy(e => e.Path.Value, StringComparer.Ordinal)];
        }

        Assert.Equal(expected, seen.Select(e => e.Path.Value));
        Assert.Equal(["/list/sub", "/list/z-empty"], seen.Where(e => e.IsDirectory).Select(e => e.Path.Value));
    }

    [Fact]
    public async Task ListingOrderPutsADirectoryWhereItsSlashSorts()
    {
        ObjectFileStore store = await NewStoreAsync();
        await WriteAsync(store, "o/a/x", [1]);
        await WriteAsync(store, "o/a.txt", [1]);
        await WriteAsync(store, "o/a0", [1]);

        List<string> names = [];
        string? token = null;
        do
        {
            ListPage page = await store.ListAsync(P("o"), new ListRequest { PageSize = 1, ContinuationToken = token });
            names.AddRange(page.Entries.Select(e => e.Name));
            token = page.ContinuationToken;
        }
        while (token is not null);

        Note(string.Join(' ', names));
        Assert.Equal(["a.txt", "a", "a0"], names);
    }

    [Fact]
    public async Task DirectoriesAreMovedAndDeleted()
    {
        ObjectFileStore store = await NewStoreAsync();
        await store.CreateDirectoryAsync(P("d"));
        Assert.True((await store.StatAsync(P("d")))!.IsDirectory);
        await store.CreateDirectoryAsync(P("d/empty"));
        await WriteAsync(store, "d/f", [1, 2]);
        await Assert.ThrowsAsync<PathConflictException>(async () => await store.DeleteDirectoryAsync(P("d")));

        await store.MoveAsync(P("d"), P("e"), overwrite: false);
        Assert.Null(await store.StatAsync(P("d")));
        Assert.Equal([1, 2], await ReadAsync(store, "e/f"));
        await store.DeleteDirectoryAsync(P("e/empty"));
        await store.DeleteFileAsync(P("e/f"));
        await store.DeleteDirectoryAsync(P("e"));
        Assert.Empty((await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true })).Entries);
    }

    [Theory]
    [InlineData(Block - 1)]
    [InlineData(Block)]
    [InlineData(Block + 1)]
    [InlineData(2 * Block)]
    [InlineData((5 * Block) + 1)]
    public async Task UploadsAtTheBlockBoundaries(int length)
    {
        string container = await NewContainerAsync();
        ObjectFileStore store = Store(container);
        byte[] content = Content(length);

        FileEntry entry = await WriteAsync(store, "big", content);

        Assert.Equal(length, entry.Length);
        Assert.Equal(length, (await store.StatAsync(P("big")))!.Length);
        Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "big")));
        Assert.Equal(["big"], await AllKeysAsync(container));
    }

    [Theory]
    [InlineData(10)]
    [InlineData(Block + 10)]
    [InlineData((3 * Block) + 10)]
    public async Task NotOverwritingIsRefused(int length)
    {
        ObjectFileStore store = await NewStoreAsync();
        var keep = new FileWriteOptions { Overwrite = false };

        // Both begin while nothing is there, so only the commit can tell.
        await using IFileUpload first = await store.BeginWriteAsync(P("f"), keep);
        await using IFileUpload second = await store.BeginWriteAsync(P("f"), keep);
        await first.WriteAsync(Content(length));
        await second.WriteAsync(Content(length + 1));
        await first.CommitAsync();
        await Assert.ThrowsAnyAsync<PathConflictException>(async () => await second.CommitAsync());
        await second.DisposeAsync();

        Assert.Equal(length, (await store.StatAsync(P("f")))!.Length);
        await Assert.ThrowsAsync<PathConflictException>(async () => await store.BeginWriteAsync(P("f"), keep));
        await Assert.ThrowsAsync<PathConflictException>(async () => await store.CopyFileAsync(P("f"), P("f"), overwrite: false));
        await WriteAsync(store, "g", [1]);
        await Assert.ThrowsAsync<PathConflictException>(async () => await store.CopyFileAsync(P("g"), P("f"), overwrite: false));
        Assert.Equal(length, (await store.StatAsync(P("f")))!.Length);
    }

    [Fact]
    public async Task AbandonedAndFailedUploadsLeaveNothing()
    {
        var failing = new FailContent(SendsThirdBlock);
        string container = await NewContainerAsync();
        ObjectFileStore store = Store(container, failing);

        foreach (bool inspectable in (bool[])[false, true])
        {
            await using IFileUpload abandoned = await store.BeginWriteAsync(P("abandoned"), new FileWriteOptions { Inspectable = inspectable });
            await abandoned.WriteAsync(Content(3 * Block));
        }

        Assert.Empty(await AllKeysAsync(container));

        failing.Armed = true;
        await using (IFileUpload failed = await store.BeginWriteAsync(P("failed"), new FileWriteOptions()))
        {
            await Assert.ThrowsAsync<RemoteStorageException>(async () =>
            {
                await failed.WriteAsync(Content(8 * Block));
                await failed.CommitAsync();
            });
        }

        Assert.True(failing.Failed > 0);
        Assert.Empty(await AllKeysAsync(container));
    }

    private sealed class FailContent(Func<HttpRequestMessage, bool> matches) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false })
    {
        public bool Armed { get; set; }

        public int Failed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (Armed && matches(request))
            {
                Failed++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden));
            }

            return base.SendAsync(request, cancellationToken);
        }
    }

    [Fact]
    public async Task ASuspendedUploadResumes()
    {
        string container = await NewContainerAsync();
        var store = (IResumableFileStore)Store(container);
        byte[] content = Content((3 * Block) + 100);
        await using (var upload = (IResumableUpload)await store.BeginWriteAsync(P("r"), new FileWriteOptions()))
        {
            await upload.WriteAsync(content.AsMemory(0, (2 * Block) + 300_000));
            await upload.SuspendAsync("o");
        }

        long kept = (await store.GetSuspendedLengthAsync(P("r"), "o"))!.Value;
        Note($"kept {kept}");
        Assert.InRange(kept, 2 * Block, (2 * Block) + 300_000);
        Assert.Null(await store.StatAsync(P("r")));
        await using (IResumableUpload resumed = (await store.ResumeWriteAsync(P("r"), "o"))!)
        {
            Assert.Equal(kept, resumed.Length);
            await resumed.WriteAsync(content.AsMemory((int)resumed.Length));
            await resumed.CommitAsync();
        }

        Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "r")));

        var second = (IResumableUpload)await store.BeginWriteAsync(P("s"), new FileWriteOptions());
        await second.WriteAsync(Content(2 * Block));
        await second.SuspendAsync("o");
        await store.DiscardSuspendedAsync(P("s"), "o");
        Assert.Null(await store.GetSuspendedLengthAsync(P("s"), "o"));
        Assert.Equal(["r"], await AllKeysAsync(container));
    }

    private static async Task<TransferSession> SessionAsync(Storage storage, Func<PreCommitEvent, ValueTask<bool>>? hook = null)
    {
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, _) => new User(name, storage) { QuotaBytes = 100L * 1024 * 1024 }),
            Events = new TransferEvents { PreCommit = hook is null ? null : (e, _) => hook(e) },
        });
        return await host.LoginAsync(new PasswordCredential("alice", "x"), Connection());
    }

    [Theory]
    [InlineData(100, true)]
    [InlineData(100, false)]
    [InlineData((2 * Block) + 7, true)]
    [InlineData((2 * Block) + 7, false)]
    public async Task ThePreCommitHookReadsTheContentBeforeItIsPublished(int length, bool accept)
    {
        string container = await NewContainerAsync();
        ObjectFileStore store = Store(container);
        byte[] content = Content(length);
        byte[]? seen = null;
        bool visibleEarly = true;
        await using TransferSession session = await SessionAsync(StorageFor(container), async e =>
        {
            visibleEarly = await store.StatAsync(P("alice/f")) is not null;
            await using Stream staged = await e.OpenReadAsync();
            var buffer = new MemoryStream();
            await staged.CopyToAsync(buffer);
            seen = buffer.ToArray();
            return accept;
        });

        await using (FileUpload upload = await session.OpenUploadAsync(P("f")))
        {
            await upload.WriteAsync(content);
            if (accept)
            {
                await upload.CompleteAsync();
            }
            else
            {
                await Assert.ThrowsAsync<UploadRejectedException>(async () => await upload.CompleteAsync());
            }
        }

        Assert.False(visibleEarly);
        Assert.Equal(content, seen);
        Assert.Equal(accept ? ["alice/f"] : [], await AllKeysAsync(container));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MultipartUploadsPassThroughASession(bool hooked)
    {
        string container = await NewContainerAsync();
        ObjectFileStore store = Store(container);
        await using TransferSession session = await SessionAsync(
            StorageFor(container),
            hooked ? async e =>
            {
                await using Stream staged = await e.OpenReadAsync();
                return staged.ReadByte() >= 0;
            }
        : null);
        byte[] first = Content(Block);
        byte[] second = Content(1234);
        string id = await session.CreateMultipartUploadAsync(P("m"));
        UploadPart b = await session.UploadPartAsync(P("m"), id, 2, new MemoryStream(second));
        await session.UploadPartAsync(P("m"), id, 1, new MemoryStream(Content(500)));
        UploadPart a = await session.UploadPartAsync(P("m"), id, 1, new MemoryStream(first));
        Assert.Equal([1, 2], (await session.ListPartsAsync(P("m"), id)).Select(p => p.Number));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.ListPartsAsync(P("other"), id));
        await Assert.ThrowsAsync<TransferProtocolException>(async () => await session.CompleteMultipartUploadAsync(P("m"), id, [b, a]));
        Assert.Null(await store.StatAsync(P("alice/m")));

        FileEntry entry = await session.CompleteMultipartUploadAsync(P("m"), id, [a, b]);

        Assert.Equal(Block + 1234, entry.Length);
        Assert.Equal(first.Concat(second), await ReadAsync(store, "alice/m"));
        Assert.Equal(["alice/m"], await AllKeysAsync(container));

        string dropped = await session.CreateMultipartUploadAsync(P("n"));
        await session.UploadPartAsync(P("n"), dropped, 1, new MemoryStream(first));
        await session.AbortMultipartUploadAsync(P("n"), dropped);
        Assert.Equal(["alice/m"], await AllKeysAsync(container));
    }

    // More parts than one server-side join can take.
    [Fact]
    public async Task AMultipartUploadOfManyPartsKeepsTheirOrder()
    {
        string container = await NewContainerAsync();
        var store = (IMultipartFileStore)Store(container);
        string id = await store.CreateMultipartUploadAsync(P("many"), new FileWriteOptions { Overwrite = false });
        List<UploadPart> parts = [];
        var expected = new MemoryStream();
        for (int i = 1; i <= 70; i++)
        {
            byte[] content = Content(100 + i);
            expected.Write(content);
            parts.Add(await store.UploadPartAsync(P("many"), id, i, new MemoryStream(content)));
        }

        await using (IFileUpload upload = await store.AssembleAsync(P("many"), id, parts))
        {
            await upload.CommitAsync();
        }

        Assert.Equal(expected.ToArray(), await ReadAsync(store, "many"));
        Assert.Equal(["many"], await AllKeysAsync(container));
    }

    protected async Task LargeUploadAsync(string variable)
    {
        string? size = Environment.GetEnvironmentVariable(variable);
        Assert.SkipWhen(size is null, $"Set {variable} to run the large upload.");
        long total = long.Parse(size!, System.Globalization.CultureInfo.InvariantCulture);
        ObjectFileStore store = LargeStore(await NewContainerAsync());
        using Process process = Process.GetCurrentProcess();
        long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
        process.Refresh();
        long setBefore = process.WorkingSet64;
        long heapPeak = heapBefore;
        long setPeak = setBefore;
        var clock = Stopwatch.StartNew();

        await using (IFileUpload upload = await store.BeginWriteAsync(P("large"), new FileWriteOptions()))
        {
            byte[] chunk = Content(128 * 1024);
            for (long sent = 0; sent < total; sent += chunk.Length)
            {
                await upload.WriteAsync(chunk.AsMemory(0, (int)Math.Min(chunk.Length, total - sent)));
                if (sent % (8 * 1024 * 1024) == 0)
                {
                    process.Refresh();
                    heapPeak = Math.Max(heapPeak, GC.GetTotalMemory(forceFullCollection: false));
                    setPeak = Math.Max(setPeak, process.WorkingSet64);
                }
            }

            await upload.CommitAsync();
        }

        Note($"{total} bytes in {clock.Elapsed.TotalSeconds:F0} s; managed heap before {heapBefore}, peak {heapPeak}; working set before {setBefore}, peak {setPeak}");
        Assert.Equal(total, (await store.StatAsync(P("large")))!.Length);
        Assert.True(heapPeak - heapBefore < 256 * 1024 * 1024, $"heap grew by {heapPeak - heapBefore} bytes");
        await store.DeleteFileAsync(P("large"));
    }

    /// <summary>A store with the default block or chunk size.</summary>
    protected abstract ObjectFileStore LargeStore(string container);
}
