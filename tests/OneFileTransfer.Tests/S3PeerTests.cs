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
/// The S3 client and target against a local S3 server, such as one started by <c>tools/run-s3-peer.sh</c>. Skipped unless
/// <c>ONEFILETRANSFER_S3_ENDPOINT</c> names it. Every test uses a bucket of its own.
/// </summary>
public class S3PeerTests
{
    private const string AccessKey = "test-access-key";
    private const string SecretKey = "test-secret-key-not-a-real-one";
    private const int Part = 5 * 1024 * 1024;

    private static Uri Endpoint
    {
        get
        {
            string? value = Environment.GetEnvironmentVariable("ONEFILETRANSFER_S3_ENDPOINT");
            Assert.SkipWhen(string.IsNullOrEmpty(value), "No local S3 server is configured.");
            var uri = new Uri(value!);
            Assert.True(uri.IsLoopback, "These tests only run against a server on this machine.");
            return uri;
        }
    }

    internal static S3ClientSettings Settings(HttpMessageHandler? handler = null) => new()
    {
        Endpoint = Endpoint,
        Region = "us-east-1",
        Credentials = AwsCredentialProviders.Static(AccessKey, SecretKey),
        PartSize = Part,
        HttpHandler = handler,
    };

    private static void Note(string text) => TestContext.Current.TestOutputHelper!.WriteLine(text);

    internal static async Task<string> NewBucketAsync()
    {
        string bucket = "test-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
        var scope = new CredentialScope(DateTimeOffset.UtcNow, "us-east-1");
        var canonical = new CanonicalRequest(
            "PUT",
            "/" + bucket,
            [],
            [new("host", Endpoint.Authority), new("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash), new("x-amz-date", scope.AmzDate)],
            CanonicalRequest.EmptyPayloadHash);
        using var http = new HttpClient();
        using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(Endpoint, bucket));
        request.Headers.Add("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash);
        request.Headers.Add("x-amz-date", scope.AmzDate);
        request.Headers.TryAddWithoutValidation(
            "Authorization", AwsSignatureV4.AuthorizationHeader(new AwsCredentials(AccessKey, SecretKey), scope, canonical));
        using HttpResponseMessage response = await http.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return bucket;
    }

    private static async Task<S3FileStore> NewStoreAsync(HttpMessageHandler? handler = null)
    {
        _ = Endpoint;
        return new S3FileStore(await NewBucketAsync(), Settings(handler));
    }

    private static byte[] Content(int length)
    {
        byte[] content = new byte[length];
        new Random(length).NextBytes(content);
        return content;
    }

    private static async Task<byte[]> ReadAsync(IFileStore store, string path, ByteRange range = default)
    {
        var buffer = new MemoryStream();
        await store.DownloadAsync(P(path), buffer, range);
        return buffer.ToArray();
    }

    private static Task<FileEntry> WriteAsync(IFileStore store, string path, byte[] content) => store.UploadAsync(P(path), new MemoryStream(content));

    private static async Task AssertNoPendingUploadsAsync(S3FileStore store)
    {
        IReadOnlyList<S3PendingUpload> pending = await store.Client.ListMultipartUploadsAsync(store.Bucket);
        Assert.Empty(pending);
    }

    private static async Task<List<string>> AllKeysAsync(S3FileStore store) =>
        [.. (await store.Client.ListObjectsAsync(store.Bucket)).Items.Select(i => i.Key)];

    [Fact]
    public async Task PutGetRangeHeadAndDelete()
    {
        S3FileStore store = await NewStoreAsync();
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
        S3FileStore store = await NewStoreAsync();
        await WriteAsync(store, path, "content"u8.ToArray());

        Assert.Equal("content"u8.ToArray(), await ReadAsync(store, path));
        ListPage page = await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true });
        Assert.Equal(P(path), Assert.Single(page.Entries).Path);
        await store.CopyFileAsync(P(path), P(path + ".copy"), overwrite: false);
        await store.MoveAsync(P(path + ".copy"), P(path + ".moved"), overwrite: false);
        Assert.Equal("content"u8.ToArray(), await ReadAsync(store, path + ".moved"));
        await store.DeleteFileAsync(P(path));
        Assert.Null(await store.StatAsync(P(path)));
    }

    [Fact]
    public async Task ListingOverSeveralPagesStaysValidWhileDeleting()
    {
        S3FileStore store = await NewStoreAsync();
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
        Assert.Equal(expected, seen.Select(e => e.Path.Value));
        Assert.Equal(["/list/sub", "/list/z-empty"], seen.Where(e => e.IsDirectory).Select(e => e.Path.Value));
    }

    [Fact]
    public async Task ListingOrderPutsADirectoryWhereItsSlashSorts()
    {
        S3FileStore store = await NewStoreAsync();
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
        S3FileStore store = await NewStoreAsync();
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
    [InlineData(Part - 1)]
    [InlineData(Part)]
    [InlineData(Part + 1)]
    [InlineData(2 * Part)]
    [InlineData((5 * Part) + 1)]
    public async Task UploadsAtThePartBoundaries(int length)
    {
        S3FileStore store = await NewStoreAsync();
        byte[] content = Content(length);

        FileEntry entry = await WriteAsync(store, "big", content);

        Assert.Equal(length, entry.Length);
        S3ObjectInfo info = (await store.Client.HeadObjectAsync(store.Bucket, "big"))!;
        Note($"{length}: etag {info.ETag}");
        Assert.Equal(length > Part, info.ETag!.Contains('-', StringComparison.Ordinal));
        Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "big")));
        await AssertNoPendingUploadsAsync(store);
    }

    [Fact]
    public async Task CopiesInPartsKeepContentTypeAndMetadata()
    {
        S3ClientSettings settings = Settings() with { MaxSingleCopyBytes = Part, CopyPartSize = Part };
        var store = new S3FileStore(await NewBucketAsync(), settings);
        byte[] content = Content((2 * Part) + 100);
        await using (IFileUpload upload = await store.BeginWriteAsync(P("src +é"), new FileWriteOptions
        {
            ContentType = "text/x-test",
            Metadata = new Dictionary<string, string> { ["origin"] = "test value" },
        }))
        {
            await upload.WriteAsync(content);
            await upload.CommitAsync();
        }

        await store.CopyFileAsync(P("src +é"), P("dst"), overwrite: false);

        S3ObjectInfo info = (await store.Client.HeadObjectAsync(store.Bucket, "dst"))!;
        Assert.EndsWith("-3", info.ETag);
        Assert.Equal("text/x-test", info.ContentType);
        Assert.Equal("test value", info.Metadata["origin"]);
        Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "dst")));
        await AssertNoPendingUploadsAsync(store);
    }

    [Theory]
    [InlineData(10)]
    [InlineData(Part + 10)]
    public async Task NotOverwritingIsRefused(int length)
    {
        S3FileStore store = await NewStoreAsync();
        var keep = new FileWriteOptions { Overwrite = false };

        // Both begin while nothing is there, so only the commit can tell.
        await using IFileUpload first = await store.BeginWriteAsync(P("f"), keep);
        await using IFileUpload second = await store.BeginWriteAsync(P("f"), keep);
        await first.WriteAsync(Content(length));
        await second.WriteAsync(Content(length + 1));
        await first.CommitAsync();
        await Assert.ThrowsAsync<PathConflictException>(async () => await second.CommitAsync());
        await second.DisposeAsync();

        Assert.Equal(length, (await store.StatAsync(P("f")))!.Length);
        await Assert.ThrowsAsync<PathConflictException>(async () => await store.BeginWriteAsync(P("f"), keep));
        await AssertNoPendingUploadsAsync(store);
    }

    // What the server itself does with If-None-Match, without the library's own check in front.
    [Fact]
    public async Task ConditionalWritesAtTheService()
    {
        S3FileStore store = await NewStoreAsync();
        S3Client client = store.Client;
        await client.PutObjectAsync(store.Bucket, "a", "1"u8.ToArray());
        List<string> ignored = [];
        var onlyNew = new S3PutOptions { IfNoneExists = true };

        async Task Try(string what, Func<Task> write)
        {
            try
            {
                await write();
                ignored.Add(what);
            }
            catch (PathConflictException)
            {
            }
        }

        await Try("PutObject", async () => await client.PutObjectAsync(store.Bucket, "a", "2"u8.ToArray(), onlyNew));
        await Try("CopyObject", async () =>
        {
            await client.PutObjectAsync(store.Bucket, "b", "3"u8.ToArray());
            await client.CopyObjectAsync(store.Bucket, "b", store.Bucket, "a", ifNoneExists: true);
        });
        string id = await client.CreateMultipartUploadAsync(store.Bucket, "a");
        UploadPart part = await client.UploadPartAsync(store.Bucket, "a", id, 1, new byte[] { 4 });
        await Try("CompleteMultipartUpload", async () => await client.CompleteMultipartUploadAsync(store.Bucket, "a", id, [part], ifNoneExists: true));

        Note("If-None-Match ignored by: " + (ignored.Count == 0 ? "none" : string.Join(", ", ignored)));
    }

    [Fact]
    public async Task PresignedUrlsWorkWithCurl()
    {
        S3FileStore store = await NewStoreAsync();
        string key = "pre signed+é.txt";
        Uri put = await store.Client.PresignAsync(HttpMethod.Put, store.Bucket, key, TimeSpan.FromMinutes(5));
        Uri get = await store.Client.PresignAsync(HttpMethod.Get, store.Bucket, key, TimeSpan.FromMinutes(5));

        Assert.Equal("200", (await CurlAsync("-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", "PUT", "--data-binary", "by curl", put.AbsoluteUri)));
        Assert.Equal("by curl", await CurlAsync("-s", "--fail", get.AbsoluteUri));
        Assert.Equal("403", await CurlAsync("-s", "-o", "/dev/null", "-w", "%{http_code}", get.AbsoluteUri.Replace("X-Amz-Expires=300", "X-Amz-Expires=600", StringComparison.Ordinal)));
        Uri brief = await store.Client.PresignAsync(HttpMethod.Get, store.Bucket, key, TimeSpan.FromSeconds(1));
        await Task.Delay(TimeSpan.FromSeconds(3));
        Assert.Equal("403", await CurlAsync("-s", "-o", "/dev/null", "-w", "%{http_code}", brief.AbsoluteUri));
    }

    private static async Task<string> CurlAsync(params string[] arguments)
    {
        var start = new ProcessStartInfo("curl", arguments) { RedirectStandardOutput = true };
        using Process process = Process.Start(start)!;
        string output = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        return output;
    }

    [Fact]
    public async Task WrongCredentialsRegionAndBucketAreTypedErrors()
    {
        S3FileStore store = await NewStoreAsync();
        await WriteAsync(store, "f", [1]);

        async Task<string?> CodeAsync(S3ClientSettings settings, string bucket)
        {
            var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await new S3Client(settings).GetObjectAsync(bucket, "f"));
            Note($"{error.ErrorCode}: {error.Message}");
            return error.ErrorCode;
        }

        Assert.Equal("InvalidAccessKeyId", await CodeAsync(Settings() with { Credentials = AwsCredentialProviders.Static("nobody-at-all", SecretKey) }, store.Bucket));
        Assert.Equal("SignatureDoesNotMatch", await CodeAsync(Settings() with { Credentials = AwsCredentialProviders.Static(AccessKey, "wrong-secret-key") }, store.Bucket));
        Assert.NotNull(await CodeAsync(Settings() with { Region = "eu-west-3" }, store.Bucket));
        Assert.Equal("NoSuchBucket", await CodeAsync(Settings(), "test-no-such-bucket"));

        var missing = new S3FileStore("test-no-such-bucket", Settings());
        var listing = await Assert.ThrowsAsync<RemoteStorageException>(async () => await missing.StatAsync(P("f")));
        Assert.Equal("NoSuchBucket", listing.ErrorCode);
        var writing = await Assert.ThrowsAsync<RemoteStorageException>(async () => await WriteAsync(missing, "f", [1]));
        Assert.Equal("NoSuchBucket", writing.ErrorCode);
    }

    [Fact]
    public async Task VirtualHostAddressing()
    {
        Assert.SkipWhen(string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ONEFILETRANSFER_S3_DOMAIN")), "The server has no domain for virtual-host requests.");
        S3ClientSettings settings = Settings() with
        {
            Endpoint = new Uri($"http://localhost:{Endpoint.Port}"),
            Addressing = S3AddressingStyle.VirtualHost,
            AllowInsecureHttp = true,
        };
        var store = new S3FileStore(await NewBucketAsync(), settings);
        await WriteAsync(store, "a b/c+d", Content(Part + 1));

        Assert.Equal(Content(Part + 1), await ReadAsync(store, "a b/c+d"));
        Assert.Single((await store.ListAsync(VirtualPath.Root, new ListRequest { Recursive = true })).Entries);
    }

    [Fact]
    public async Task AbandonedAndFailedUploadsLeaveNothing()
    {
        var failing = new FailPart(3);
        S3FileStore store = await NewStoreAsync(failing);

        failing.Armed = false;
        await using (IFileUpload abandoned = await store.BeginWriteAsync(P("abandoned"), new FileWriteOptions()))
        {
            await abandoned.WriteAsync(Content(3 * Part));
        }

        await AssertNoPendingUploadsAsync(store);

        failing.Armed = true;
        await using (IFileUpload failed = await store.BeginWriteAsync(P("failed"), new FileWriteOptions()))
        {
            await Assert.ThrowsAsync<RemoteStorageException>(async () =>
            {
                await failed.WriteAsync(Content(8 * Part));
                await failed.CommitAsync();
            });
        }

        await AssertNoPendingUploadsAsync(store);
        Assert.Empty(await AllKeysAsync(store));
    }

    private sealed class FailPart(int number) : DelegatingHandler(new SocketsHttpHandler())
    {
        public bool Armed { get; set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Armed && request.RequestUri!.Query.Contains($"partNumber={number}&", StringComparison.Ordinal)
                ? Task.FromResult(FakeHandler.Error(HttpStatusCode.Forbidden, "AccessDenied"))
                : base.SendAsync(request, cancellationToken);
    }

    [Fact]
    public async Task ASuspendedUploadResumesAfterItsWholeParts()
    {
        S3FileStore store = await NewStoreAsync();
        byte[] content = Content((3 * Part) + 100);
        await using (var upload = (IResumableUpload)await store.BeginWriteAsync(P("r"), new FileWriteOptions()))
        {
            await upload.WriteAsync(content.AsMemory(0, (2 * Part) + 50));
            await upload.SuspendAsync("o");
        }

        Assert.Equal(2 * Part, await store.GetSuspendedLengthAsync(P("r"), "o"));
        Assert.Null(await store.StatAsync(P("r")));
        await using IResumableUpload resumed = (await store.ResumeWriteAsync(P("r"), "o"))!;
        await resumed.WriteAsync(content.AsMemory((int)resumed.Length));
        await resumed.CommitAsync();
        Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "r")));

        var second = (IResumableUpload)await store.BeginWriteAsync(P("s"), new FileWriteOptions());
        await second.WriteAsync(Content(2 * Part));
        await second.SuspendAsync("o");
        await store.DiscardSuspendedAsync(P("s"), "o");
        await AssertNoPendingUploadsAsync(store);
        Assert.Null(await store.GetSuspendedLengthAsync(P("s"), "o"));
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
    [InlineData((2 * Part) + 7, true)]
    [InlineData((2 * Part) + 7, false)]
    public async Task ThePreCommitHookReadsTheContentBeforeItIsPublished(int length, bool accept)
    {
        _ = Endpoint;
        string bucket = await NewBucketAsync();
        var store = new S3FileStore(bucket, Settings());
        byte[] content = Content(length);
        byte[]? seen = null;
        bool visibleEarly = true;
        await using TransferSession session = await SessionAsync(Storage.S3(bucket, settings: Settings()), async e =>
        {
            visibleEarly = await store.Client.HeadObjectAsync(bucket, "alice/f") is not null;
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
        Assert.Equal(accept ? ["alice/f"] : [], await AllKeysAsync(store));
        await AssertNoPendingUploadsAsync(store);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MultipartUploadsPassThroughASession(bool hooked)
    {
        _ = Endpoint;
        string bucket = await NewBucketAsync();
        var store = new S3FileStore(bucket, Settings());
        await using TransferSession session = await SessionAsync(
            Storage.S3(bucket, settings: Settings()),
            hooked ? async e =>
            {
                await using Stream staged = await e.OpenReadAsync();
                return staged.ReadByte() >= 0;
            }
        : null);
        byte[] first = Content(Part);
        byte[] second = Content(1234);
        string id = await session.CreateMultipartUploadAsync(P("m"));
        UploadPart b = await session.UploadPartAsync(P("m"), id, 2, new MemoryStream(second));
        UploadPart a = await session.UploadPartAsync(P("m"), id, 1, new MemoryStream(first));
        Assert.Equal([1, 2], (await session.ListPartsAsync(P("m"), id)).Select(p => p.Number));
        await Assert.ThrowsAsync<PathNotFoundException>(async () => await session.ListPartsAsync(P("other"), id));
        await Assert.ThrowsAsync<TransferProtocolException>(async () => await session.CompleteMultipartUploadAsync(P("m"), id, [b, a]));

        FileEntry entry = await session.CompleteMultipartUploadAsync(P("m"), id, [a, b]);

        Assert.Equal(Part + 1234, entry.Length);
        byte[] stored = await ReadAsync(store, "alice/m");
        Assert.Equal(first.Concat(second), stored);
        Assert.Equal(["alice/m"], await AllKeysAsync(store));

        string dropped = await session.CreateMultipartUploadAsync(P("n"));
        await session.UploadPartAsync(P("n"), dropped, 1, new MemoryStream(first));
        await session.AbortMultipartUploadAsync(P("n"), dropped);
        await AssertNoPendingUploadsAsync(store);
    }

    [Fact]
    public async Task ALargeUploadStreamsInBoundedMemory()
    {
        string? size = Environment.GetEnvironmentVariable("ONEFILETRANSFER_S3_LARGE_BYTES");
        Assert.SkipWhen(size is null, "Set ONEFILETRANSFER_S3_LARGE_BYTES to run the large upload.");
        long total = long.Parse(size!, System.Globalization.CultureInfo.InvariantCulture);
        _ = Endpoint;
        var store = new S3FileStore(await NewBucketAsync(), Settings() with { PartSize = 8 * 1024 * 1024 });
        using Process process = Process.GetCurrentProcess();
        long heapBefore = GC.GetTotalMemory(forceFullCollection: true);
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
}
