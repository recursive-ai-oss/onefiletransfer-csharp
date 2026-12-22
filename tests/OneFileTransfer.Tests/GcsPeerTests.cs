using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

/// <summary>
/// The Cloud Storage client and target against fake-gcs-server. Skipped unless <c>ONEFILETRANSFER_GCS_ENDPOINT</c> names it.
/// It does not check credentials; those failures are covered with a stand-in server.
/// </summary>
public class GcsPeerTests : CloudPeerTests
{
    private static GcsClientSettings Settings(HttpMessageHandler? handler = null) => new()
    {
        Endpoint = Peer("ONEFILETRANSFER_GCS_ENDPOINT"),
        Credentials = GoogleCredentialProviders.Anonymous(),
        ChunkSize = Block,
        HttpHandler = handler,
    };

    // Seen with fake-gcs-server 1.56.1; the documented service counts prefixes toward the page size.
    protected override bool PagesRepeatPrefixes => true;

    protected override async Task<string> NewContainerAsync()
    {
        string bucket = "test-" + RandomNumberGenerator.GetHexString(12, lowercase: true);
        await new GcsClient(Settings()).CreateBucketAsync(bucket, "test");
        return bucket;
    }

    protected override ObjectFileStore Store(string container, HttpMessageHandler? handler = null) => new GcsFileStore(container, Settings(handler));

    protected override ObjectFileStore LargeStore(string container) => new GcsFileStore(container, Settings() with { ChunkSize = 8 * 1024 * 1024 });

    protected override Storage StorageFor(string container) => Storage.Gcs(container, settings: Settings());

    protected override async Task<List<string>> AllKeysAsync(string container) =>
        [.. (await new GcsClient(Settings()).ListObjectsAsync(container)).Items.Select(i => i.Key)];

    protected override bool SendsThirdBlock(HttpRequestMessage request) =>
        request.Content?.Headers.TryGetValues("Content-Range", out IEnumerable<string>? range) == true
        && range.First().StartsWith($"bytes {2 * Block}-", StringComparison.Ordinal);

    [Fact]
    public Task ALargeUploadStreamsInBoundedMemory() => LargeUploadAsync("ONEFILETRANSFER_GCS_LARGE_BYTES");

    [Fact]
    public async Task CopiesKeepContentTypeAndMetadata()
    {
        string bucket = await NewContainerAsync();
        ObjectFileStore store = Store(bucket);
        var client = new GcsClient(Settings());
        foreach (int length in (int[])[100, (2 * Block) + 100])
        {
            byte[] content = Content(length);
            await using (IFileUpload upload = await store.BeginWriteAsync(P("src +é"), new FileWriteOptions
            {
                ContentType = "text/x-test",
                Metadata = new Dictionary<string, string> { ["origin"] = "test value é" },
            }))
            {
                await upload.WriteAsync(content);
                await upload.CommitAsync();
            }

            await store.CopyFileAsync(P("src +é"), P("dst"), overwrite: true);

            GcsObjectInfo info = (await client.GetMetadataAsync(bucket, "dst"))!;
            Assert.Equal("text/x-test", info.ContentType);
            Assert.Equal("test value é", info.Metadata["origin"]);
            Assert.Equal(SHA256.HashData(content), SHA256.HashData(await ReadAsync(store, "dst")));
        }
    }

    // What the server itself does with ifGenerationMatch=0, without the library's own check in front.
    [Fact]
    public async Task ConditionalWritesAtTheService()
    {
        string bucket = await NewContainerAsync();
        var client = new GcsClient(Settings());
        await client.PutObjectAsync(bucket, "a", "1"u8.ToArray());
        var onlyNew = new GcsPutOptions { IfNoneExists = true };
        List<string> ignored = [];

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

        GcsObjectInfo source = await client.PutObjectAsync(bucket, "b", "3"u8.ToArray());
        await Try("insert", async () => await client.PutObjectAsync(bucket, "a", "2"u8.ToArray(), onlyNew));
        await Try("rewrite", async () => await client.RewriteObjectAsync(bucket, "b", bucket, "a", ifNoneExists: true));
        await Try("compose", async () => await client.ComposeObjectAsync(bucket, [("b", source.Generation)], "a", onlyNew));
        await Try("resumable", async () =>
        {
            Uri session = await client.StartResumableAsync(bucket, "a", onlyNew, default);
            var buffer = new SegmentBuffer();
            buffer.Append(new byte[] { 4 });
            await client.SendChunkAsync(session, buffer, 0, final: true, default);
        });
        await Try("resumable, object appearing during the upload", async () =>
        {
            Uri session = await client.StartResumableAsync(bucket, "late", onlyNew, default);
            await client.PutObjectAsync(bucket, "late", "5"u8.ToArray());
            var buffer = new SegmentBuffer();
            buffer.Append(new byte[] { 6 });
            await client.SendChunkAsync(session, buffer, 0, final: true, default);
        });

        Note("ifGenerationMatch=0 ignored by: " + (ignored.Count == 0 ? "none" : string.Join(", ", ignored)));
    }

    [Fact]
    public async Task MissingBucketsAreTypedErrors()
    {
        var store = new GcsFileStore("test-no-such-bucket", Settings());

        var listing = await Assert.ThrowsAsync<RemoteStorageException>(async () => await store.StatAsync(P("f")));
        var writing = await Assert.ThrowsAsync<RemoteStorageException>(async () => await WriteAsync(store, "f", [1]));
        var large = await Assert.ThrowsAsync<RemoteStorageException>(async () => await WriteAsync(store, "f", Content((2 * Block) + 1)));

        Note($"{listing.ErrorCode}, {writing.ErrorCode}, {large.ErrorCode}: {listing.Message}");
        Assert.Equal(["notFound", "notFound", "notFound"], [listing.ErrorCode, writing.ErrorCode, large.ErrorCode]);
    }

    [Fact]
    public async Task SignedUrlsAreAcceptedByTheServer()
    {
        string bucket = await NewContainerAsync();
        using var key = RSA.Create(2048);
        var client = new GcsClient(Settings() with { Credentials = GoogleCredentialProviders.FromJson(GoogleTestKey.ServiceAccount(key)) });
        var plain = new GcsClient(Settings());
        await plain.PutObjectAsync(bucket, "signed+é.txt", "content"u8.ToArray());

        Uri url = await client.SignUrlAsync(HttpMethod.Get, bucket, "signed+é.txt", TimeSpan.FromMinutes(5));

        using var http = new HttpClient();
        using HttpResponseMessage response = await http.GetAsync(url);
        Note($"{(int)response.StatusCode} from a server that does not check signatures");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("content", await response.Content.ReadAsStringAsync());
    }
}

internal static class GoogleTestKey
{
    public static string ServiceAccount(RSA key, string tokenUri = "https://oauth2.googleapis.com/token")
    {
        string pem = key.ExportPkcs8PrivateKeyPem().Replace("\n", "\\n", StringComparison.Ordinal);
        return $$"""
            {"type":"service_account","client_email":"test@test-project.iam.gserviceaccount.com","private_key_id":"test-key-id",
             "private_key":"{{pem}}","token_uri":"{{tokenUri}}"}
            """;
    }
}
