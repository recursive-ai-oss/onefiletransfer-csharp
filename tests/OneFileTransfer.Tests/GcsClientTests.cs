using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

public class GcsSigningTests
{
    // RS256, which signs the service account's JWT and V4 signed URLs, against the published vector.
    [Fact]
    public void TheSignerMatchesTheRfc7515Example()
    {
        static byte[] Bytes(string value) => System.Buffers.Text.Base64Url.DecodeFromChars(value);
        using var key = RSA.Create(new RSAParameters
        {
            Modulus = Bytes(Rfc7515A2.N),
            Exponent = Bytes(Rfc7515A2.E),
            D = Bytes(Rfc7515A2.D),
            P = Bytes(Rfc7515A2.P),
            Q = Bytes(Rfc7515A2.Q),
            DP = Bytes(Rfc7515A2.DP),
            DQ = Bytes(Rfc7515A2.DQ),
            InverseQ = Bytes(Rfc7515A2.QI),
        });
        var signer = new GoogleSigner("test", key.ExportPkcs8PrivateKeyPem(), null);

        byte[] signature = signer.Sign(Encoding.ASCII.GetBytes(Rfc7515A2.SigningInput));

        Assert.Equal(Rfc7515A2.Signature, System.Buffers.Text.Base64Url.EncodeToString(signature));
    }

    // The example canonical request of the Cloud Storage documentation, "Canonical requests". The documentation publishes no key,
    // so no published signature exists to compare with.
    [Fact]
    public void TheCanonicalRequestMatchesTheDocumentedExample()
    {
        var canonical = new CanonicalRequest(
            "GET",
            "/example-bucket/tabby.jpeg",
            [],
            [
                new("host", "storage.googleapis.com"),
                new("x-amz-date", "20190301T190859Z"),
                new("x-amz-content-sha256", CanonicalRequest.EmptyPayloadHash),
            ],
            CanonicalRequest.EmptyPayloadHash);

        Assert.Equal(
            "GET\n/example-bucket/tabby.jpeg\n\nhost:storage.googleapis.com\n"
            + $"x-amz-content-sha256:{CanonicalRequest.EmptyPayloadHash}\nx-amz-date:20190301T190859Z\n\n"
            + $"host;x-amz-content-sha256;x-amz-date\n{CanonicalRequest.EmptyPayloadHash}",
            canonical.ToString());
    }

    // The layout of the documented string-to-sign example, "Signatures".
    [Fact]
    public void TheStringToSignHasTheDocumentedLayout()
    {
        var canonical = new CanonicalRequest("GET", "/b/o", [], [new("host", "h")], CanonicalRequest.UnsignedPayload);

        string text = GcsClient.StringToSign("20191201T190859Z", "20191201/us-central1/storage/goog4_request", canonical);

        Assert.Equal(
            "GOOG4-RSA-SHA256\n20191201T190859Z\n20191201/us-central1/storage/goog4_request\n"
            + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical.ToString()))),
            text);
    }

    [Fact]
    public async Task ASignedUrlVerifiesWithThePublicKey()
    {
        using var key = RSA.Create(2048);
        var time = new ManualTime();
        var client = new GcsClient(new GcsClientSettings
        {
            Credentials = GoogleCredentialProviders.FromJson(GoogleTestKey.ServiceAccount(key)),
            TimeProvider = time,
        });

        Uri url = await client.SignUrlAsync(HttpMethod.Put, "bucket", "dir/a +é", TimeSpan.FromMinutes(15));

        string[] parts = url.Query[1..].Split("&X-Goog-Signature=");
        Assert.Equal("https://storage.googleapis.com/bucket/dir/a%20%2B%C3%A9", url.AbsoluteUri.Split('?')[0]);
        Assert.Equal(
            "X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=test%40test-project.iam.gserviceaccount.com%2F20300101%2Fauto%2Fstorage%2Fgoog4_request"
            + "&X-Goog-Date=20300101T000000Z&X-Goog-Expires=900&X-Goog-SignedHeaders=host",
            parts[0]);
        string canonical = $"PUT\n/bucket/dir/a%20%2B%C3%A9\n{parts[0]}\nhost:storage.googleapis.com\n\nhost\nUNSIGNED-PAYLOAD";
        string stringToSign = "GOOG4-RSA-SHA256\n20300101T000000Z\n20300101/auto/storage/goog4_request\n"
            + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
        Assert.True(key.VerifyData(Encoding.UTF8.GetBytes(stringToSign), Convert.FromHexString(parts[1]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () => await client.SignUrlAsync(HttpMethod.Get, "bucket", "o", TimeSpan.FromDays(8)));
        var unsigned = new GcsClient(new GcsClientSettings { Credentials = GoogleCredentialProviders.Anonymous() });
        await Assert.ThrowsAsync<OperationNotSupportedException>(async () => await unsigned.SignUrlAsync(HttpMethod.Get, "bucket", "o", TimeSpan.FromMinutes(1)));
    }
}

public class GcsClientFailureTests
{
    private static GcsClientSettings Settings(FakeHandler handler, IGoogleCredentialProvider? credentials = null) => new()
    {
        Credentials = credentials ?? GoogleCredentialProviders.Static(new GoogleAccessToken("test-token-secret")),
        Retry = new CloudRetrySettings { BaseDelay = TimeSpan.Zero, MaxDelay = TimeSpan.Zero },
        HttpHandler = handler,
    };

    private static HttpResponseMessage Error(HttpStatusCode status, string reason) => FakeHandler.Reply(
        status, $$$"""{"error":{"code":{{{(int)status}}},"message":"secret-echo","errors":[{"reason":"{{{reason}}}","message":"secret-echo"}]}}""");

    private static string Resource(long size, string name = "o") => $$"""{"name":"{{name}}","size":"{{size}}","generation":"7"}""";

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "authError")]
    [InlineData(HttpStatusCode.Forbidden, "forbidden")]
    [InlineData(HttpStatusCode.Forbidden, "accountDisabled")]
    [InlineData(HttpStatusCode.NotFound, "notFound")]
    [InlineData(HttpStatusCode.Found, "Redirect")]
    public async Task ServiceFailuresCarryTheReasonAndNothingElse(HttpStatusCode status, string reason)
    {
        var handler = new FakeHandler((_, _) => Error(status, reason));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await new GcsClient(Settings(handler)).ListObjectsAsync("bucket"));

        Assert.Equal(reason, error.ErrorCode);
        Assert.Single(handler.Requests);
        Assert.Equal("Bearer test-token-secret", handler.Requests[0].Headers["Authorization"]);
        Assert.DoesNotContain("secret-echo", error.ToString());
        Assert.DoesNotContain("test-token-secret", error.ToString());
    }

    [Fact]
    public async Task APagedListingFollowsTheDocumentedShape()
    {
        var handler = new FakeHandler((request, _) => FakeHandler.Reply(HttpStatusCode.OK, request.RequestUri!.Query.Contains("pageToken=t%2B1", StringComparison.Ordinal)
            ? $$"""{"items":[{{Resource(1, "p/c")}}]}"""
            : $$"""{"prefixes":["p/a/"],"items":[{{Resource(2, "p/b")}}],"nextPageToken":"t+1"}"""));
        var client = new GcsClient(Settings(handler));

        ObjectPage first = await client.ListObjectsAsync("bucket", "p/", "/", maxResults: 2);
        ObjectPage second = await client.ListObjectsAsync("bucket", "p/", "/", first.ContinuationToken, 2);

        Assert.Equal(["p/a/", "p/b"], first.Items.Select(i => i.Key));
        Assert.Equal("7", first.Items[1].ETag);
        Assert.Equal(["p/c"], second.Items.Select(i => i.Key));
        Assert.Null(second.ContinuationToken);
    }

    // The resumable protocol as documented: part of a chunk can be kept, and after a failure a status request tells how much.
    [Fact]
    public async Task AChunkIsResentFromWhereTheServiceSaysItStopped()
    {
        const int Unit = 256 * 1024;
        List<string> ranges = [];
        var handler = new FakeHandler((request, n) =>
        {
            ranges.Add(request.Content!.Headers.GetValues("Content-Range").Single());
            return n switch
            {
                1 => FakeHandler.Reply((HttpStatusCode)308, "", ("Range", $"bytes=0-{Unit - 1}")),
                2 => Error(HttpStatusCode.ServiceUnavailable, "backendError"),
                3 => FakeHandler.Reply((HttpStatusCode)308, "", ("Range", $"bytes=0-{(2 * Unit) - 1}")),
                _ => FakeHandler.Reply(HttpStatusCode.OK, Resource((3 * Unit) + 1)),
            };
        });
        var buffer = new SegmentBuffer();
        buffer.Append(new byte[(3 * Unit) + 1]);

        GcsObjectInfo? done = await new GcsClient(Settings(handler))
            .SendChunkAsync(new Uri("https://storage.googleapis.com/upload?upload_id=s"), buffer, 0, final: true, default);

        Assert.Equal((3 * Unit) + 1, done!.Length);
        Assert.Equal(
            [
                $"bytes 0-{3 * Unit}/{(3 * Unit) + 1}",
                $"bytes {Unit}-{3 * Unit}/{(3 * Unit) + 1}",
                $"bytes */{(3 * Unit) + 1}",
                $"bytes {2 * Unit}-{3 * Unit}/{(3 * Unit) + 1}",
            ],
            ranges);
        Assert.All(handler.Requests, r => Assert.False(r.Headers.ContainsKey("Authorization")));
    }

    [Theory]
    [InlineData("https://elsewhere.example/upload?id=1")]
    [InlineData("http://storage.googleapis.com/upload?id=1")]
    [InlineData("/upload?id=1")]
    public async Task AnUploadSessionElsewhereIsRefused(string location)
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, "", ("Location", location)));

        await Assert.ThrowsAsync<RemoteStorageException>(async () =>
            await new GcsClient(Settings(handler)).StartResumableAsync("bucket", "o", new GcsPutOptions(), default));

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task ASuspendedUploadIsGivenUpWhenItsSessionHasExpired()
    {
        var time = new ManualTime();
        var handler = new FakeHandler((request, _) => request.Method switch
        {
            { Method: "GET" } => request.RequestUri!.AbsolutePath.EndsWith("/o", StringComparison.Ordinal)
                ? FakeHandler.Reply(HttpStatusCode.OK, "{}")
                : Error(HttpStatusCode.NotFound, "notFound"),
            { Method: "POST" } => FakeHandler.Reply(HttpStatusCode.OK, "", ("Location", "https://storage.googleapis.com/upload?upload_id=s")),
            _ => FakeHandler.Reply((HttpStatusCode)308, "", ("Range", "bytes=0-262143")),
        });
        var store = new GcsFileStore("bucket", Settings(handler) with { ChunkSize = 256 * 1024, TimeProvider = time });
        var upload = (IResumableUpload)await store.BeginWriteAsync(P("f"), new FileWriteOptions());
        await upload.WriteAsync(new byte[256 * 1024]);
        await upload.SuspendAsync("o");
        Assert.Equal(256 * 1024, await store.GetSuspendedLengthAsync(P("f"), "o"));

        time.Now += TimeSpan.FromDays(7);

        Assert.Null(await store.ResumeWriteAsync(P("f"), "o"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{\"items\":[{\"name\":\"a\"}]}")]
    [InlineData("<html>")]
    public async Task MalformedRepliesAreTypedErrors(string body)
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, body));

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await new GcsClient(Settings(handler)).ListObjectsAsync("bucket"));
    }

    [Fact]
    public async Task UnsafeAddressesAndNamesAreRefusedBeforeSending()
    {
        var handler = new FakeHandler((_, _) => throw new InvalidOperationException("nothing should be sent"));
        var client = new GcsClient(Settings(handler));

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await client.GetObjectAsync("bucket", "a/../b"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.GetObjectAsync("bucket/other", "b"));
        Assert.Throws<ArgumentException>(() => new GcsClient(Settings(handler) with { Endpoint = new Uri("http://storage.example.com") }));
        var across = new GcsClient(Settings(handler) with { Endpoint = new Uri("http://storage.example.com"), AllowInsecureHttp = true });
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await across.GetMetadataAsync("bucket", "o"));
        Assert.Empty(handler.Requests);
    }
}

public class CloudStorageTemplateTests
{
    [Theory]
    [InlineData("alice", true)]
    [InlineData("Alice", false)]
    [InlineData("a_b", false)]
    public void APerUserContainerOrBucketRefusesNamesThatDoNotFit(string user, bool azure)
    {
        Storage containers = Storage.AzureBlob("files-{user}", settings: new AzureBlobClientSettings { ConnectionString = "UseDevelopmentStorage=true" });
        Storage buckets = Storage.Gcs("files-{user}", settings: new GcsClientSettings { Credentials = GoogleCredentialProviders.Anonymous() });

        if (azure)
        {
            Assert.Equal("files-" + user, ((AzureBlobFileStore)containers.Resolve(user).Store).Container);
            Assert.Same(containers.Resolve(user).Store, containers.Resolve(user).Store);
        }
        else
        {
            Assert.Throws<PermissionDeniedException>(() => containers.Resolve(user));
        }

        if (user == "Alice")
        {
            Assert.Throws<PermissionDeniedException>(() => buckets.Resolve(user));
        }
        else
        {
            Assert.Equal("files-" + user, ((GcsFileStore)buckets.Resolve(user).Store).Bucket);
        }

        Assert.Throws<PermissionDeniedException>(() => containers.Resolve(".."));
        Assert.Throws<PermissionDeniedException>(() => buckets.Resolve("a/b"));
    }
}
