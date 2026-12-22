using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

/// <summary>Answers requests from a function and remembers what was sent.</summary>
internal sealed class FakeHandler(Func<HttpRequestMessage, int, HttpResponseMessage> respond) : HttpMessageHandler
{
    private readonly Lock _lock = new();

    public List<Seen> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        string body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken);
        Dictionary<string, string> headers = request.Headers.NonValidated.ToDictionary(h => h.Key, h => h.Value.ToString(), StringComparer.OrdinalIgnoreCase);
        int number;
        lock (_lock)
        {
            Requests.Add(new Seen(request.Method.Method, request.RequestUri!, headers, body));
            number = Requests.Count;
        }

        return respond(request, number);
    }

    public static HttpResponseMessage Reply(HttpStatusCode status, string body = "", params (string Name, string Value)[] headers)
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent(body) };
        foreach ((string name, string value) in headers)
        {
            response.Headers.TryAddWithoutValidation(name, value);
        }

        return response;
    }

    public static HttpResponseMessage Error(HttpStatusCode status, string code) =>
        Reply(status, $"<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>secret-echo</Message><StringToSign>secret-echo</StringToSign></Error>");

    internal sealed record Seen(string Method, Uri Uri, Dictionary<string, string> Headers, string Body);
}

public class SignatureV4Tests
{
    // The example credentials and requests of the Amazon S3 documentation, "Signature Calculations for the Authorization
    // Header" and "Using Query Parameters".
    private const string AccessKey = "AKIAIOSFODNN7EXAMPLE";
    private const string SecretKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    private const string Host = "examplebucket.s3.amazonaws.com";

    private static readonly CredentialScope Scope = new(new DateTimeOffset(2013, 5, 24, 0, 0, 0, TimeSpan.Zero), "us-east-1");

    private static KeyValuePair<string, string> Pair(string name, string value) => new(name, value);

    private static string Sign(string method, string path, KeyValuePair<string, string>[] query, string payloadHash, params KeyValuePair<string, string>[] extra) =>
        AwsSignatureV4.Signature(SecretKey, Scope, new CanonicalRequest(
            method,
            path,
            query,
            [Pair("Host", Host), Pair("x-amz-date", "20130524T000000Z"), Pair("x-amz-content-sha256", payloadHash), .. extra],
            payloadHash));

    [Fact]
    public void GetObjectWithRangeMatchesThePublishedSignature() =>
        Assert.Equal(
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            Sign("GET", "/test.txt", [], CanonicalRequest.EmptyPayloadHash, Pair("Range", "bytes=0-9")));

    [Fact]
    public void PutObjectMatchesThePublishedSignature() =>
        Assert.Equal(
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
            Sign(
                "PUT",
                "/test$file.text",
                [],
                "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
                Pair("Date", "Fri, 24 May 2013 00:00:00 GMT"),
                Pair("x-amz-storage-class", "REDUCED_REDUNDANCY")));

    [Fact]
    public void GetBucketLifecycleMatchesThePublishedSignature() =>
        Assert.Equal(
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            Sign("GET", "/", [Pair("lifecycle", "")], CanonicalRequest.EmptyPayloadHash));

    [Fact]
    public void ListObjectsMatchesThePublishedSignature() =>
        Assert.Equal(
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            Sign("GET", "/", [Pair("prefix", "J"), Pair("max-keys", "2")], CanonicalRequest.EmptyPayloadHash));

    [Fact]
    public async Task TheClientSendsThePublishedAuthorizationHeader()
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.PartialContent, "0123456789"));
        S3Client client = Client(handler);

        await using Stream body = await client.GetObjectAsync("examplebucket", "test.txt", new ByteRange(0, 10));

        Assert.Equal(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,"
            + "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
            handler.Requests[0].Headers["Authorization"]);
        Assert.Equal("https://examplebucket.s3.amazonaws.com/test.txt", handler.Requests[0].Uri.AbsoluteUri);
    }

    [Fact]
    public async Task ThePresignedUrlMatchesThePublishedExample()
    {
        S3Client client = Client(new FakeHandler((_, _) => throw new InvalidOperationException()));

        Uri url = await client.PresignAsync(HttpMethod.Get, "examplebucket", "test.txt", TimeSpan.FromDays(1));

        Assert.Equal(
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
            url.AbsoluteUri);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(async () =>
            await client.PresignAsync(HttpMethod.Get, "examplebucket", "test.txt", TimeSpan.FromDays(8)));
    }

    [Fact]
    public void EncodingFollowsTheDocumentedRules()
    {
        Assert.Equal("a%20b%2Bc%2Fd~e-f.g_h%C3%A9%24", AwsSignatureV4.UriEncode("a b+c/d~e-f.g_hé$"));
        Assert.Equal("a/b%3F%23%25", AwsSignatureV4.UriEncode("a/b?#%", encodeSlash: false));
        Assert.Equal("a=1&a=2&b=", AwsSignatureV4.CanonicalQuery([Pair("b", ""), Pair("a", "2"), Pair("a", "1")]));
    }

    private static S3Client Client(FakeHandler handler) => new(new S3ClientSettings
    {
        Endpoint = new Uri("https://s3.amazonaws.com"),
        Region = "us-east-1",
        Addressing = S3AddressingStyle.VirtualHost,
        Credentials = AwsCredentialProviders.Static(AccessKey, SecretKey),
        TimeProvider = new ManualTime { Now = new DateTimeOffset(2013, 5, 24, 0, 0, 0, TimeSpan.Zero) },
        HttpHandler = handler,
    });
}

public class S3ClientFailureTests
{
    private const string Secret = "test-secret-key-not-a-real-one";

    private static S3Client Client(FakeHandler handler, IAwsCredentialProvider? credentials = null) => new(new S3ClientSettings
    {
        Endpoint = new Uri("http://127.0.0.1:9"),
        Region = "us-east-1",
        Credentials = credentials ?? AwsCredentialProviders.Static("test-access-key", Secret, "test-session-token"),
        Retry = new CloudRetrySettings { BaseDelay = TimeSpan.Zero, MaxDelay = TimeSpan.Zero },
        HttpHandler = handler,
    });

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "ExpiredToken")]
    [InlineData(HttpStatusCode.Forbidden, "InvalidAccessKeyId")]
    [InlineData(HttpStatusCode.Forbidden, "SignatureDoesNotMatch")]
    [InlineData(HttpStatusCode.BadRequest, "AuthorizationHeaderMalformed")]
    [InlineData(HttpStatusCode.NotFound, "NoSuchBucket")]
    public async Task ServiceFailuresAreRemoteStorageErrorsWithTheCodeAndNothingElse(HttpStatusCode status, string code)
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Error(status, code));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Client(handler).GetObjectAsync("bucket", "key"));

        Assert.Equal(code, error.ErrorCode);
        Assert.Null(error.ReplyCode);
        Assert.Single(handler.Requests);
        string text = error.ToString();
        Assert.DoesNotContain("secret-echo", text);
        Assert.DoesNotContain(Secret, text);
        Assert.DoesNotContain("test-session-token", text);
        Assert.DoesNotContain("test-access-key", text);
    }

    [Fact]
    public async Task ABodilessRedirectNamesTheRegion()
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.MovedPermanently, "", ("x-amz-bucket-region", "eu-west-1")));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Client(handler).HeadObjectAsync("bucket", "key"));

        Assert.Equal("PermanentRedirect", error.ErrorCode);
        Assert.Contains("eu-west-1", error.Message);
    }

    [Fact]
    public async Task ThrottlingAndServerErrorsAreRetriedAndThenReported()
    {
        var recovers = new FakeHandler((_, n) => n < 3
            ? FakeHandler.Error(HttpStatusCode.ServiceUnavailable, "SlowDown")
            : FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", "\"abc\"")));
        Assert.Equal("abc", await Client(recovers).PutObjectAsync("bucket", "key", new byte[] { 1 }));
        Assert.Equal(3, recovers.Requests.Count);

        var never = new FakeHandler((_, _) => FakeHandler.Error(HttpStatusCode.InternalServerError, "InternalError"));
        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await Client(never).DeleteObjectAsync("bucket", "key"));
        Assert.Equal("InternalError", error.ErrorCode);
        Assert.Equal(4, never.Requests.Count);
    }

    [Fact]
    public async Task StartingAMultipartUploadIsOnlyRepeatedWhenItWasNotProcessed()
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Error(HttpStatusCode.InternalServerError, "InternalError"));

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Client(handler).CreateMultipartUploadAsync("bucket", "key"));

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task AConditionalPutWhoseFirstReplyWasLostSucceedsIfTheObjectIsItsOwn()
    {
        const string md5OfX = "9dd4e461268c8034f5c8564e155c67a6";
        var handler = new FakeHandler((request, n) => n switch
        {
            1 => throw new HttpRequestException("connection reset"),
            _ when request.Method == HttpMethod.Put => FakeHandler.Error(HttpStatusCode.PreconditionFailed, "PreconditionFailed"),
            _ => FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", $"\"{md5OfX}\"")),
        });

        Assert.Equal(md5OfX, await Client(handler).PutObjectAsync("bucket", "key", "x"u8.ToArray(), new S3PutOptions { IfNoneExists = true }));

        var taken = new FakeHandler((_, _) => FakeHandler.Error(HttpStatusCode.PreconditionFailed, "PreconditionFailed"));
        await Assert.ThrowsAsync<PathConflictException>(async () =>
            await Client(taken).PutObjectAsync("bucket", "key", "x"u8.ToArray(), new S3PutOptions { IfNoneExists = true }));
    }

    [Fact]
    public async Task AnErrorInsideASuccessfulReplyIsAnError()
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Error(HttpStatusCode.OK, "InternalError"));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () =>
            await Client(handler).CompleteMultipartUploadAsync("bucket", "key", "id", [new UploadPart(1, 1, "a")]));

        Assert.Equal("InternalError", error.ErrorCode);
        Assert.Equal(4, handler.Requests.Count);
    }

    [Theory]
    [InlineData("<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a</Key></Contents></ListBucketResult>")]
    [InlineData("<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>")]
    [InlineData("<!DOCTYPE r [<!ENTITY a \"b\">]><r>&a;</r>")]
    [InlineData("<ListBucketResult>")]
    [InlineData("not xml")]
    public async Task MalformedListingsAreTypedErrors(string body)
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, body));

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Client(handler).ListObjectsAsync("bucket"));
    }

    [Fact]
    public async Task OversizedRepliesAreRefused()
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, new string('a', 9 * 1024 * 1024)));

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await Client(handler).ListObjectsAsync("bucket"));
    }

    [Fact]
    public async Task KeysThatCouldBeRewrittenAndUnsafeHeadersAreRefusedBeforeSending()
    {
        var handler = new FakeHandler((_, _) => throw new InvalidOperationException("nothing should be sent"));
        S3Client client = Client(handler);

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await client.GetObjectAsync("bucket", "a/../b"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.GetObjectAsync("bucket/other", "b"));
        await Assert.ThrowsAsync<OperationNotSupportedException>(async () => await client.PutObjectAsync(
            "bucket", "k", default, new S3PutOptions { Metadata = new Dictionary<string, string> { ["a"] = "b\r\nx-amz-acl: public-read" } }));
        Assert.Throws<ArgumentException>(() => new S3Client(new S3ClientSettings { Endpoint = new Uri("http://storage.example.com") }));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public async Task AFailedPartAbortsTheUploadAndLaterCallsFail()
    {
        var handler = new FakeHandler((request, _) =>
        {
            string query = request.RequestUri!.Query;
            if (query == "?uploads=")
            {
                return FakeHandler.Reply(HttpStatusCode.OK, "<R><UploadId>id</UploadId></R>");
            }

            if (query.Contains("partNumber=2", StringComparison.Ordinal))
            {
                return FakeHandler.Error(HttpStatusCode.Forbidden, "AccessDenied");
            }

            return request.Method == HttpMethod.Head ? FakeHandler.Reply(HttpStatusCode.NotFound)
                : request.Method == HttpMethod.Get ? FakeHandler.Reply(HttpStatusCode.OK, "<R><IsTruncated>false</IsTruncated></R>")
                : FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", "\"e\""));
        });
        var store = new S3FileStore(Client(handler), "bucket");

        await using IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse("big"), new FileWriteOptions());
        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () =>
        {
            await upload.WriteAsync(new byte[20 * 1024 * 1024]);
            await upload.CommitAsync();
        });

        Assert.Equal("AccessDenied", error.ErrorCode);
        Assert.Contains(handler.Requests, r => r.Method == "DELETE" && r.Uri.Query == "?uploadId=id");
        Assert.DoesNotContain(handler.Requests, r => r.Method == "POST" && r.Uri.Query == "?uploadId=id");
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await upload.CommitAsync());
    }

    [Fact]
    public async Task ADownloadThatBreaksOffIsAStorageError()
    {
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task server = Task.Run(async () =>
        {
            using System.Net.Sockets.TcpClient accepted = await listener.AcceptTcpClientAsync();
            System.Net.Sockets.NetworkStream stream = accepted.GetStream();
            var buffer = new byte[4096];
            _ = await stream.ReadAsync(buffer);
            await stream.WriteAsync("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345"u8.ToArray());
        });
        var client = new S3Client(new S3ClientSettings
        {
            Endpoint = new Uri($"http://127.0.0.1:{port}"),
            Credentials = AwsCredentialProviders.Static("test-access-key", Secret),
        });

        await using Stream body = await client.GetObjectAsync("bucket", "key");
        await server;

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await body.CopyToAsync(Stream.Null));
    }

    [Fact]
    public async Task ExpiredTemporaryCredentialsAreFetchedAgain()
    {
        var handler = new FakeHandler((_, n) => n == 1 ? FakeHandler.Error(HttpStatusCode.BadRequest, "ExpiredToken") : FakeHandler.Reply(HttpStatusCode.NoContent));
        var credentials = new Rotating();

        await Client(handler, credentials).DeleteObjectAsync("bucket", "key");

        Assert.Equal(1, credentials.Invalidated);
        Assert.Contains("Credential=key-1/", handler.Requests[1].Headers["Authorization"]);
    }

    private sealed class Rotating : IAwsCredentialProvider
    {
        public int Invalidated { get; private set; }

        public ValueTask<AwsCredentials> GetCredentialsAsync(CancellationToken cancellationToken = default) =>
            new(new AwsCredentials($"key-{Invalidated}", "secret", "token", DateTimeOffset.UtcNow.AddHours(1)));

        public void Invalidate() => Invalidated++;
    }
}
