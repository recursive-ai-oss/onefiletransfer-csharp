using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using static OneFileTransfer.Tests.Rig;

namespace OneFileTransfer.Tests;

// The strings to sign of the Azure Storage documentation, "Authorize with Shared Key" and "Create a service SAS". The
// documentation publishes no key with them, so no signature can be checked against it; the Azurite tests stand in for that.
public class AzureSignatureTests
{
    private static KeyValuePair<string, string> Pair(string name, string value) => new(name, value);

    private static readonly (string, string)[] DocumentedHeaders =
        [("x-ms-version", "2015-02-21"), ("x-ms-date", "Fri, 26 Jun 2015 23:39:12 GMT")];

    [Fact]
    public void GetContainerMetadataMatchesTheDocumentedStringToSign() =>
        Assert.Equal(
            "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\nx-ms-version:2015-02-21\n/myaccount/mycontainer\ncomp:metadata\nrestype:container\ntimeout:20",
            AzureSignature.StringToSign(
                "GET", "myaccount", "/mycontainer",
                [Pair("restype", "container"), Pair("comp", "metadata"), Pair("timeout", "20")],
                DocumentedHeaders));

    [Fact]
    public void AZeroContentLengthIsAnEmptyLine() =>
        Assert.Equal(
            "PUT\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\nx-ms-version:2015-02-21\n/myaccount/mycontainer\nrestype:container\ntimeout:30",
            AzureSignature.StringToSign(
                "PUT", "myaccount", "/mycontainer",
                [Pair("restype", "container"), Pair("timeout", "30")],
                [.. DocumentedHeaders, ("Content-Length", "0")]));

    [Fact]
    public void RepeatedQueryValuesAreSortedAndJoinedAsDocumented() =>
        Assert.EndsWith(
            "\n/myaccount/mycontainer\ncomp:list\ninclude:metadata,snapshots,uncommittedblobs\nrestype:container",
            AzureSignature.StringToSign(
                "GET", "myaccount", "/mycontainer",
                [Pair("restype", "container"), Pair("comp", "list"), Pair("include", "snapshots"), Pair("include", "metadata"), Pair("include", "uncommittedblobs")],
                []));

    [Fact]
    public void StandardHeadersHaveTheirOwnLines() =>
        Assert.StartsWith(
            "PUT\n\n\n5\nmd5\ntext/plain\n\n\n\n*\n\n\n",
            AzureSignature.StringToSign(
                "PUT", "a", "/c/b", [],
                [("If-None-Match", "*"), ("Content-Type", "text/plain"), ("Content-Length", "5"), ("Content-MD5", "md5")]));

    [Fact]
    public void ASasStringToSignHasTheSixteenDocumentedFields() =>
        Assert.Equal(
            "r\n\n2030-01-01T00:00:00Z\n/blob/myaccount/music/intro.mp3\n\n\nhttps\n2021-12-02\nb\n\n\n\n\n\n\n",
            AzureSignature.SasStringToSign("r", "", "2030-01-01T00:00:00Z", "/blob/myaccount/music/intro.mp3", "https", "2021-12-02", "b"));

    // Computed with openssl: printf <message> | openssl dgst -sha256 -mac HMAC -macopt hexkey:000102...1f -binary | base64
    [Fact]
    public void TheSignatureIsHmacSha256OfTheUtf8Text() =>
        Assert.Equal("Zv2Z1kkDZNJPbH//+XtZsMO1er4Orhgl/HwEID4iZhM=", AzureSignature.Sign([.. Enumerable.Range(0, 32).Select(i => (byte)i)], "GET\nünïcode"));
}

public class AzureBlobClientFailureTests
{
    private const string Account = "testaccount";
    private static readonly string Key = Convert.ToBase64String("test-key-not-a-real-one"u8);
    private const string Sas = "sv=2021-12-02&sig=test-signature-secret";

    private static AzureBlobClientSettings Settings(FakeHandler handler, AzureCredential? credential = null) => new()
    {
        AccountName = Account,
        Credentials = AzureCredentialProviders.Static(credential ?? AzureCredential.SharedKey(Account, Key)),
        Retry = new CloudRetrySettings { BaseDelay = TimeSpan.Zero, MaxDelay = TimeSpan.Zero },
        HttpHandler = handler,
        EnvironmentVariables = _ => null,
    };

    private static HttpResponseMessage Error(HttpStatusCode status, string code) => FakeHandler.Reply(
        status, $"<?xml version=\"1.0\"?><Error><Code>{code}</Code><Message>secret-echo</Message></Error>", ("x-ms-error-code", code));

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "AuthenticationFailed")]
    [InlineData(HttpStatusCode.Forbidden, "AuthorizationPermissionMismatch")]
    [InlineData(HttpStatusCode.Unauthorized, "InvalidAuthenticationInfo")]
    [InlineData(HttpStatusCode.NotFound, "ContainerNotFound")]
    [InlineData(HttpStatusCode.Found, "Redirect")]
    public async Task ServiceFailuresCarryTheCodeAndNothingElse(HttpStatusCode status, string code)
    {
        foreach (AzureCredential credential in (AzureCredential[])[AzureCredential.SharedKey(Account, Key), AzureCredential.Sas(Sas), AzureCredential.Token("test-bearer-secret")])
        {
            var handler = new FakeHandler((_, _) => Error(status, code));

            var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await new AzureBlobClient(Settings(handler, credential)).GetBlobAsync("container", "blob"));

            Assert.Equal(code, error.ErrorCode);
            Assert.Single(handler.Requests);
            Assert.StartsWith("https://testaccount.blob.core.windows.net/container/blob", handler.Requests[0].Uri.AbsoluteUri);
            string text = error + credential.ToString();
            foreach (string secret in (string[])["secret-echo", Key, "test-signature-secret", "test-bearer-secret"])
            {
                Assert.DoesNotContain(secret, text);
            }
        }
    }

    [Fact]
    public async Task EachKindOfCredentialIsSentItsOwnWay()
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.NotFound));
        await new AzureBlobClient(Settings(handler)).GetPropertiesAsync("container", "a b");
        await new AzureBlobClient(Settings(handler, AzureCredential.Sas("?" + Sas))).GetPropertiesAsync("container", "a b");
        await new AzureBlobClient(Settings(handler, AzureCredential.Token("test-token"))).GetPropertiesAsync("container", "a b");

        Assert.StartsWith("SharedKey testaccount:", handler.Requests[0].Headers["Authorization"]);
        Assert.False(handler.Requests[1].Headers.ContainsKey("Authorization"));
        Assert.Equal("?" + Sas, handler.Requests[1].Uri.Query);
        Assert.Equal("Bearer test-token", handler.Requests[2].Headers["Authorization"]);
        Assert.All(handler.Requests, r => Assert.Equal("/container/a%20b", r.Uri.AbsolutePath));
    }

    [Fact]
    public async Task UnsafeAddressesNamesAndHeadersAreRefusedBeforeSending()
    {
        var handler = new FakeHandler((_, _) => throw new InvalidOperationException("nothing should be sent"));
        var client = new AzureBlobClient(Settings(handler));

        await Assert.ThrowsAsync<PermissionDeniedException>(async () => await client.GetBlobAsync("container", "a/../b"));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.GetBlobAsync("container/other", "b"));
        await Assert.ThrowsAsync<OperationNotSupportedException>(async () => await client.PutBlobAsync(
            "container", "k", default, new AzureBlobPutOptions { Metadata = new Dictionary<string, string> { ["a"] = "b\r\nx-ms-x: y" } }));
        Assert.Throws<ArgumentException>(() => new AzureBlobClient(Settings(handler) with { Endpoint = new Uri("http://storage.example.com") }));
        var across = new AzureBlobClient(Settings(handler, AzureCredential.Token("test-token")) with { Endpoint = new Uri("http://storage.example.com"), AllowInsecureHttp = true });
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await across.GetPropertiesAsync("container", "b"));
        Assert.Throws<ArgumentException>(() => AzureCredential.Sas("sig=a b"));
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void ConnectionStringsAreReadAndTheirErrorsSayNothingOfThem()
    {
        Func<string, string?> none = _ => null;
        AzureBlobClient Client(string connection) => new(new AzureBlobClientSettings { ConnectionString = connection, EnvironmentVariables = none });

        Assert.Equal("https://acc.blob.core.windows.net/", Client($"AccountName=acc;AccountKey={Key}").Endpoint.AbsoluteUri);
        Assert.Equal(
            "https://acc.blob.core.chinacloudapi.cn/",
            Client($"DefaultEndpointsProtocol=https;AccountName=acc;AccountKey={Key};EndpointSuffix=core.chinacloudapi.cn").Endpoint.AbsoluteUri);
        Assert.Equal("http://127.0.0.1:10000/devstoreaccount1", Client("UseDevelopmentStorage=true").Endpoint.AbsoluteUri);
        Assert.Equal("https://x.example/", Client("BlobEndpoint=https://x.example;SharedAccessSignature=sv=1&sig=abc").Endpoint.AbsoluteUri);
        foreach (string bad in (string[])["AccountName=acc", $"AccountKey={Key}", $"AccountName=acc;AccountKey=not-base64-{Key}", $"junk;AccountKey={Key}", $"AccountName=a b;AccountKey={Key}"])
        {
            var error = Assert.Throws<ArgumentException>(() => Client(bad));
            Assert.DoesNotContain(Key, error.ToString());
        }

        Assert.DoesNotContain(Key, new AzureBlobClientSettings { ConnectionString = "AccountKey=" + Key }.ToString());

        // Settings that name an account leave the environment alone.
        Dictionary<string, string> variables = new() { ["AZURE_STORAGE_CONNECTION_STRING"] = $"AccountName=other;AccountKey={Key}" };
        var named = new AzureBlobClient(new AzureBlobClientSettings { AccountName = "acc", EnvironmentVariables = variables.GetValueOrDefault });
        Assert.Equal("https://acc.blob.core.windows.net/", named.Endpoint.AbsoluteUri);
        Assert.Throws<ArgumentException>(() => new AzureBlobClient(new AzureBlobClientSettings { EnvironmentVariables = none }));
    }

    [Fact]
    public async Task ABlockListWhoseFirstReplyWasLostSucceedsIfTheBlocksAreItsOwn()
    {
        var handler = new FakeHandler((request, n) => n switch
        {
            1 => throw new HttpRequestException("connection reset"),
            _ when request.Method == HttpMethod.Put => Error(HttpStatusCode.Conflict, "BlobAlreadyExists"),
            _ when request.Method == HttpMethod.Get => FakeHandler.Reply(HttpStatusCode.OK, "<BlockList><CommittedBlocks><Block><Name>YWJj</Name><Size>1</Size></Block></CommittedBlocks></BlockList>"),
            _ => FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", "\"e1\"")),
        });
        var options = new AzureBlobPutOptions { IfNoneExists = true };

        Assert.Equal("e1", await new AzureBlobClient(Settings(handler)).PutBlockListAsync("container", "b", ["YWJj"], options));

        var taken = new FakeHandler((_, _) => Error(HttpStatusCode.Conflict, "BlobAlreadyExists"));
        await Assert.ThrowsAsync<PathConflictException>(async () => await new AzureBlobClient(Settings(taken)).PutBlockListAsync("container", "b", ["YWJj"], options));
    }

    [Fact]
    public async Task BusyRepliesAreRetriedAndThenReported()
    {
        var never = new FakeHandler((_, _) => Error(HttpStatusCode.ServiceUnavailable, "ServerBusy"));

        var error = await Assert.ThrowsAsync<RemoteStorageException>(async () => await new AzureBlobClient(Settings(never)).DeleteBlobAsync("container", "b"));

        Assert.Equal("ServerBusy", error.ErrorCode);
        Assert.Equal(4, never.Requests.Count);
    }

    [Theory]
    [InlineData("<EnumerationResults><Blobs><Blob><Name>a</Name></Blob></Blobs></EnumerationResults>")]
    [InlineData("<EnumerationResults/>")]
    [InlineData("<!DOCTYPE r [<!ENTITY a \"b\">]><r>&a;</r>")]
    [InlineData("<EnumerationResults>")]
    [InlineData("not xml")]
    public async Task MalformedListingsAreTypedErrors(string body)
    {
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, body));

        await Assert.ThrowsAsync<RemoteStorageException>(async () => await new AzureBlobClient(Settings(handler)).ListBlobsAsync("container"));
    }

    [Fact]
    public async Task ListingsOrderPrefixesAmongBlobsAndDecodeMarkedNames()
    {
        const string body = "<EnumerationResults><Blobs><Blob><Name>b</Name><Properties><Content-Length>3</Content-Length><Etag>\"x\"</Etag></Properties></Blob>"
            + "<Blob><Name Encoded=\"true\">c%EF%BF%BE</Name><Properties><Content-Length>0</Content-Length></Properties></Blob>"
            + "<BlobPrefix><Name>a/</Name></BlobPrefix></Blobs><NextMarker>next</NextMarker></EnumerationResults>";
        var handler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, body));

        ObjectPage page = await new AzureBlobClient(Settings(handler)).ListBlobsAsync("container", delimiter: "/");

        Assert.Equal(["a/", "b", "c\uFFFE"], page.Items.Select(i => i.Key));
        Assert.Equal("next", page.ContinuationToken);
    }
}
