using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

// Behaviour the services document and their emulators do not enforce.
public sealed class CloudApiContractTests
{
    private static readonly CloudRetrySettings NoWait = new() { BaseDelay = TimeSpan.Zero, MaxDelay = TimeSpan.Zero };

    private static S3Client S3(HttpMessageHandler handler) => new(new S3ClientSettings
    {
        Endpoint = new Uri("http://127.0.0.1:1"),
        Region = "us-east-1",
        Credentials = AwsCredentialProviders.Static("test-key", "test-secret"),
        Retry = NoWait,
        HttpHandler = handler,
    });

    private static HttpResponseMessage Ok(string body = "") => FakeHandler.Reply(HttpStatusCode.OK, body, ("ETag", "\"etag\""));

    private static HttpResponseMessage Conflict() => FakeHandler.Error(HttpStatusCode.Conflict, "ConditionalRequestConflict");

    [Fact]
    public async Task APutOvertakenByADeleteIsSentAgain()
    {
        var handler = new FakeHandler((_, n) => n == 1 ? Conflict() : Ok());

        await S3(handler).PutObjectAsync("bucket", "key", "x"u8.ToArray(), new S3PutOptions { IfNoneExists = true });

        Assert.Equal(2, handler.Requests.Count);
    }

    [Fact]
    public async Task ACopyOvertakenByADeleteIsSentAgain()
    {
        var handler = new FakeHandler((request, n) => request.Method == HttpMethod.Head ? Ok("x")
            : n == 2 ? Conflict()
            : Ok("<CopyObjectResult><ETag>\"etag\"</ETag></CopyObjectResult>"));

        await S3(handler).CopyObjectAsync("bucket", "from", "bucket", "to", ifNoneExists: true);

        Assert.Equal(["HEAD", "PUT", "PUT"], handler.Requests.Select(r => r.Method));
    }

    [Fact]
    public async Task AnOvertakenCompletionIsNotSentAgain()
    {
        var handler = new FakeHandler((_, _) => Conflict());

        await Assert.ThrowsAsync<PathConflictException>(async () =>
            await S3(handler).CompleteMultipartUploadAsync("bucket", "key", "id", [new UploadPart(1, 1, "etag")], ifNoneExists: true));

        Assert.Single(handler.Requests);
    }

    [Fact]
    public async Task UploadsCarryTheChecksumThatObjectLockAsksFor()
    {
        List<string?> sent = [];
        var handler = new ContentHandler(request =>
        {
            sent.Add(request.Content!.Headers.ContentMD5 is { } md5 ? Convert.ToBase64String(md5) : null);
            return Ok();
        });
        byte[] content = "content"u8.ToArray();

        await S3(handler).PutObjectAsync("bucket", "key", content);
        await S3(handler).UploadPartAsync("bucket", "key", "id", 1, content);

#pragma warning disable CA5351 // The checksum the service documents.
        string expected = Convert.ToBase64String(MD5.HashData(content));
#pragma warning restore CA5351
        Assert.Equal([expected, expected], sent);
    }

    [Fact]
    public async Task WhiteSpaceBeforeTheDocumentOfASlowCompletionIsAllowed()
    {
        var handler = new FakeHandler((_, _) => Ok("\n \n<?xml version=\"1.0\"?><CompleteMultipartUploadResult><ETag>\"done\"</ETag></CompleteMultipartUploadResult>"));

        string? etag = await S3(handler).CompleteMultipartUploadAsync("bucket", "key", "id", [new UploadPart(1, 1, "etag")]);

        Assert.Equal("done", etag);
    }

    [Fact]
    public async Task AnUnreachableIdentityProviderIsAskedAgain()
    {
        string token = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(token, "web-token");
            var variables = new Dictionary<string, string> { ["AWS_WEB_IDENTITY_TOKEN_FILE"] = token, ["AWS_ROLE_ARN"] = "arn:aws:iam::123456789012:role/test" };
            var handler = new FakeHandler((_, n) => n == 1
                ? FakeHandler.Reply(HttpStatusCode.BadRequest, "<ErrorResponse><Error><Code>IDPCommunicationError</Code></Error></ErrorResponse>")
                : Ok("<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>web</AccessKeyId>"
                    + "<SecretAccessKey>test-secret</SecretAccessKey><SessionToken>test-token</SessionToken><Expiration>2030-01-01T01:00:00Z</Expiration>"
                    + "</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"));
            IAwsCredentialProvider chain = AwsCredentialProviders.Default(new AwsCredentialChainSettings
            {
                EnvironmentVariables = name => variables.GetValueOrDefault(name),
                HomeDirectory = Path.Combine(Path.GetTempPath(), "no-such-home"),
                HttpHandler = handler,
            });

            Assert.Equal("web", (await chain.GetCredentialsAsync()).AccessKeyId);
        }
        finally
        {
            File.Delete(token);
        }
    }

    [Theory]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.Gone)]
    public async Task AnInstanceMetadataServiceBeingUpdatedIsAskedAgain(HttpStatusCode status)
    {
        var handler = new FakeHandler((_, n) => n == 1
            ? FakeHandler.Reply(status)
            : FakeHandler.Reply(HttpStatusCode.OK, """{"access_token":"test-token","expires_in":"3600"}"""));
        IAzureCredentialProvider chain = AzureCredentialProviders.Default(new AzureCredentialChainSettings { EnvironmentVariables = _ => null, HttpHandler = handler });

        await chain.GetCredentialAsync();

        Assert.Equal(2, handler.Requests.Count);
    }

    private sealed class ContentHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
