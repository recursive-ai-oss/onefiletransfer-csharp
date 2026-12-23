using System.Net;
using System.Net.Http;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public sealed class S3StoredContentHeaderTests
{
    // A browser runs a stored page as the origin that served it, which under MapS3 is the hosting application's own.
    [Fact]
    public async Task AStoredPageIsNotServedToRunAsTheServersOwn()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        await rig.SendAsync("alice", "PUT", "/bkt/page.html", "<script>alert(document.cookie)</script>", ("content-type", "text/html"));

        S3Reply page = await rig.SendAsync("alice", "GET", "/bkt/page.html");

        Assert.Equal(200, page.Status);
        Assert.Equal("sandbox", page.Headers.GetValueOrDefault("Content-Security-Policy"));
        Assert.Equal("nosniff", page.Headers.GetValueOrDefault("X-Content-Type-Options"));
    }

    [Theory]
    [InlineData("GET", "/bkt/page.html", null, 200)]
    [InlineData("HEAD", "/bkt/page.html", null, 200)]
    [InlineData("GET", "/bkt/page.html", "bytes=0-3", 206)]
    [InlineData("HEAD", "/bkt/page.html", "bytes=0-3", 206)]
    [InlineData("GET", "/bkt/page.html?response-content-type=text%2Fhtml", null, 200)]
    [InlineData("GET", "/bkt/dir/", null, 200)]
    public async Task EveryKindOfReadIsSandboxed(string method, string target, string? range, int status)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        await rig.SendAsync("alice", "PUT", "/bkt/page.html", "<script>1</script>", ("content-type", "text/html"));
        await rig.SendAsync("alice", "PUT", "/bkt/dir/", "");

        S3Reply reply = await rig.SendAsync("alice", method, target, (byte[]?)null, range is null ? [] : [("range", range)]);

        Assert.Equal(status, reply.Status);
        Assert.Equal("sandbox", reply.Headers.GetValueOrDefault("Content-Security-Policy"));
        Assert.Equal("nosniff", reply.Headers.GetValueOrDefault("X-Content-Type-Options"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task APresignedReadIsSandboxedUnlessTheServerSaysOtherwise(bool sandbox)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        await rig.SendAsync("alice", "PUT", "/bkt/page.html", "<script>1</script>", ("content-type", "text/html"));
        await using S3Server server = S3Server.Start(new S3ServerSettings
        {
            Host = rig.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            SandboxObjects = sandbox,
        });
        var client = new S3Client(new S3ClientSettings
        {
            Endpoint = new Uri($"http://127.0.0.1:{server.LocalEndPoint.Port}"),
            Addressing = S3AddressingStyle.Path,
            Credentials = AwsCredentialProviders.Static("TEST-alice", S3Rig.Secret("alice")),
        });
        Uri url = await client.PresignAsync(HttpMethod.Get, "bkt", "page.html", TimeSpan.FromMinutes(5));

        using var http = new HttpClient();
        using HttpResponseMessage response = await http.GetAsync(url);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(sandbox, response.Headers.Contains("Content-Security-Policy"));
        Assert.Equal(sandbox, response.Headers.Contains("X-Content-Type-Options"));
    }
}
