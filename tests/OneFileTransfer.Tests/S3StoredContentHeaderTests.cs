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
}
