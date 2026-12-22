using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Auditing;
using RecursiveAI.OneFileTransfer.S3;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Users;

namespace OneFileTransfer.Tests;

/// <summary>What the S3 server lets a signed-in user do.</summary>
public class S3ServerTests
{
    private static async Task<S3Rig> RigAsync() => await new S3Rig().WithBucketsAsync();

    private static async Task<S3Reply> OkAsync(Task<S3Reply> send)
    {
        S3Reply reply = await send;
        Assert.True(reply.Status is 200 or 204 or 206, $"{reply.Status} {reply.Text}");
        return reply;
    }

    private static string Between(string text, string element) => text.Split($"<{element}>")[1].Split('<')[0];

    private static List<string> All(string text, string element) => [.. text.Split($"<{element}>").Skip(1).Select(s => s.Split('<')[0])];

    private static string Parts(params (int Number, string ETag)[] parts) =>
        "<CompleteMultipartUpload>" + string.Concat(parts.Select(p => $"<Part><PartNumber>{p.Number}</PartNumber><ETag>{p.ETag}</ETag></Part>"))
        + "</CompleteMultipartUpload>";

    [Theory]
    [InlineData("/bkt/../bob/bkt/secret")]
    [InlineData("/bkt/%2e%2e/%2e%2e/bob/bkt/secret")]
    [InlineData("/bkt/..%2F..%2Fbob%2Fbkt%2Fsecret")]
    [InlineData("/%2e%2e/bob/bkt/secret")]
    [InlineData("/bkt/./secret")]
    [InlineData("/bkt/a//secret")]
    [InlineData("/bkt//bob/bkt/secret")]
    [InlineData("/bkt/a%5C..%5Csecret")]
    [InlineData("/bkt/c:secret")]
    public async Task KeysCannotLeaveTheUsersRoot(string target)
    {
        await using S3Rig rig = await RigAsync();
        await OkAsync(rig.SendAsync("bob", "PUT", "/bkt/secret", "bob's"));

        foreach (string method in (string[])["GET", "PUT", "DELETE"])
        {
            S3Reply reply = await rig.SendAsync("alice", method, target, method == "PUT" ? "x"u8.ToArray() : (byte[]?)null);
            Assert.Equal((403, "AccessDenied"), (reply.Status, reply.Code));
            Assert.DoesNotContain("bob's", reply.Text, StringComparison.Ordinal);
        }

        Assert.Equal("bob's", (await rig.SendAsync("bob", "GET", "/bkt/secret")).Text);
        Assert.Equal(3, rig.Audit.Count(e => e is { Action: AuditAction.ResolvePath, Outcome: AuditOutcome.Denied, UserName: "alice" }));
    }

    [Fact]
    public async Task CopySourcesDeletesAndPrefixesCannotLeaveTheUsersRoot()
    {
        await using S3Rig rig = await RigAsync();
        await OkAsync(rig.SendAsync("bob", "PUT", "/bkt/secret", "bob's"));

        foreach (string source in (string[])["../bob/bkt/secret", "bkt/../../bob/bkt/secret", "bkt%2F..%2F..%2Fbob%2Fbkt%2Fsecret", "/..%2Fbob/bkt/secret"])
        {
            S3Reply copy = await rig.SendAsync("alice", "PUT", "/bkt/stolen", (byte[]?)null, ("x-amz-copy-source", source));
            Assert.Equal((403, "AccessDenied"), (copy.Status, copy.Code));
        }

        Assert.Equal("NoSuchKey", (await rig.SendAsync("alice", "PUT", "/bkt/stolen", (byte[]?)null, ("x-amz-copy-source", "bkt/secret"))).Code);
        Assert.False(await rig.ExistsAsync("alice/bkt/stolen"));
        S3Reply delete = await OkAsync(rig.SendAsync("alice", "POST", "/bkt?delete", "<Delete><Object><Key>../../bob/bkt/secret</Key></Object></Delete>"));
        Assert.Equal("AccessDenied", Between(delete.Text, "Code"));
        Assert.Equal(403, (await rig.SendAsync("alice", "GET", "/bkt?list-type=2&prefix=..%2F..%2Fbob%2F")).Status);
        Assert.True(await rig.ExistsAsync("bob/bkt/secret"));
    }

    [Fact]
    public async Task AnUploadIdOfAnotherUserIsUnknown()
    {
        await using S3Rig rig = await RigAsync();
        string id = Between((await OkAsync(rig.SendAsync("bob", "POST", "/bkt/big?uploads", ""))).Text, "UploadId");
        string part = (await OkAsync(rig.SendAsync("bob", "PUT", $"/bkt/big?partNumber=1&uploadId={id}", "bob's"))).Headers["ETag"];

        foreach ((string method, string target, string body) in ((string, string, string)[])
            [
                ("PUT", $"/bkt/big?partNumber=2&uploadId={id}", "x"),
                ("GET", $"/bkt/big?uploadId={id}", ""),
                ("POST", $"/bkt/big?uploadId={id}", Parts((1, part))),
                ("DELETE", $"/bkt/big?uploadId={id}", ""),
            ])
        {
            S3Reply reply = await rig.SendAsync("alice", method, target, body);
            Assert.Equal((404, "NoSuchUpload"), (reply.Status, reply.Code));
        }

        Assert.DoesNotContain(id, (await OkAsync(rig.SendAsync("alice", "GET", "/bkt?uploads"))).Text, StringComparison.Ordinal);
        Assert.Contains(id, (await OkAsync(rig.SendAsync("bob", "GET", "/bkt?uploads"))).Text, StringComparison.Ordinal);
        await OkAsync(rig.SendAsync("bob", "POST", $"/bkt/big?uploadId={id}", Parts((1, part))));
    }

    [Theory]
    [InlineData("reader", "PUT", "/bkt/new", "x")]
    [InlineData("reader", "DELETE", "/bkt/file", "")]
    [InlineData("reader", "POST", "/bkt/new?uploads", "")]
    [InlineData("reader", "PUT", "/made", "")]
    [InlineData("nodelete", "DELETE", "/bkt/file", "")]
    [InlineData("nolist", "GET", "/bkt?list-type=2", "")]
    [InlineData("nolist", "GET", "/", "")]
    public async Task MissingPermissionsAreAccessDenied(string user, string method, string target, string body)
    {
        await using S3Rig rig = await RigAsync();
        await rig.Store.CreateDirectoryAsync(VirtualPath.Parse($"{user}/bkt/dir"));
        if (user == "nolist")
        {
            await OkAsync(rig.SendAsync(user, "PUT", "/bkt/file", "kept"));
        }

        S3Reply reply = await rig.SendAsync(user, method, target, body);

        Assert.Equal((403, "AccessDenied"), (reply.Status, reply.Code));
        Assert.False(await rig.ExistsAsync($"{user}/bkt/new"));
        Assert.False(await rig.ExistsAsync($"{user}/made"));
    }

    [Fact]
    public async Task TheHookCanRejectSingleAndMultipartUploadsAndOneEventFollowsEachObject()
    {
        await using S3Rig rig = await RigAsync();
        Assert.Equal("AccessDenied", (await rig.SendAsync("alice", "PUT", "/bkt/reject-me", "x")).Code);

        foreach (string key in (string[])["reject-big", "big"])
        {
            string id = Between((await OkAsync(rig.SendAsync("alice", "POST", $"/bkt/{key}?uploads", ""))).Text, "UploadId");
            string one = (await OkAsync(rig.SendAsync("alice", "PUT", $"/bkt/{key}?partNumber=1&uploadId={id}", "first "))).Headers["ETag"];
            string two = (await OkAsync(rig.SendAsync("alice", "PUT", $"/bkt/{key}?partNumber=2&uploadId={id}", "second"))).Headers["ETag"];
            Assert.Empty(rig.Uploads);
            Assert.Equal("InvalidPartOrder", (await rig.SendAsync("alice", "POST", $"/bkt/{key}?uploadId={id}", Parts((2, two), (1, one)))).Code);
            Assert.Equal("InvalidPart", (await rig.SendAsync("alice", "POST", $"/bkt/{key}?uploadId={id}", Parts((1, two)))).Code);
            S3Reply done = await rig.SendAsync("alice", "POST", $"/bkt/{key}?uploadId={id}", Parts((1, one), (2, two)));
            Assert.Equal(key == "big" ? 200 : 403, done.Status);
            if (key == "big")
            {
                Assert.EndsWith("-2\"", Between(done.Text, "ETag").Replace("&quot;", "\"", StringComparison.Ordinal), StringComparison.Ordinal);
            }
        }

        Assert.False(await rig.ExistsAsync("alice/bkt/reject-me"));
        Assert.False(await rig.ExistsAsync("alice/bkt/reject-big"));
        Assert.Equal("first second", (await rig.SendAsync("alice", "GET", "/bkt/big")).Text);
        Assert.Equal(["alice/bkt/big"], rig.Uploads);
    }

    [Theory]
    [InlineData("/bkt?delete", "<!DOCTYPE Delete [<!ENTITY a \"aaaa\">]><Delete><Object><Key>&a;</Key></Object></Delete>")]
    [InlineData("/bkt?delete", "<!DOCTYPE Delete SYSTEM \"file:///etc/passwd\"><Delete/>")]
    [InlineData("/bkt?delete", "<Delete><Object><Key>a</Key></Object>")]
    [InlineData("/bkt?delete", "<Other/>")]
    [InlineData("/bkt?delete", "<Delete><Object/></Delete>")]
    [InlineData("/bkt?delete", "<Delete><a><a><a><a><a><a><a><a><a><a/></a></a></a></a></a></a></a></a></a></Delete>")]
    [InlineData("/bkt?delete", "")]
    [InlineData("/made", "<!DOCTYPE x []><CreateBucketConfiguration/>")]
    public async Task MalformedAndDtdDocumentsAreRefused(string target, string body)
    {
        await using S3Rig rig = await RigAsync();
        S3Reply reply = await rig.SendAsync("alice", target == "/made" ? "PUT" : "POST", target, body);
        Assert.Equal((400, "MalformedXML"), (reply.Status, reply.Code));
        Assert.False(await rig.ExistsAsync("alice/made"));
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task AnOversizedDocumentIsRefused()
    {
        await using S3Rig rig = await RigAsync();
        S3Reply reply = await rig.RawAsync(rig.Sign("alice", "POST", "/bkt?delete").Head + "Content-Length: 100000000\r\n", []);
        Assert.Equal((400, "MaxMessageLengthExceeded"), (reply.Status, reply.Code));
    }

    [Fact]
    public async Task ListingsFollowKeyOrderAcrossPagesAndDelimiters()
    {
        await using S3Rig rig = await RigAsync();
        string[] keys = ["a-b", "a/1", "a/2", "a/x/3", "a0", "b", "c/4", "x y+z", "é"];
        foreach (string key in keys)
        {
            await OkAsync(rig.SendAsync("alice", "PUT", "/bkt/" + Uri.EscapeDataString(key).Replace("%2F", "/", StringComparison.Ordinal), key));
        }

        // Pages of every size give the same keys and prefixes, once each, in order.
        foreach (string delimiter in (string[])["", "/"])
        {
            string[] expected = delimiter.Length == 0 ? keys : ["a-b", "a/", "a0", "b", "c/", "x y+z", "é"];
            for (int size = 1; size <= 4; size++)
            {
                foreach (bool second in (bool[])[true, false])
                {
                    List<string> seen = [];
                    string next = "";
                    do
                    {
                        string text = (await OkAsync(rig.SendAsync("alice", "GET",
                            $"/bkt?max-keys={size}&delimiter={Uri.EscapeDataString(delimiter)}" + (second ? "&list-type=2" : "") + next))).Text;
                        // Common prefixes are the Prefix elements inside CommonPrefixes; the request's own prefix comes before them.
                        List<string> page = [.. All(text, "Key"), .. All(text, "CommonPrefixes><Prefix")];
                        Assert.True(page.Count <= size);
                        seen.AddRange(page.Order(StringComparer.Ordinal));
                        next = Between(text, "IsTruncated") == "true"
                            ? second ? "&continuation-token=" + Between(text, "NextContinuationToken") : "&marker=" + Uri.EscapeDataString(Between(text, "NextMarker"))
                            : "";
                    }
                    while (next.Length > 0);

                    Assert.Equal(expected, seen);
                }
            }
        }

        Assert.Equal(["a/1", "a/2"], All((await rig.SendAsync("alice", "GET", "/bkt?list-type=2&prefix=a%2F&delimiter=%2F")).Text, "Key"));
        Assert.Equal(["a/x/3", "a0"], All((await rig.SendAsync("alice", "GET", "/bkt?list-type=2&start-after=a%2F2&max-keys=2")).Text, "Key"));
        Assert.Equal(["x%20y%2Bz"], All((await rig.SendAsync("alice", "GET", "/bkt?list-type=2&prefix=x&encoding-type=url")).Text, "Key"));
        Assert.Empty(All((await rig.SendAsync("alice", "GET", "/bkt?list-type=2&prefix=none%2F")).Text, "Key"));
        Assert.Equal("InvalidArgument", (await rig.SendAsync("alice", "GET", "/bkt?list-type=2&continuation-token=%25%25")).Code);
        Assert.Equal("NoSuchBucket", (await rig.SendAsync("alice", "GET", "/nothing?list-type=2")).Code);
    }

    [Fact]
    public async Task BucketsAreTheTopDirectoriesOfTheUsersRoot()
    {
        await using S3Rig rig = await RigAsync();
        await OkAsync(rig.SendAsync("alice", "PUT", "/new-one", ""));
        Assert.True(await rig.ExistsAsync("alice/new-one"));
        Assert.Equal(["bkt", "new-one"], All((await rig.SendAsync("alice", "GET", "/")).Text, "Name"));
        Assert.Equal(["bkt"], All((await rig.SendAsync("bob", "GET", "/")).Text, "Name"));
        Assert.Equal("BucketAlreadyOwnedByYou", (await rig.SendAsync("alice", "PUT", "/bkt", "")).Code);
        Assert.Equal("InvalidBucketName", (await rig.SendAsync("alice", "PUT", "/Not_A_Name", "")).Code);
        Assert.Equal("NoSuchBucket", (await rig.SendAsync("alice", "PUT", "/absent/key", "x")).Code);
        Assert.Equal(404, (await rig.RawAsync(rig.Sign("alice", "HEAD", "/absent").Head, [], false)).Status);
        Assert.False(await rig.ExistsAsync("alice/absent"));
    }

    [Fact]
    public async Task ConditionsAndRangesAreHonoured()
    {
        await using S3Rig rig = await RigAsync();
        string tag = (await OkAsync(rig.SendAsync("alice", "PUT", "/bkt/k", "0123456789", ("if-none-match", "*"), ("content-type", "text/x-test"), ("x-amz-meta-note", "n")))).Headers["ETag"];

        Assert.Equal("PreconditionFailed", (await rig.SendAsync("alice", "PUT", "/bkt/k", "no", ("if-none-match", "*"))).Code);
        Assert.Equal("PreconditionFailed", (await rig.SendAsync("alice", "PUT", "/bkt/k", "no", ("if-match", "\"other\""))).Code);
        Assert.Equal("NoSuchKey", (await rig.SendAsync("alice", "PUT", "/bkt/absent", "no", ("if-match", tag))).Code);
        Assert.False(await rig.ExistsAsync("alice/bkt/absent"));

        S3Reply part = await OkAsync(rig.SendAsync("alice", "GET", "/bkt/k", (byte[]?)null, ("range", "bytes=2-4")));
        Assert.Equal((206, "234", "bytes 2-4/10"), (part.Status, part.Text, part.Headers["Content-Range"]));
        Assert.Equal(("text/x-test", "n", tag), (part.Headers["Content-Type"], part.Headers["x-amz-meta-note"], part.Headers["ETag"]));
        Assert.Equal("InvalidRange", (await rig.SendAsync("alice", "GET", "/bkt/k", (byte[]?)null, ("range", "bytes=50-"))).Code);
        Assert.Equal(304, (await rig.SendAsync("alice", "GET", "/bkt/k", (byte[]?)null, ("if-none-match", tag))).Status);
        Assert.Equal(412, (await rig.SendAsync("alice", "GET", "/bkt/k", (byte[]?)null, ("if-match", "\"other\""))).Status);
        await OkAsync(rig.SendAsync("alice", "PUT", "/bkt/k", "replaced", ("if-match", tag)));
        Assert.Equal("replaced", (await rig.SendAsync("alice", "GET", "/bkt/k")).Text);
    }

    [Fact]
    public async Task DirectoryKeysNameDirectoriesOnly()
    {
        await using S3Rig rig = await RigAsync();
        await OkAsync(rig.SendAsync("alice", "PUT", "/bkt/a/b/", ""));
        await OkAsync(rig.SendAsync("alice", "PUT", "/bkt/file", "x"));

        Assert.Equal(["a/b/"], All((await rig.SendAsync("alice", "GET", "/bkt?list-type=2&prefix=a%2Fb%2F")).Text, "Key"));
        Assert.Equal(404, (await rig.SendAsync("alice", "GET", "/bkt/file/")).Status);
        await OkAsync(rig.SendAsync("alice", "DELETE", "/bkt/file/"));
        Assert.True(await rig.ExistsAsync("alice/bkt/file"));
        await OkAsync(rig.SendAsync("alice", "DELETE", "/bkt/a"));
        Assert.True(await rig.ExistsAsync("alice/bkt/a/b"));
        await OkAsync(rig.SendAsync("alice", "DELETE", "/bkt/a/b/"));
        Assert.False(await rig.ExistsAsync("alice/bkt/a/b"));
        await OkAsync(rig.SendAsync("alice", "DELETE", "/bkt/never-there"));
    }

    [Theory]
    [InlineData("PUT", "/bkt/k?tagging", null)]
    [InlineData("PUT", "/bkt/k?acl", null)]
    [InlineData("PUT", "/bkt/k", "x-amz-server-side-encryption-customer-algorithm")]
    [InlineData("DELETE", "/bkt/k?versionId=1", null)]
    [InlineData("PUT", "/bkt?versioning", null)]
    [InlineData("DELETE", "/bkt?policy", null)]
    public async Task UnsupportedFeaturesDoNothing(string method, string target, string? header)
    {
        await using S3Rig rig = await RigAsync();
        await OkAsync(rig.SendAsync("alice", "PUT", "/bkt/k", "kept"));

        S3Reply reply = await rig.SendAsync("alice", method, target, "<x/>"u8.ToArray(), header is null ? [] : [(header, "AES256")]);

        Assert.Equal((501, "NotImplemented"), (reply.Status, reply.Code));
        Assert.Equal("kept", (await rig.SendAsync("alice", "GET", "/bkt/k")).Text);
    }

    [Fact]
    public async Task VirtualHostedRequestsNameTheBucketInTheHost()
    {
        await using S3Rig rig = await new S3Rig(baseHostName: "s3.example.test").WithBucketsAsync();
        (string head, _) = rig.Sign("alice", "PUT", "/dir/k", host: "bkt.s3.example.test:9000");
        await OkAsync(rig.RawAsync(head, "x"u8.ToArray()));
        Assert.True(await rig.ExistsAsync("alice/bkt/dir/k"));
    }

    [Fact]
    public async Task ListenTakesUsersFromConfiguration()
    {
        var store = new MemoryFileStore();
        await store.CreateDirectoryAsync(VirtualPath.Parse("erin"));
        await store.CreateDirectoryAsync(VirtualPath.Parse("erin/bkt"));
        StaticUserProvider users = StaticUserProvider.FromJson(
            """{ "users": [ { "name": "erin", "accessKeys": [ { "accessKeyId": "TESTKEY", "secretAccessKey": "test-secret" } ] } ] }"""u8,
            new Dictionary<string, Storage> { ["default"] = Storage.Custom(store) });
        List<string> uploads = [];
        await using S3Server server = S3Server.Listen(
            0, tls: null, users, onUpload: (e, _) => { uploads.Add(e.Path.Value); return default; }, address: IPAddress.Loopback);
        var client = new S3Client(new S3ClientSettings
        {
            Endpoint = new Uri($"http://127.0.0.1:{server.LocalEndPoint.Port}"),
            AllowInsecureHttp = true,
            Addressing = S3AddressingStyle.Path,
            Credentials = AwsCredentialProviders.Static("TESTKEY", "test-secret"),
            Region = "eu-west-1",
        });

        await client.PutObjectAsync("bkt", "a b", new byte[] { 1, 2, 3 });

        Assert.Equal(3, (await client.HeadObjectAsync("bkt", "a b"))!.Length);
        Assert.Equal(["/bkt/a b"], uploads);
    }

    [Fact]
    public async Task QuotaAndFileSizeLimitsStopUploads()
    {
        await using var rig = new S3Rig(new() { MaxFileBytes = 8 });
        await rig.WithBucketsAsync();
        Assert.Equal("EntityTooLarge", (await rig.SendAsync("alice", "PUT", "/bkt/k", "123456789")).Code);
        Assert.False(await rig.ExistsAsync("alice/bkt/k"));
    }
}
