using System.Text;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

// What one request may cost: each bound refused just above, and served just below.
public sealed class HostileCostTests
{
    private static async Task SeedAsync(IFileStore store, string folder, int files)
    {
        for (int i = 0; i < files; i++)
        {
            await store.UploadAsync(VirtualPath.Parse($"{folder}/{i:D5}"), Stream.Null);
        }
    }

    [Fact]
    public async Task LocksOnOneResourceAreBoundedInheritedOnesIncluded()
    {
        await using var rig = new WebDavRig();
        Assert.Equal(201, await rig.Status("MKCOL", "/d"));
        Assert.Equal(201, await rig.Status("MKCOL", "/d/sub"));
        Assert.Equal(201, await rig.Status("PUT", "/d/sub/f", "x"));
        for (int i = 0; i < 15; i++)
        {
            await rig.Lock("/d", scope: "shared");
        }

        await rig.Lock("/d/sub/f", scope: "shared", depth: "0");
        (string, string)[] deep = [("Depth", "infinity")];
        (string, string)[] flat = [("Depth", "0")];

        // /d/sub/f has 16; an infinite lock anywhere above would give it 17, one on the folder alone would not.
        Assert.Equal(507, await rig.Status("LOCK", "/d", WebDavRig.LockInfo("shared"), headers: deep));
        Assert.Equal(507, await rig.Status("LOCK", "/d/sub", WebDavRig.LockInfo("shared"), headers: deep));
        Assert.Equal(200, await rig.Status("LOCK", "/d", WebDavRig.LockInfo("shared"), headers: flat));
        Assert.Equal(507, await rig.Status("LOCK", "/d", WebDavRig.LockInfo("shared"), headers: flat));
        Assert.Equal(507, await rig.Status("LOCK", "/d/sub/f", WebDavRig.LockInfo("shared"), headers: flat));
    }

    [Theory]
    [InlineData(1024, 200)]
    [InlineData(1025, 400)]
    public async Task ALockOwnerIsBounded(int length, int status)
    {
        await using var rig = new WebDavRig();
        Assert.Equal(201, await rig.Status("MKCOL", "/d"));
        const string empty = "<D:owner xmlns:D=\"DAV:\"></D:owner>";
        string body = WebDavRig.LockInfo().Replace("<D:href>test owner</D:href>", new string('o', length - empty.Length), StringComparison.Ordinal);
        Assert.Equal(status, await rig.Status("LOCK", "/d", body));
    }

    [Theory]
    [InlineData(4096, 207)]
    [InlineData(4097, 400)]
    public async Task RequestedPropertyNamesAreBoundedTogether(int length, int status)
    {
        await using var rig = new WebDavRig();
        // Two names, with their namespace counted each time.
        string name = "n" + new string('a', (length / 2) - 3);
        string other = "m" + new string('a', length - (length / 2) - 3);
        string body = $"<D:propfind xmlns:D=\"DAV:\" xmlns:x=\"u:\"><D:prop><x:{name}/><x:{other}/></D:prop></D:propfind>";
        Assert.Equal(status, await rig.Status("PROPFIND", "/", body, headers: ("Depth", "0")));
    }

    [Theory]
    [InlineData(false, "1")]
    [InlineData(true, "infinity")]
    public async Task AListingOverTheLimitIsRefusedBeforeTheReplyStarts(bool infinite, string depth)
    {
        await using var rig = new WebDavRig(
            limits: new TransferLimits { MaxListEntries = 20, MaxListPageSize = 4 },
            configure: s => s with { AllowInfiniteDepth = infinite });
        await SeedAsync(rig.Store, "shared/fits", 20);
        await SeedAsync(rig.Store, "shared/over", 21);

        var reply = await rig.Send("PROPFIND", "/fits", headers: ("Depth", depth));
        Assert.Equal(207, reply.Status);
        Assert.Equal(21, WebDavRig.Hrefs(reply).Count);
        Assert.Equal(507, await rig.Status("PROPFIND", "/over", headers: ("Depth", depth)));
    }

    [Fact]
    public async Task StatOfAFolderIsBounded()
    {
        await using var server = new FtpRig();
        await SeedAsync(server.Rig.Store, "alice/fits", 10_000);
        await SeedAsync(server.Rig.Store, "alice/over", 10_001);
        using FtpProbe ftp = await server.LoginAsync();

        string reply = await ftp.ExpectAsync("STAT fits", 213);
        Assert.Equal(10_002, reply.Split('\n').Length);
        await ftp.ExpectAsync("STAT over", 552);
        await ftp.ExpectAsync("NOOP", 200);
    }

    [Theory]
    [InlineData(100_000, "NoSuchUpload")]
    [InlineData(100_001, "MalformedXML")]
    public async Task TheElementsOfAnS3RequestAreBounded(int elements, string code)
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        string body = "<CompleteMultipartUpload>" + string.Concat(Enumerable.Repeat("<a/>", elements - 4))
            + "<Part><PartNumber>1</PartNumber><ETag>x</ETag></Part></CompleteMultipartUpload>";
        S3Reply reply = await rig.SendAsync("alice", "POST", "/bkt/k?uploadId=none", body);
        Assert.Equal(code, reply.Code);
    }

    [Fact]
    public async Task TenThousandPartsWithChecksumsStillFit()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        var body = new StringBuilder("<CompleteMultipartUpload>");
        for (int i = 1; i <= 10_000; i++)
        {
            body.Append("<Part><PartNumber>").Append(i).Append("</PartNumber><ETag>\"0123456789abcdef0123456789abcdef\"</ETag>")
                .Append("<ChecksumCRC32>AAAAAA==</ChecksumCRC32><ChecksumCRC32C>AAAAAA==</ChecksumCRC32C><ChecksumCRC64NVME>AAAAAAAAAAA=</ChecksumCRC64NVME></Part>");
        }

        S3Reply reply = await rig.SendAsync("alice", "POST", "/bkt/k?uploadId=none", body.Append("</CompleteMultipartUpload>").ToString());
        Assert.Equal("NoSuchUpload", reply.Code);
    }

    [Fact]
    public async Task AUserMayHaveAHundredUploadsPending()
    {
        var rig = new Rig();
        await using var session = await rig.LoginAsync();
        for (int i = 0; i < 100; i++)
        {
            await session.CreateMultipartUploadAsync(Rig.P($"f{i}"));
        }

        await Assert.ThrowsAsync<LimitExceededException>(async () => await session.CreateMultipartUploadAsync(Rig.P("more")));
    }
}
