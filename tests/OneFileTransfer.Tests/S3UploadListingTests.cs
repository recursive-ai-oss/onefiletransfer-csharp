using System.Globalization;
using System.Xml.Linq;

namespace OneFileTransfer.Tests;

// Clients read these lists before they upload, to find what they can resume, and give up on an answer with fields missing.
public sealed class S3UploadListingTests
{
    [Fact]
    public async Task APendingUploadIsListedWithEveryDocumentedField()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        DateTimeOffset before = DateTimeOffset.UtcNow.AddSeconds(-1);
        string id = await StartAsync(rig, "dir/pending.bin");

        XElement list = await XmlAsync(rig, "/bkt?uploads&prefix=dir%2F");

        Assert.Equal("bkt", list.Value("Bucket"));
        Assert.Equal("dir/", list.Value("Prefix"));
        Assert.Equal("false", list.Value("IsTruncated"));
        XElement upload = Assert.Single(list.Children("Upload"));
        Assert.Equal("dir/pending.bin", upload.Value("Key"));
        Assert.Equal(id, upload.Value("UploadId"));
        Assert.Equal("STANDARD", upload.Value("StorageClass"));
        Assert.InRange(Time(upload.Value("Initiated")), before, DateTimeOffset.UtcNow.AddSeconds(1));
        foreach (string account in new[] { "Initiator", "Owner" })
        {
            Assert.Equal("alice", Assert.Single(upload.Children(account)).Value("ID"));
            Assert.Equal("alice", Assert.Single(upload.Children(account)).Value("DisplayName"));
        }
    }

    [Fact]
    public async Task TruncatedPagesSayWhereTheNextOneStarts()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        foreach (string key in new[] { "a", "b", "b", "c d" })
        {
            await StartAsync(rig, key.Replace(" ", "%20", StringComparison.Ordinal));
        }

        List<string> keys = [];
        string marker = "";
        for (int page = 0; page < 10; page++)
        {
            XElement list = await XmlAsync(rig, "/bkt?uploads&max-uploads=1" + marker);
            keys.Add(Assert.Single(list.Children("Upload")).Value("Key"));
            if (list.Value("IsTruncated") == "false")
            {
                Assert.Empty(list.Children("NextKeyMarker"));
                break;
            }

            marker = $"&key-marker={Uri.EscapeDataString(list.Value("NextKeyMarker"))}&upload-id-marker={list.Value("NextUploadIdMarker")}";
        }

        Assert.Equal(["a", "b", "b", "c d"], keys);
    }

    [Fact]
    public async Task TheDelimiterGroupsKeysAndIsEchoedEncodedWhenAsked()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        foreach (string key in new[] { "a/1", "a/2", "b", "c/1" })
        {
            await StartAsync(rig, key);
        }

        XElement all = await XmlAsync(rig, "/bkt?uploads&delimiter=%2F&encoding-type=url");
        XElement first = await XmlAsync(rig, "/bkt?uploads&delimiter=%2F&max-uploads=1");
        XElement rest = await XmlAsync(rig, "/bkt?uploads&delimiter=%2F&key-marker=a%2F&upload-id-marker=");

        Assert.Equal("/", all.Value("Delimiter"));
        Assert.Equal("url", all.Value("EncodingType"));
        Assert.Equal(["a/", "c/"], all.Children("CommonPrefixes").Select(p => p.Value("Prefix")));
        Assert.Equal("b", Assert.Single(all.Children("Upload")).Value("Key"));
        Assert.Equal("a/", first.Value("NextKeyMarker"));
        Assert.Empty(first.Children("Upload"));
        Assert.Equal("b", Assert.Single(rest.Children("Upload")).Value("Key"));
        Assert.Equal("c/", Assert.Single(rest.Children("CommonPrefixes")).Value("Prefix"));
    }

    [Fact]
    public async Task PartsAreListedWithTheirTimeAccountAndChecksum()
    {
        await using S3Rig rig = await new S3Rig().WithBucketsAsync();
        string id = await StartAsync(rig, "big", ("x-amz-checksum-algorithm", "SHA256"));
        await rig.SendAsync("alice", "PUT", $"/bkt/big?partNumber=1&uploadId={id}", "content");

        XElement list = await XmlAsync(rig, $"/bkt/big?uploadId={id}");

        Assert.Equal("alice", Assert.Single(list.Children("Initiator")).Value("ID"));
        Assert.Equal("alice", Assert.Single(list.Children("Owner")).Value("ID"));
        Assert.Equal("STANDARD", list.Value("StorageClass"));
        Assert.Equal("SHA256", list.Value("ChecksumAlgorithm"));
        Assert.Equal("COMPOSITE", list.Value("ChecksumType"));
        XElement part = Assert.Single(list.Children("Part"));
        Assert.Equal("7", part.Value("Size"));
        Assert.InRange(Time(part.Value("LastModified")), DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddSeconds(1));
        Assert.Equal(Convert.ToBase64String(System.Security.Cryptography.SHA256.HashData("content"u8)), part.Value("ChecksumSHA256"));
    }

    private static async Task<string> StartAsync(S3Rig rig, string key, params (string, string)[] headers) =>
        XElement.Parse((await rig.SendAsync("alice", "POST", $"/bkt/{key}?uploads", "", headers)).Text).Value("UploadId");

    private static async Task<XElement> XmlAsync(S3Rig rig, string target)
    {
        S3Reply reply = await rig.SendAsync("alice", "GET", target);
        Assert.Equal(200, reply.Status);
        return XElement.Parse(reply.Text);
    }

    private static DateTimeOffset Time(string text) => DateTimeOffset.Parse(text, CultureInfo.InvariantCulture);
}

internal static class S3ReplyElements
{
    public static IEnumerable<XElement> Children(this XElement element, string name) => element.Elements().Where(e => e.Name.LocalName == name);

    public static string Value(this XElement element, string name) => element.Children(name).Single().Value;
}
