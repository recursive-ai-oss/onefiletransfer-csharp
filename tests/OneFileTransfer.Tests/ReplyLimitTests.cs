using System.Net;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.WebDav.Client;

namespace OneFileTransfer.Tests;

public class ReplyLimitTests
{
    private const int MiB = 1024 * 1024;

    [Fact]
    public async Task Azure_and_Google_replies_over_8_MiB_are_refused()
    {
        string padding = new(' ', 9 * MiB);
        var azure = new AzureBlobClient(new AzureBlobClientSettings
        {
            HttpHandler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, $"<EnumerationResults><Blobs/>{padding}</EnumerationResults>")),
            ConnectionString = "UseDevelopmentStorage=true",
        });
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await azure.ListBlobsAsync("container"));

        var google = new GcsClient(new GcsClientSettings
        {
            HttpHandler = new FakeHandler((_, _) => FakeHandler.Reply(HttpStatusCode.OK, $"{{{padding}}}")),
            Endpoint = new Uri("http://127.0.0.1:1"),
            Credentials = GoogleCredentialProviders.Anonymous(),
        });
        await Assert.ThrowsAsync<RemoteStorageException>(async () => await google.ListObjectsAsync("bucket"));
    }

    [Fact]
    public void A_WebDAV_reply_of_too_many_elements_is_refused_and_a_full_listing_is_not()
    {
        static MemoryStream Document(string one, int count) =>
            new(Encoding.UTF8.GetBytes("<D:multistatus xmlns:D=\"DAV:\">" + string.Concat(Enumerable.Repeat(one, count)) + "</D:multistatus>"));

        Assert.Throws<LimitExceededException>(() => DavReplies.Parse(Document("<a/>", 2_000_000)));
        const string Entry = "<D:response><D:href>/d</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype>"
            + "<D:getlastmodified/></D:prop><D:status>200</D:status></D:propstat><D:propstat><D:prop><D:getcontentlength/></D:prop>"
            + "<D:status>404</D:status></D:propstat></D:response>";
        Assert.Equal(100_000, DavReplies.Parse(Document(Entry, 100_000)).Elements().Count());
    }
}
