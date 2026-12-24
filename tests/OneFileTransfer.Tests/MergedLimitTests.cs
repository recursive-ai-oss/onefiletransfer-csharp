using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Sftp;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.Tests;

public sealed class MergedLimitTests
{
    private const int MiB = 1024 * 1024;

    // The JSON API's partial response: a listing carries only the object fields that "fields" names.
    [Fact]
    public async Task AGcsMultipartUploadListsItsPartsWhenTheServiceSendsOnlyTheFieldsAskedFor()
    {
        var stored = new SortedDictionary<string, (long Length, string Md5)>(StringComparer.Ordinal);
        FakeHandler handler = null!;
        handler = new FakeHandler((request, number) =>
        {
            if (request.RequestUri!.AbsolutePath.StartsWith("/upload/", StringComparison.Ordinal))
            {
                string[] sections = handler.Requests[number - 1].Body.Split("\r\n\r\n", 3);
                string name = JsonDocument.Parse(sections[1][..sections[1].IndexOf("\r\n--", StringComparison.Ordinal)]).RootElement.GetProperty("name").GetString()!;
                byte[] content = Encoding.UTF8.GetBytes(sections[2][..sections[2].LastIndexOf("\r\n--", StringComparison.Ordinal)]);
#pragma warning disable CA5351
                stored[name] = (content.Length, Convert.ToBase64String(MD5.HashData(content)));
#pragma warning restore CA5351
                return FakeHandler.Reply(HttpStatusCode.OK, Resource(name, "name,size,generation,md5Hash"));
            }

            string query = Uri.UnescapeDataString(request.RequestUri.Query);
            int at = query.IndexOf("fields=items(", StringComparison.Ordinal);
            string fields = at < 0 ? "name,size,generation,md5Hash" : query[(at + 13)..query.IndexOf(')', at)];
            return FakeHandler.Reply(HttpStatusCode.OK, $$"""{"items":[{{string.Join(',', stored.Keys.Select(k => Resource(k, fields)))}}]}""");
        });

        string Resource(string name, string fields)
        {
            var all = new Dictionary<string, string>
            {
                ["name"] = name,
                ["size"] = stored[name].Length.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["generation"] = "1700000000000001",
                ["md5Hash"] = stored[name].Md5,
            };
            return "{" + string.Join(',', all.Where(p => fields.Split(',').Contains(p.Key)).Select(p => $"\"{p.Key}\":\"{p.Value}\"")) + "}";
        }

        var store = new GcsFileStore("bucket", new GcsClientSettings
        {
            Credentials = GoogleCredentialProviders.Static(new GoogleAccessToken("test-token")),
            HttpHandler = handler,
        });
        VirtualPath path = VirtualPath.Parse("/f");
        string id = await store.CreateMultipartUploadAsync(path, new FileWriteOptions());
        UploadPart part = await store.UploadPartAsync(path, id, 1, new MemoryStream("content"u8.ToArray()));

        Assert.Equal([part], await store.ListPartsAsync(path, id));
    }

    // What a listing is read for must all be among the fields it asks for.
    [Fact]
    public async Task AGcsListingAsksForEveryFieldItReads()
    {
        Dictionary<string, string> item = new()
        {
            ["name"] = "d/f",
            ["size"] = "7",
            ["generation"] = "42",
            ["updated"] = "2026-01-02T03:04:05Z",
            ["md5Hash"] = "XUFAKrxLKna5cZ2REBfFkg==",
        };
        var handler = new FakeHandler((request, _) =>
        {
            string query = Uri.UnescapeDataString(request.RequestUri!.Query);
            string fields = query[(query.IndexOf("fields=", StringComparison.Ordinal) + 7)..].Split('&')[0];
            string[] items = fields[(fields.IndexOf('(') + 1)..fields.IndexOf(')')].Split(',');
            string[] top = fields[(fields.IndexOf(')') + 2)..].Split(',');
            var reply = new List<string> { "\"items\":[{" + string.Join(',', item.Where(p => items.Contains(p.Key)).Select(p => $"\"{p.Key}\":\"{p.Value}\"")) + "}]" };
            if (top.Contains("prefixes"))
            {
                reply.Add("\"prefixes\":[\"d/g/\"]");
            }

            if (top.Contains("nextPageToken"))
            {
                reply.Add("\"nextPageToken\":\"more\"");
            }

            return FakeHandler.Reply(HttpStatusCode.OK, "{" + string.Join(',', reply) + "}");
        });
        var client = new GcsClient(new GcsClientSettings
        {
            Credentials = GoogleCredentialProviders.Static(new GoogleAccessToken("test-token")),
            HttpHandler = handler,
        });

        ObjectPage page = await client.ListObjectsAsync("bucket", "d/", "/");

        ObjectItem file = page.Items[0];
        Assert.Equal(("d/f", 7L, "42", item["md5Hash"]), (file.Key, file.Length, file.ETag, file.ContentMd5));
        Assert.Equal(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), file.LastModified);
        Assert.Equal(("d/g/", true), (page.Items[1].Key, page.Items[1].IsPrefix));
        Assert.Equal("more", page.ContinuationToken);
    }

    [Theory]
    [InlineData(1, 207)]
    [InlineData(16, 507)]
    public async Task APropfindThatWouldWriteTooMuchAboutLocksIsRefusedBeforeItStarts(int locks, int status)
    {
        var store = new MemoryFileStore();
        for (int i = 0; i < 200; i++)
        {
            await using IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse("alice/d/f" + i), new FileWriteOptions());
            await upload.CommitAsync();
        }

        var rig = new Rig();
        rig.UseStorage(Storage.Custom(store));
        await using var server = RecursiveAI.OneFileTransfer.WebDav.WebDavServer.Start(new()
        {
            Host = rig.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            AllowBasicOverPlaintext = true,
            MaxLockDiscoveryCharacters = 1_000_000,
        });
        using var http = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{server.LocalEndPoint.Port}") };
        http.DefaultRequestHeaders.Authorization = new("Basic", WebDavRig.Basic("alice"));
        async Task<int> SendAsync(string method, string body, string depth)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), "/d") { Content = new StringContent(body) };
            request.Headers.Add("Depth", depth);
            using HttpResponseMessage reply = await http.SendAsync(request);
            return (int)reply.StatusCode;
        }

        string owner = new('o', 900);
        for (int i = 0; i < locks; i++)
        {
            Assert.Equal(200, await SendAsync(
                "LOCK",
                $"<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>{owner}</D:owner></D:lockinfo>",
                "infinity"));
        }

        Assert.Equal(status, await SendAsync("PROPFIND", "", "1"));

        // Without the locks asked for there is nothing to multiply.
        Assert.Equal(207, await SendAsync("PROPFIND", "<propfind xmlns=\"DAV:\"><prop><getetag/></prop></propfind>", "1"));
    }

    [Fact]
    public async Task PartsThatOnlyClaimTheirLengthDoNotShutOtherUsersOut()
    {
        var handler = new FakeHandler((request, number) => request.Method == HttpMethod.Post
            ? FakeHandler.Reply(HttpStatusCode.OK, $"<InitiateMultipartUploadResult><UploadId>u{number}</UploadId></InitiateMultipartUploadResult>")
            : request.Method == HttpMethod.Put ? FakeHandler.Reply(HttpStatusCode.OK, "", ("ETag", "\"e\""))
            : request.Method == HttpMethod.Get ? FakeHandler.Reply(HttpStatusCode.OK, "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>")
            : FakeHandler.Reply(HttpStatusCode.NotFound));
        var store = new S3FileStore("bucket", new S3ClientSettings
        {
            HttpHandler = handler,
            Endpoint = new Uri("http://127.0.0.1:1"),
            Region = "us-east-1",
            Credentials = AwsCredentialProviders.Static("test-access-key", "test-secret-key"),
            Retry = new CloudRetrySettings { MaxAttempts = 1, AttemptTimeout = TimeSpan.FromSeconds(3) },
        });
        using var stop = new CancellationTokenSource();
        var silent = new List<Task>();
        foreach (string user in new[] { "a", "b" })
        {
            VirtualPath path = VirtualPath.Parse("/" + user);
            string id = await store.CreateMultipartUploadAsync(path, new FileWriteOptions { Owner = user });
            for (int number = 1; number <= 4; number++)
            {
                silent.Add(store.UploadPartAsync(path, id, number, new NeverSends(128 * MiB), stop.Token).AsTask());
            }
        }

        try
        {
            await using IFileUpload upload = await store.BeginWriteAsync(VirtualPath.Parse("/c"), new FileWriteOptions { Owner = "c" });
            await upload.WriteAsync(new byte[1]);
            await upload.CommitAsync();
        }
        finally
        {
            await stop.CancelAsync();
            await Task.WhenAll(silent).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        }
    }

    // A server over object storage renames by copying, which for a large file or folder outlasts the reply time.
    [Fact]
    public async Task ARenameSlowerThanTheReplyTimeStillSucceeds()
    {
        await using ScriptedSftp server = await ScriptedSftp.StartAsync(
            async (script, _, id, _) =>
            {
                await Task.Delay(1500);
                await script.StatusAsync(id, StatusCode.Ok);
                return true;
            },
            new SftpClientSettings { ReplyTimeout = TimeSpan.FromMilliseconds(500) });

        await server.Client.RenameAsync("a", "b").WaitAsync(TimeSpan.FromSeconds(20));
    }

    // A request body of which the length is known and no byte ever comes.
    private sealed class NeverSends(long length) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => true;

        public override bool CanWrite => false;

        public override long Length => length;

        public override long Position { get; set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return 0;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }
    }
}
