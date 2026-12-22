using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Stores;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneFileTransfer.WebDav;

namespace OneFileTransfer.Tests;

/// <summary>A server that says whatever a test tells it to, and records everything the client sends.</summary>
internal sealed class ScriptedDav(Func<HttpRequestMessage, HttpResponseMessage?> answer) : HttpMessageHandler
{
    public List<(string Method, string Url, string? Authorization)> Requests { get; } = [];

    public async Task<WebDavClient> ConnectAsync(Func<WebDavClientSettings, WebDavClientSettings>? configure = null)
    {
        var settings = new WebDavClientSettings
        {
            Url = new Uri("https://dav.example/base/"),
            UserName = "alice",
            Password = WebDavRig.Password,
            HttpHandler = this,
        };
        return await WebDavClient.ConnectAsync(configure?.Invoke(settings) ?? settings);
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        lock (Requests)
        {
            Requests.Add((request.Method.Method, request.RequestUri!.AbsoluteUri, request.Headers.Authorization?.ToString()));
        }

        // The login check of ConnectAsync.
        HttpResponseMessage response = request.Method.Method == "PROPFIND" && request.RequestUri.AbsolutePath == "/base/"
            && request.Headers.GetValues("Depth").Single() == "0"
                ? Multistatus(Collection("/base/"))
                : answer(request) ?? throw new HttpRequestException("The script hangs up.");
        response.RequestMessage = request;
        if (request.Content is not null && response.IsSuccessStatusCode && request.Method == HttpMethod.Put)
        {
            await request.Content.CopyToAsync(Stream.Null, cancellationToken);
        }

        return response;
    }

    public static string Collection(string href) =>
        $"<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";

    public static string File(string href, long length = 3) =>
        $"<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{length}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";

    public static HttpResponseMessage Multistatus(params string[] responses) => new(HttpStatusCode.MultiStatus)
    {
        Content = new StringContent($"<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">{string.Concat(responses)}</D:multistatus>"),
    };

    public static HttpResponseMessage Status(int status) => new((HttpStatusCode)status);

    public static HttpResponseMessage Body(Stream body, long? length = null, string? etag = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(body) };
        response.Content.Headers.ContentLength = length;
        if (etag is not null)
        {
            response.Headers.TryAddWithoutValidation("ETag", etag);
        }

        return response;
    }
}

/// <summary>Gives some bytes and then fails, as a connection that is cut does.</summary>
internal sealed class CutStream(byte[] first) : MemoryStream(first)
{
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        Position < Length ? base.ReadAsync(buffer, cancellationToken) : throw new IOException("Cut.");
}

/// <summary>The WebDAV client against hostile and failing servers, and against this library's own.</summary>
public sealed class WebDavClientTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("dav-client-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private StorageLocation Target(string kind = "local") =>
        (kind == "local" ? Storage.Local(Path.Join(_directory, "store")) : Storage.Memory()).Resolve("alice");

    private static async Task<List<string>> FilesAsync(StorageLocation location) =>
        await location.Store.StatAsync(location.Root) is null
            ? []
            : [.. (await location.Store.ListAsync(location.Root, new ListRequest { Recursive = true })).Entries.Select(e => e.Path.Value)];

    private static Task<WebDavClient> ConnectAsync(WebDavRig rig, string user = "alice", Func<WebDavClientSettings, WebDavClientSettings>? configure = null)
    {
        var settings = new WebDavClientSettings
        {
            Url = new Uri(rig.Url("/")),
            UserName = user,
            Password = WebDavRig.Password,
            AllowBasicOverPlaintext = true,
        };
        return WebDavClient.ConnectAsync(configure?.Invoke(settings) ?? settings);
    }

    [Theory]
    [InlineData("../x")]
    [InlineData("/base/../x")]
    [InlineData("/base/%2e%2e/x")]
    [InlineData("https://other.example/base/x")]
    [InlineData("http://dav.example/base/x")]
    [InlineData("https://dav.example:444/base/x")]
    [InlineData("https://alice@dav.example/base/x")]
    [InlineData("//other.example/base/x")]
    [InlineData("/elsewhere/x")]
    [InlineData("/basex")]
    [InlineData("/base/a/b")]
    [InlineData("/base/a%2Fb")]
    [InlineData("/base/..%2Fx")]
    [InlineData("/base/a%00")]
    [InlineData("/base/a%0A")]
    [InlineData("/base/a%ff")]
    [InlineData("/base//x")]
    [InlineData("/base/x?y")]
    [InlineData("x")]
    public async Task AHostileHrefFailsTheListingAndWritesNothing(string href)
    {
        var server = new ScriptedDav(_ => ScriptedDav.Multistatus(
            ScriptedDav.Collection("/base/"), ScriptedDav.File("/base/fine"), ScriptedDav.File(href)));
        await using WebDavClient client = await server.ConnectAsync();
        StorageLocation target = Target();
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.ListAsync());
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("", target));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("", Path.Join(_directory, "out")));
        Assert.Empty(await FilesAsync(target));
        Assert.False(Directory.Exists(Path.Join(_directory, "out")));
        Assert.All(server.Requests, r => Assert.StartsWith("https://dav.example/base/", r.Url));
        Assert.DoesNotContain(server.Requests, r => r.Method == "GET");
    }

    // A name of one segment that a file system could read as more, or as something special.
    [Theory]
    [InlineData("..%5Cx")]
    [InlineData("C%3Ax")]
    [InlineData("NUL")]
    public async Task ANameTheTargetRefusesIsNeverWritten(string name)
    {
        var server = new ScriptedDav(_ => ScriptedDav.Multistatus(
            ScriptedDav.Collection("/base/"), ScriptedDav.File("/base/fine"), ScriptedDav.File("/base/" + name)));
        await using WebDavClient client = await server.ConnectAsync();
        StorageLocation target = Target();
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("", target));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadDirectoryAsync("", Path.Join(_directory, "out")));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadAsync(Uri.UnescapeDataString(name), target));
        Assert.Empty(await FilesAsync(target));
        Assert.False(Directory.Exists(Path.Join(_directory, "out")));
    }

    [Fact]
    public async Task ServersWriteTheSameNameInDifferentWays()
    {
        var server = new ScriptedDav(_ => ScriptedDav.Multistatus(
            ScriptedDav.Collection("https://DAV.example:443/base"), ScriptedDav.File("/%62ase/a%20b"), ScriptedDav.File("/base/é")));
        await using WebDavClient client = await server.ConnectAsync();
        Assert.Equal(["a b", "é"], (await client.ListAsync()).Select(e => e.Name));
    }

    [Theory]
    [InlineData("/base/a", "/base/%61")]
    [InlineData("/base/a", "/base/a/")]
    [InlineData("/base/", "/base")]
    public async Task ARepeatedNameFailsTheListing(string one, string other)
    {
        var server = new ScriptedDav(_ => ScriptedDav.Multistatus(
            ScriptedDav.Collection("/base/"), ScriptedDav.File(one), ScriptedDav.File(other)));
        await using WebDavClient client = await server.ConnectAsync();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.ListAsync());
    }

    [Fact]
    public async Task AnAnswerAboutSomethingElseIsRefused()
    {
        var server = new ScriptedDav(_ => ScriptedDav.Multistatus(ScriptedDav.File("/base/other")));
        await using WebDavClient client = await server.ConnectAsync();
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.GetEntryAsync("asked"));
        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DownloadAsync("asked", new MemoryStream()));
    }

    [Theory]
    [InlineData(301, "https://other.example/base/f/")]
    [InlineData(302, "http://dav.example/base/f/")]
    [InlineData(307, "https://dav.example:8443/base/f/")]
    [InlineData(308, "https://dav.example/base/g")]
    [InlineData(301, "https://dav.example/outside")]
    [InlineData(303, "https://dav.example/base/f/")]
    [InlineData(301, "//other.example/base/f/")]
    public async Task ARedirectElsewhereIsNotFollowed(int status, string location)
    {
        var server = new ScriptedDav(_ =>
        {
            HttpResponseMessage response = ScriptedDav.Status(status);
            response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
            return response;
        });
        await using WebDavClient client = await server.ConnectAsync();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", new MemoryStream()));
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.UploadAsync(new MemoryStream([1]), "f"));
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.RenameAsync("f", "g"));
        Assert.All(server.Requests, r => Assert.StartsWith("https://dav.example/base/", r.Url));
    }

    [Fact]
    public async Task ARedirectThatOnlyAddsTheSlashIsFollowed()
    {
        var server = new ScriptedDav(request =>
        {
            if (!request.RequestUri!.AbsolutePath.EndsWith('/'))
            {
                HttpResponseMessage response = ScriptedDav.Status(301);
                response.Headers.Location = new Uri("/base/d/", UriKind.Relative);
                return response;
            }

            return ScriptedDav.Multistatus(ScriptedDav.Collection("/base/d/"));
        });
        await using WebDavClient client = await server.ConnectAsync();
        Assert.True((await client.GetEntryAsync("d"))!.IsDirectory);
    }

    [Theory]
    [InlineData("<!DOCTYPE x [<!ENTITY a \"aaaaaaaaaa\">]><D:multistatus xmlns:D=\"DAV:\">&a;</D:multistatus>")]
    [InlineData("<!DOCTYPE x SYSTEM \"http://other.example/x\"><D:multistatus xmlns:D=\"DAV:\"/>")]
    [InlineData("<D:multistatus xmlns:D=\"DAV:\">")]
    [InlineData("<html/>")]
    [InlineData("")]
    public async Task UnacceptableXmlIsAProtocolError(string document)
    {
        var server = new ScriptedDav(_ => new HttpResponseMessage(HttpStatusCode.MultiStatus) { Content = new StringContent(document) });
        await using WebDavClient client = await server.ConnectAsync();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.ListAsync());
    }

    [Fact]
    public async Task EndlessDeepAndOversizedListingsAreRefused()
    {
        Stream body = new EndlessStream();
        var server = new ScriptedDav(request => request.RequestUri!.AbsolutePath switch
        {
            "/base/endless/" => new HttpResponseMessage(HttpStatusCode.MultiStatus) { Content = new StreamContent(body) },
            "/base/deep/" => new HttpResponseMessage(HttpStatusCode.MultiStatus)
            {
                Content = new StringContent(string.Concat(Enumerable.Repeat("<a>", 100_000))),
            },
            _ => ScriptedDav.Multistatus([ScriptedDav.Collection("/base/many/"), .. Enumerable.Range(0, 20).Select(i => ScriptedDav.File($"/base/many/{i}"))]),
        });
        await using WebDavClient client = await server.ConnectAsync(s => s with { MaxListingBytes = 1 << 20, MaxListingEntries = 10 });
        await Assert.ThrowsAsync<LimitExceededException>(() => client.ListAsync("endless"));
        await Assert.ThrowsAsync<LimitExceededException>(() => client.ListAsync("deep"));
        await Assert.ThrowsAsync<LimitExceededException>(() => client.ListAsync("many"));
    }

    private sealed class EndlessStream : MemoryStream
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            buffer.Span.Fill((byte)' ');
            return new(buffer.Length);
        }
    }

    [Theory]
    [InlineData("memory", false)]
    [InlineData("local", false)]
    [InlineData("memory", true)]
    [InlineData("local", true)]
    public async Task ADownloadBrokenMidwayLeavesNothing(string kind, bool shortBody)
    {
        var server = new ScriptedDav(request => request.Method.Method == "PROPFIND"
            ? ScriptedDav.Multistatus(ScriptedDav.File("/base/f", 200_000))
            : ScriptedDav.Body(shortBody ? new MemoryStream(new byte[1000]) : new CutStream(new byte[1000]), 200_000));
        await using WebDavClient client = await server.ConnectAsync();
        StorageLocation target = Target(kind);
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", target));
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DownloadAsync("f", Path.Join(_directory, "out")));
        Assert.Empty(await FilesAsync(target));
        Assert.Empty(Directory.GetFiles(_directory));
    }

    [Theory]
    [InlineData("memory")]
    [InlineData("local")]
    [InlineData("file")]
    [InlineData("stream")]
    public async Task AResumedDownloadNeverJoinsTwoVersions(string kind)
    {
        byte[] first = [.. Enumerable.Repeat((byte)1, 1000)];
        byte[] second = [.. Enumerable.Repeat((byte)2, 3000)];
        foreach (bool changed in new[] { false, true })
        {
            bool cut = true;
            string? asked = null;
            var server = new ScriptedDav(request =>
            {
                byte[] content = changed && !cut ? second : first;
                string tag = changed && !cut ? "\"2\"" : "\"1\"";
                if (request.Method.Method == "PROPFIND")
                {
                    return ScriptedDav.Multistatus(ScriptedDav.File("/base/f", content.Length));
                }

                if (cut)
                {
                    return ScriptedDav.Body(new CutStream(content[..400]), content.Length, tag);
                }

                asked = request.Headers.IfRange?.ToString();
                if (request.Headers.Range is { } range && asked == tag)
                {
                    int from = (int)range.Ranges.Single().From!.Value;
                    HttpResponseMessage partial = ScriptedDav.Body(new MemoryStream(content[from..]), content.Length - from, tag);
                    partial.StatusCode = HttpStatusCode.PartialContent;
                    partial.Content.Headers.ContentRange = new(from, content.Length - 1, content.Length);
                    return partial;
                }

                return ScriptedDav.Body(new MemoryStream(content), content.Length, tag);
            });
            await using WebDavClient client = await server.ConnectAsync();
            StorageLocation target = Target(kind == "local" ? "local" : "memory");
            string local = Path.Join(_directory, "out");
            var stream = new MemoryStream();
            Func<Task<TransferResult>> resume = kind switch
            {
                "file" => () => client.ResumeDownloadAsync("f", local),
                "stream" => () => client.ResumeDownloadAsync("f", stream),
                _ => () => client.ResumeDownloadAsync("f", target),
            };
            await Assert.ThrowsAsync<TransferProtocolException>(resume);
            cut = false;
            TransferResult result = await resume();
            byte[] stored = kind switch
            {
                "file" => await System.IO.File.ReadAllBytesAsync(local),
                "stream" => stream.ToArray(),
                _ => await ReadAsync(target, "f"),
            };
            Assert.Equal(changed ? second : first, stored);
            Assert.Equal(changed ? 0 : 400, result.StartOffset);
            Assert.Equal("\"1\"", asked);
            if (kind == "file")
            {
                Assert.Equal([local], Directory.GetFiles(_directory));
                System.IO.File.Delete(local);
            }
        }
    }

    // A server that ignores the condition and answers with the range of the new file.
    [Fact]
    public async Task ARangeOfAnotherVersionIsNotAppended()
    {
        int gets = 0;
        var server = new ScriptedDav(request =>
        {
            if (request.Method.Method == "PROPFIND")
            {
                return ScriptedDav.Multistatus(ScriptedDav.File("/base/f", 6));
            }

            if (++gets == 1)
            {
                return ScriptedDav.Body(new CutStream([1, 1, 1]), 6, "\"1\"");
            }

            HttpResponseMessage response = ScriptedDav.Body(new MemoryStream(gets == 2 ? [2, 2, 2] : [2, 2, 2, 2, 2, 2]), gets == 2 ? 3 : 6, "\"2\"");
            if (gets == 2)
            {
                response.StatusCode = HttpStatusCode.PartialContent;
                response.Content.Headers.ContentRange = new(3, 5, 6);
            }

            return response;
        });
        await using WebDavClient client = await server.ConnectAsync();
        var stream = new MemoryStream();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.ResumeDownloadAsync("f", stream));
        await client.ResumeDownloadAsync("f", stream);
        Assert.Equal([2, 2, 2, 2, 2, 2], stream.ToArray());
    }

    [Fact]
    public async Task ResumingOverAStreamWithNoRecordStartsAgain()
    {
        await using var rig = new WebDavRig();
        await using WebDavClient client = await ConnectAsync(rig);
        await client.UploadAsync(new MemoryStream([1, 2, 3, 4]), "f");
        var stream = new MemoryStream();
        stream.Write([9, 9]);
        Assert.Equal(0, (await client.ResumeDownloadAsync("f", stream)).StartOffset);
        Assert.Equal([1, 2, 3, 4], stream.ToArray());
    }

    // This library's server gives a strong entity tag, so a cut download carries on where it stopped.
    [Fact]
    public async Task ACancelledDownloadResumesAgainstThisLibrarysServer()
    {
        await using var rig = new WebDavRig(store: new LocalFileStore(Path.Join(_directory, "served")));
        await using WebDavClient client = await ConnectAsync(rig);
        byte[] content = [.. Enumerable.Range(0, 2_000_000).Select(i => (byte)(i * 11))];
        await client.UploadAsync(new MemoryStream(content), "f");
        using var cancel = new CancellationTokenSource();
        var progress = new Cancelling(cancel);
        await using WebDavClient watched = await ConnectAsync(rig, configure: s => s with { Progress = progress });
        string local = Path.Join(_directory, "out");
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => watched.ResumeDownloadAsync("f", local, cancel.Token));
        TransferResult resumed = await client.ResumeDownloadAsync("f", local);
        Assert.InRange(resumed.StartOffset, 1, content.Length - 1);
        Assert.Equal(content, await System.IO.File.ReadAllBytesAsync(local));
        Assert.Equal([local], Directory.GetFiles(_directory));
    }

    private sealed class Cancelling(CancellationTokenSource cancel) : IProgress<TransferProgress>
    {
        public void Report(TransferProgress value) => cancel.Cancel();
    }

    private static async Task<byte[]> ReadAsync(StorageLocation location, string name)
    {
        await using Stream stored = await location.Store.OpenReadAsync(location.Root.Append(name));
        var bytes = new MemoryStream();
        await stored.CopyToAsync(bytes);
        return bytes.ToArray();
    }

    [Theory]
    [InlineData(401, typeof(AuthenticationFailedException))]
    [InlineData(403, typeof(PermissionDeniedException))]
    [InlineData(404, typeof(PathNotFoundException))]
    [InlineData(412, typeof(PathConflictException))]
    [InlineData(423, typeof(PathConflictException))]
    [InlineData(507, typeof(QuotaExceededException))]
    [InlineData(500, typeof(RemoteStorageException))]
    public async Task AStatusBecomesATypedError(int status, Type expected)
    {
        var server = new ScriptedDav(_ => ScriptedDav.Status(status));
        await using WebDavClient client = await server.ConnectAsync();
        var failure = (FileTransferException?)await Record.ExceptionAsync(() => client.RenameAsync("f", "g"));
        Assert.IsType(expected, failure);
        Assert.Equal(status, failure!.ReplyCode);
    }

    [Fact]
    public async Task ALostConnectionIsAProtocolError()
    {
        var server = new ScriptedDav(_ => null);
        await using WebDavClient client = await server.ConnectAsync();
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.DeleteFileAsync("f"));
        await Assert.ThrowsAsync<TransferProtocolException>(() => client.UploadAsync(new MemoryStream([1]), "f"));
    }

    [Theory]
    [InlineData("http://dav.example/", true)]
    [InlineData("ftp://dav.example/", false)]
    [InlineData("https://alice:pw@dav.example/", false)]
    [InlineData("https://dav.example/?q", false)]
    public async Task AnUnsafeAddressIsRefusedBeforeAnythingIsSent(string url, bool plaintext)
    {
        var server = new ScriptedDav(_ => null);
        await Assert.ThrowsAsync<ArgumentException>(() => server.ConnectAsync(s => s with { Url = new Uri(url) }));
        Assert.Empty(server.Requests);
        if (plaintext)
        {
            await using WebDavClient anonymous = await server.ConnectAsync(s => s with { Url = new Uri("http://dav.example/base/"), UserName = "" });
            Assert.Null(server.Requests.Single().Authorization);
        }
    }

    [Fact]
    public async Task APathWithRelativeNamesIsRefused()
    {
        var server = new ScriptedDav(_ => null);
        await using WebDavClient client = await server.ConnectAsync();
        foreach (string path in new[] { "../x", "a/../../x", "a/./b", "a\r\nb", "a\0" })
        {
            await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DeleteFileAsync(path));
        }

        await Assert.ThrowsAsync<PermissionDeniedException>(() => client.DeleteDirectoryAsync(""));
        Assert.Single(server.Requests);
    }

    [Theory]
    [InlineData("memory")]
    [InlineData("local")]
    public async Task EveryOperationWorksAgainstThisLibrarysServer(string kind)
    {
        await using var rig = new WebDavRig(store: kind == "local" ? new LocalFileStore(Path.Join(_directory, "served")) : null);
        await using WebDavClient client = await ConnectAsync(rig);
        byte[] content = [.. Enumerable.Range(0, 300_000).Select(i => (byte)(i * 7))];
        const string odd = "docs/a b #%?é;&+.txt";
        await client.CreateDirectoryAsync("docs");
        await Assert.ThrowsAsync<PathConflictException>(() => client.CreateDirectoryAsync("docs"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.CreateDirectoryAsync("no/dir"));
        Assert.Equal(content.Length, (await client.UploadAsync(new MemoryStream(content), odd)).Length);
        RemoteEntry entry = Assert.Single(await client.ListAsync("docs"));
        Assert.Equal((odd[5..], odd, (long?)content.Length, false), (entry.Name, entry.Path, entry.Length, entry.IsDirectory));
        Assert.NotNull(entry.LastModified);
        var back = new MemoryStream();
        await client.DownloadAsync(odd, back);
        Assert.Equal(content, back.ToArray());

        StorageLocation target = Target("memory");
        TransferResult pulled = await client.DownloadAsync(odd, target, "in/a");
        Assert.Equal((long)content.Length, pulled.Stored!.Length);
        Assert.Equal(content.Length, (await client.UploadAsync(target, "in/a", "docs/up")).BytesTransferred);
        Assert.Equal(0, (await client.ResumeUploadAsync(new MemoryStream(content), "docs/up")).BytesTransferred);
        Assert.Equal(3, (await client.ResumeUploadAsync(new MemoryStream([1, 2, 3]), "docs/up")).BytesTransferred);

        await Assert.ThrowsAsync<PathConflictException>(() => client.UploadAsync(TransferSource.FromStream(new MemoryStream([9])), "docs/up", resume: false, overwrite: false));
        await client.UploadAsync(TransferSource.FromStream(new MemoryStream([9])), "docs/new", resume: false, overwrite: false);

        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("docs/new", "docs/up"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.CopyAsync("docs/new", "docs/up"));
        await client.CopyAsync("docs/new", "docs/up", overwrite: true);
        await client.RenameAsync("docs/new", "docs/moved");
        Assert.Null(await client.GetEntryAsync("docs/new"));
        await client.CopyAsync("docs", "copy");
        Assert.Equal(3, (await client.ListAsync("copy")).Count);
        await Assert.ThrowsAsync<PathConflictException>(() => client.RenameAsync("docs/moved", "copy", overwrite: true));

        await Assert.ThrowsAsync<PathNotFoundException>(() => client.ListAsync("docs/moved"));
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DownloadAsync("docs/none", new MemoryStream()));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DownloadAsync("docs", new MemoryStream()));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteFileAsync("docs"));
        await Assert.ThrowsAsync<PathConflictException>(() => client.DeleteDirectoryAsync("copy"));
        await client.DeleteFileAsync("docs/moved");
        await Assert.ThrowsAsync<PathNotFoundException>(() => client.DeleteFileAsync("docs/moved"));
        await client.CreateDirectoryAsync("empty");
        await client.DeleteDirectoryAsync("empty");

        var both = new DirectoryTransferResult(2, 0, content.Length + 1, 0);
        Assert.Equal(both, await client.DownloadDirectoryAsync("docs", target, "tree"));
        Assert.Equal(both, await client.UploadDirectoryAsync(target, "tree", "again"));
        string local = Path.Join(_directory, "down");
        DirectoryTransferResult all = await client.DownloadDirectoryAsync("", local);
        Assert.Equal(3, all.Directories);
        Assert.Equal(all, await client.UploadDirectoryAsync(local, "everything"));
    }

    [Fact]
    public async Task LocksAreTakenHonouredAndGivenUp()
    {
        await using var rig = new WebDavRig();
        await using WebDavClient mine = await ConnectAsync(rig);
        await using WebDavClient theirs = await ConnectAsync(rig, "bob");
        await mine.CreateDirectoryAsync("d");
        await mine.UploadAsync(new MemoryStream([1]), "d/f");
        WebDavLock held = await mine.LockAsync("d", TimeSpan.FromMinutes(5));
        Assert.Equal(TimeSpan.FromMinutes(5), held.Timeout);
        var locked = await Assert.ThrowsAsync<PathConflictException>(() => theirs.UploadAsync(new MemoryStream([2]), "d/f"));
        Assert.Equal(423, locked.ReplyCode);
        await Assert.ThrowsAsync<PathConflictException>(() => theirs.LockAsync("d/f"));
        await Assert.ThrowsAsync<PathConflictException>(() => theirs.DeleteFileAsync("d/f"));

        await mine.UploadAsync(new MemoryStream([3]), "d/f");
        await mine.UploadAsync(new MemoryStream([3]), "d/g");
        await mine.CreateDirectoryAsync("d/e");
        await mine.CopyAsync("d/f", "d/h");
        await mine.RenameAsync("d/h", "d/i");
        await mine.DeleteFileAsync("d/i");
        await mine.DeleteDirectoryAsync("d/e");
        Assert.Equal(TimeSpan.FromMinutes(10), (await mine.RefreshLockAsync(held, TimeSpan.FromMinutes(10))).Timeout);

        await mine.UnlockAsync(held);
        await theirs.UploadAsync(new MemoryStream([2]), "d/f");
        await Assert.ThrowsAsync<PathConflictException>(() => mine.RefreshLockAsync(held));
        await Assert.ThrowsAsync<PathConflictException>(() => mine.UnlockAsync(held));

        // A lock inside a tree travels with the request that deletes the tree.
        await mine.LockAsync("d/f", shared: true);
        await mine.RenameAsync("d", "moved");
        await theirs.UploadAsync(new MemoryStream([2]), "moved/f");
    }

    [Fact]
    public async Task QuotaAndDenialsAreReported()
    {
        await using var rig = new WebDavRig(quota: 1000);
        await using WebDavClient client = await ConnectAsync(rig);
        await client.UploadAsync(new MemoryStream(new byte[100]), "f");
        Assert.Equal(new WebDavSpace(1000, 900), await client.GetSpaceAsync());
        var full = await Assert.ThrowsAsync<QuotaExceededException>(() => client.UploadAsync(new MemoryStream(new byte[2000]), "g"));
        Assert.Equal(507, full.ReplyCode);
        await using WebDavClient reader = await ConnectAsync(rig, "reader");
        await Assert.ThrowsAsync<PermissionDeniedException>(() => reader.UploadAsync(new MemoryStream([1]), "g"));
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => ConnectAsync(rig, configure: s => s with { Password = "wrong" }));
    }

    [Fact]
    public async Task AFailingSourceIsReportedAndStoresNothing()
    {
        await using var rig = new WebDavRig();
        await using WebDavClient client = await ConnectAsync(rig);
        await Assert.ThrowsAsync<IOException>(() => client.UploadAsync(new CutStream(new byte[200_000]), "f"));
        Assert.Empty(await client.ListAsync());
    }

    [Fact]
    public async Task CertificatesAreCheckedByDefault()
    {
        using X509Certificate2 certificate = HttpRig.SelfSigned("localhost");
        using var tls = new TlsSettings(certificate);
        var host = new TransferHost(new TransferHostSettings
        {
            Authenticator = CallbackAuthenticator.Passwords((name, _) => new User(name, Storage.Memory())),
        });
        await using WebDavServer server = WebDavServer.Start(new WebDavServerSettings { Host = host, Tls = tls, EndPoint = new IPEndPoint(IPAddress.Loopback, 0) });
        var settings = new WebDavClientSettings { Url = new Uri($"https://localhost:{server.LocalEndPoint.Port}/"), UserName = "a", Password = "b" };
        await Assert.ThrowsAsync<AuthenticationFailedException>(() => WebDavClient.ConnectAsync(settings));
        foreach (WebDavClientSettings decided in new[]
        {
            settings with { TrustedRoots = [certificate] },
            settings with { AcceptAnyCertificate = true },
        })
        {
            await using WebDavClient client = await WebDavClient.ConnectAsync(decided);
            await client.UploadAsync(new MemoryStream([1, 2]), "f");
        }

        await Assert.ThrowsAsync<AuthenticationFailedException>(
            () => WebDavClient.ConnectAsync(settings with { TrustedRoots = [certificate], CertificateHostName = "other.example" }));
    }
}
