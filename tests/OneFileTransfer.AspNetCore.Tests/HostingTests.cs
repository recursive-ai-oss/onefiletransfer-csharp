using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.Stores;

namespace OneFileTransfer.AspNetCore.Tests;

public class HostingTests
{
    private static Task<Rig> StartAsync(Action<WebApplication>? middleware = null, Dictionary<string, string?>? settings = null) =>
        Rig.StartAsync(
            app =>
            {
                app.MapS3("/s3");
                app.MapWebDav("/dav");
                app.MapGet("/app", () => "the application's own");
            },
            settings,
            middleware: middleware);

    public static TheoryData<bool> Protocols => [false, true];

    private static Version Version(bool http2) => http2 ? HttpVersion.Version20 : HttpVersion.Version11;

    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task S3SignsAndVerifiesUnderAPrefix(bool http2)
    {
        await using Rig rig = await StartAsync();
        S3Client s3 = rig.S3(Version(http2));
        Directory.CreateDirectory(rig.FilePath("bucket"));
        byte[] content = RandomNumberGenerator.GetBytes(12 * 1024 * 1024);
        await s3.PutObjectAsync(
            "bucket", "dir/a b+c.bin", content,
            new S3PutOptions { Metadata = new Dictionary<string, string> { ["note"] = "plain" } });

        Assert.Equal(content, File.ReadAllBytes(rig.FilePath("bucket/dir/a b+c.bin")));
        Assert.Contains("/bucket/dir/a b+c.bin", rig.Uploaded);
        Assert.Equal(content.Length, (await s3.HeadObjectAsync("bucket", "dir/a b+c.bin"))!.Length);
        await using (Stream range = await s3.GetObjectAsync("bucket", "dir/a b+c.bin", new ByteRange(100, 50)))
        {
            var read = new MemoryStream();
            await range.CopyToAsync(read);
            Assert.Equal(content.AsSpan(100, 50).ToArray(), read.ToArray());
        }

        var page = await s3.ListObjectsAsync("bucket", "dir/");
        Assert.Single(page.Items);

        Uri presigned = await s3.PresignAsync(HttpMethod.Get, "bucket", "dir/a b+c.bin", TimeSpan.FromMinutes(5));
        using var http = new HttpClient(Rig.TrustAll());
        Assert.Equal(content, await http.GetByteArrayAsync(presigned));
        using HttpResponseMessage tampered = await http.GetAsync(new Uri(presigned.AbsoluteUri.Replace("a%20b", "a%20x", StringComparison.Ordinal)));
        Assert.Equal(HttpStatusCode.Forbidden, tampered.StatusCode);

        await s3.DeleteObjectAsync("bucket", "dir/a b+c.bin");
        Assert.False(File.Exists(rig.FilePath("bucket/dir/a b+c.bin")));

        S3Client wrong = rig.S3(Version(http2), secret: "not-the-secret");
        await Assert.ThrowsAnyAsync<Exception>(async () => await wrong.ListObjectsAsync("bucket"));
    }

    [Fact]
    public async Task S3UnderKestrelRefusesUnencodedBytesInTheRequestLine()
    {
        await using Rig rig = await StartAsync();
        using var client = new System.Net.Sockets.TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, rig.Http.Port);
        System.Net.Sockets.NetworkStream stream = client.GetStream();
        await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes("GET /s3/bkt/caf\u00e9 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"));

        using var reader = new StreamReader(stream);
        string reply = await reader.ReadToEndAsync();

        Assert.StartsWith("HTTP/1.1 400 ", reply, StringComparison.Ordinal);
        Assert.DoesNotContain("SignatureDoesNotMatch", reply, StringComparison.Ordinal);
    }

    [Fact]
    public async Task S3UnderKestrelSandboxesStoredPages()
    {
        await using Rig rig = await StartAsync();
        S3Client s3 = rig.S3();
        Directory.CreateDirectory(rig.FilePath("bucket"));
        await s3.PutObjectAsync("bucket", "page.html", "<script>1</script>"u8.ToArray());
        Uri url = await s3.PresignAsync(HttpMethod.Get, "bucket", "page.html", TimeSpan.FromMinutes(5));

        using var http = new HttpClient(Rig.TrustAll());
        using HttpResponseMessage response = await http.GetAsync(url);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("sandbox", string.Join(",", response.Headers.GetValues("Content-Security-Policy")));
        Assert.Equal("nosniff", string.Join(",", response.Headers.GetValues("X-Content-Type-Options")));
    }

    [Fact]
    public async Task S3IsAlsoServedAtTheRootAndAddressedByHostNameUnderAPrefix()
    {
        await using (Rig rig = await Rig.StartAsync(app => app.MapS3()))
        {
            S3Client s3 = rig.S3(path: "/");
            Directory.CreateDirectory(rig.FilePath("bucket"));
            await s3.PutObjectAsync("bucket", "k", new byte[] { 1, 2, 3 });
            Assert.Equal(3, new FileInfo(rig.FilePath("bucket/k")).Length);
        }

        var settings = Rig.Users();
        settings["FileTransfer:s3:baseHostName"] = "s3.test";
        await using Rig named = await StartAsync(settings: settings);
        SocketsHttpHandler loopback = Rig.TrustAll();
        loopback.ConnectCallback = async (context, cancellationToken) =>
        {
            var socket = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, cancellationToken);
            return new System.Net.Sockets.NetworkStream(socket, ownsSocket: true);
        };
        var byName = new S3Client(new S3ClientSettings
        {
            Endpoint = new Uri($"https://s3.test:{named.Https.Port}/s3"),
            Addressing = S3AddressingStyle.VirtualHost,
            Credentials = AwsCredentialProviders.Static(Rig.KeyId, Rig.Secret),
            HttpHandler = loopback,
        });
        Directory.CreateDirectory(named.FilePath("photos"));
        await byName.PutObjectAsync("photos", "a/k", new byte[] { 1 });
        Assert.True(File.Exists(named.FilePath("photos/a/k")));

        // A bucket taken from the host name stays inside the mapping and inside the user's root.
        await Assert.ThrowsAnyAsync<Exception>(async () => await byName.PutObjectAsync("photos", "../../../escape", new byte[] { 1 }));
        Assert.Empty(Directory.GetFiles(named.Root, "escape", SearchOption.AllDirectories));
    }

    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task WebDavRoundTripsMoreThanTheWebServerDefaultLimit(bool http2)
    {
        await using Rig rig = await StartAsync();
        using HttpClient http = Rig.Client(Version(http2));
        byte[] content = RandomNumberGenerator.GetBytes(40 * 1024 * 1024);
        using HttpResponseMessage put = await http.PutAsync(new Uri(rig.Https, "/dav/big.bin"), new ByteArrayContent(content));
        Assert.Equal(HttpStatusCode.Created, put.StatusCode);
        Assert.Equal(content, await http.GetByteArrayAsync(new Uri(rig.Https, "/dav/big.bin")));

        using HttpResponseMessage head = await http.SendAsync(new HttpRequestMessage(HttpMethod.Head, new Uri(rig.Https, "/dav/big.bin")));
        Assert.Equal(content.Length, head.Content.Headers.ContentLength);

        using HttpResponseMessage propfind = await http.SendAsync(new HttpRequestMessage(new HttpMethod("PROPFIND"), new Uri(rig.Https, "/dav"))
        {
            Headers = { { "Depth", "1" } },
        });
        Assert.Equal((HttpStatusCode)207, propfind.StatusCode);
        Assert.Contains("<D:href>/dav/big.bin</D:href>", await propfind.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        using HttpResponseMessage move = await http.SendAsync(new HttpRequestMessage(new HttpMethod("MOVE"), new Uri(rig.Https, "/dav/big.bin"))
        {
            Headers = { { "Destination", new Uri(rig.Https, "/dav/moved.bin").AbsoluteUri } },
        });
        Assert.Equal(HttpStatusCode.Created, move.StatusCode);
        Assert.True(File.Exists(rig.FilePath("moved.bin")));

        Assert.Equal("the application's own", await http.GetStringAsync(new Uri(rig.Https, "/app")));
    }

    [Theory]
    [InlineData("/dav/../secret")]
    [InlineData("/dav/%2e%2e/secret")]
    [InlineData("/dav/a/..%2f..%2f..%2fsecret")]
    [InlineData("/dav/..%5csecret")]
    [InlineData("/s3/../dav/secret")]
    [InlineData("/app/../dav/secret")]
    [InlineData("/DAV/secret")]
    [InlineData("/s3/bucket/../../secret")]
    public async Task APathOutsideTheMappingOrTheRootIsRefused(string path)
    {
        await using Rig rig = await StartAsync();
        Directory.CreateDirectory(rig.FilePath("bucket"));
        File.WriteAllText(System.IO.Path.Combine(rig.Root, "files", "secret"), "the-file-outside");
        File.WriteAllText(System.IO.Path.Combine(rig.Root, "secret"), "the-file-outside");
        string reply = await rig.SendRawAsync(
            $"GET {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: {Rig.Basic()}\r\nConnection: close\r\n\r\n");
        Assert.DoesNotContain("the-file-outside", reply, StringComparison.Ordinal);
        Assert.Matches("^HTTP/1.1 40[034] ", reply);
    }

    [Fact]
    public async Task Expect100ContinueAsksForTheBodyOnlyOnceItIsWanted()
    {
        await using Rig rig = await StartAsync();
        string head = "PUT /dav/file HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nExpect: 100-continue\r\n";
        string refused = await rig.SendRawAsync(head + "\r\n");
        Assert.StartsWith("HTTP/1.1 401 ", refused, StringComparison.Ordinal);
        Assert.DoesNotContain("100 Continue", refused, StringComparison.Ordinal);

        await using RawConnection connection = await rig.ConnectAsync();
        await connection.SendAsync(head + $"Authorization: {Rig.Basic()}\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 100 Continue", await connection.ReadAsync(500), StringComparison.Ordinal);
        await connection.SendAsync("hello");
        Assert.StartsWith("HTTP/1.1 201 ", await connection.ReadAsync(500), StringComparison.Ordinal);
        Assert.Equal("hello", File.ReadAllText(rig.FilePath("file")));
    }

    [Theory]
    [InlineData("Content-Length: 1000\r\n\r\npartial")]
    [InlineData("Transfer-Encoding: chunked\r\n\r\n7\r\npartial\r\n")]
    public async Task AnUploadTheClientAbandonsIsNotCommitted(string rest)
    {
        await using Rig rig = await StartAsync();
        // Given up only once the server has opened the upload: before that there is nothing for it to abort.
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Logs.Logged += e =>
        {
            if (e.Id.Name == "Upload" && e.Fields["Outcome"]!.ToString() == "Started")
            {
                opened.TrySetResult();
            }
        };
        await using (RawConnection connection = await rig.ConnectAsync())
        {
            await connection.SendAsync($"PUT /dav/partial HTTP/1.1\r\nHost: localhost\r\nAuthorization: {Rig.Basic()}\r\n{rest}");
            await opened.Task.WaitAsync(TimeSpan.FromSeconds(60));
        }

        await WaitForAsync(() => rig.Logs.Entries.Any(e => e.Id.Name == "Upload" && Equals(e.Fields["Outcome"]!.ToString(), "Aborted")
            || e.Id.Name == "Upload" && Equals(e.Fields["Outcome"]!.ToString(), "Failed")));
        Assert.Empty(rig.Uploaded);
        Assert.False(File.Exists(rig.FilePath("partial")));
    }

    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task ACancelledUploadIsNotCommitted(bool http2)
    {
        await using Rig rig = await StartAsync();
        using HttpClient http = Rig.Client(Version(http2));
        using var cancel = new CancellationTokenSource();
        // Given up only once the server has opened the upload: before that there is nothing for it to abort.
        var opened = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Logs.Logged += e =>
        {
            if (e.Id.Name == "Upload" && e.Fields["Outcome"]!.ToString() == "Started")
            {
                opened.TrySetResult();
            }
        };
        var content = new StreamContent(new StallingStream());
        Task put = http.PutAsync(new Uri(rig.Https, "/dav/partial"), content, cancel.Token);
        await opened.Task.WaitAsync(TimeSpan.FromMinutes(1));
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => put);

        await WaitForAsync(() => rig.Logs.Entries.Any(e => e.Id.Name == "Upload" && e.Level == Microsoft.Extensions.Logging.LogLevel.Warning));
        Assert.Empty(rig.Uploaded);
        Assert.False(File.Exists(rig.FilePath("partial")));
    }

    [Theory]
    [MemberData(nameof(Protocols))]
    public async Task ADownloadTheClientAbandonsIsNotReportedAsMade(bool http2)
    {
        await using Rig rig = await StartAsync();
        Directory.CreateDirectory(rig.FilePath(""));
        using (var file = File.Create(rig.FilePath("large")))
        {
            file.SetLength(256 * 1024 * 1024);
        }

        using (HttpClient http = Rig.Client(Version(http2)))
        using (HttpResponseMessage response = await http.GetAsync(new Uri(rig.Https, "/dav/large"), HttpCompletionOption.ResponseHeadersRead))
        {
            await using Stream body = await response.Content.ReadAsStreamAsync();
            await body.ReadExactlyAsync(new byte[1024]);
        }

        await WaitForAsync(() => rig.Logs.Entries.Any(e => e.Id.Name == "Download" && e.Level == Microsoft.Extensions.Logging.LogLevel.Warning));
        Assert.Empty(rig.Downloaded);
    }

    [Fact]
    public async Task BasicNeedsTLSAndAClientCannotClaimIt()
    {
        await using Rig rig = await StartAsync();
        string authorization = $"Authorization: {Rig.Basic()}\r\nConnection: close\r\n\r\n";
        foreach (string request in new[]
        {
            "GET /dav/x HTTP/1.1\r\nHost: localhost\r\n",
            "GET /dav/x HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Proto: https\r\nForwarded: proto=https\r\n",
            "GET https://localhost/dav/x HTTP/1.1\r\nHost: localhost\r\n",
        })
        {
            Assert.Matches("^HTTP/1.1 (403|400) ", await rig.SendRawAsync(request + authorization, tls: false));
        }
    }

    [Fact]
    public async Task AKnownProxySaysThatTheClientUsedTLSAndFromWhere()
    {
        await using Rig rig = await StartAsync(middleware: app => app.UseForwardedHeaders(new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            KnownProxies = { IPAddress.Loopback },
        }));
        Directory.CreateDirectory(rig.FilePath(""));
        File.WriteAllText(rig.FilePath("x"), "content");
        using var http = new HttpClient();

        async Task<HttpStatusCode> GetAsync(string client, string password)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(rig.Http, "/dav/x"));
            request.Headers.Authorization = Rig.Basic(password: password);
            request.Headers.Add("X-Forwarded-Proto", "https");
            request.Headers.Add("X-Forwarded-For", client);
            using HttpResponseMessage response = await http.SendAsync(request);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.OK, await GetAsync("203.0.113.1", Rig.Password));
        for (int i = 0; i < 8; i++)
        {
            await GetAsync("203.0.113.2", "wrong");
        }

        // Back-off counts against the client the proxy names, not against the proxy.
        Assert.Equal(HttpStatusCode.TooManyRequests, await GetAsync("203.0.113.2", Rig.Password));
        Assert.Equal(HttpStatusCode.OK, await GetAsync("203.0.113.1", Rig.Password));
        Assert.Contains(rig.Logs.Entries, e => e.Id.Name == "Login" && Equals(e.Fields["RemoteAddress"], "203.0.113.2"));
    }

    [Fact]
    public async Task APathBaseIsNamedInTheSettingsAndIsOtherwiseRefused()
    {
        await using Rig rig = await Rig.StartAsync(
            app =>
            {
                app.MapWebDav("/dav", s => s with { PathBase = "/base/dav" });
                app.MapWebDav("/other");
            },
            middleware: app =>
            {
                app.UsePathBase("/base");
                app.UseRouting();
            });
        using HttpClient http = Rig.Client();
        using HttpResponseMessage put = await http.PutAsync(new Uri(rig.Https, "/base/dav/f"), new ByteArrayContent([1]));
        Assert.Equal(HttpStatusCode.Created, put.StatusCode);
        Assert.True(File.Exists(rig.FilePath("f")));

        using HttpResponseMessage other = await http.PutAsync(new Uri(rig.Https, "/base/other/g"), new ByteArrayContent([1]));
        Assert.Equal(HttpStatusCode.NotFound, other.StatusCode);
        Assert.Contains(rig.Logs.Entries, e => e.Id.Name == "PathBaseMismatch");
    }

    [Fact]
    public async Task OptionsOfTheWholeServerReachesWebDavAtTheRoot()
    {
        await using Rig rig = await Rig.StartAsync(app => app.MapWebDav());
        string reply = await rig.SendRawAsync(
            $"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nAuthorization: {Rig.Basic()}\r\nConnection: close\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200 ", reply, StringComparison.Ordinal);
        Assert.Contains("DAV: ", reply, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("files")]
    [InlineData("/a/{id}")]
    [InlineData("/a/../b")]
    [InlineData("/a b")]
    public async Task AMappingPathIsLiteral(string path) =>
        await Assert.ThrowsAsync<ArgumentException>(() => Rig.StartAsync(app => app.MapWebDav(path)));

    internal static async Task WaitForAsync(Func<bool> condition)
    {
        for (int i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(50);
        }

        Assert.True(condition());
    }

    // Gives some bytes, then nothing until the request is given up.
    private sealed class StallingStream : Stream
    {
        private bool _given;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => 0; set => throw new NotSupportedException(); }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_given)
            {
                _given = true;
                buffer.Span.Fill(1);
                return buffer.Length;
            }

            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
