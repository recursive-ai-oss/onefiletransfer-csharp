using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

public sealed class HttpServerTests
{
    private const string Get = "GET /info HTTP/1.1\r\nHost: x\r\n\r\n";
    private const string Post = "POST /echo HTTP/1.1\r\nHost: x\r\n";
    private const string Chunked = Post + "Transfer-Encoding: chunked\r\n\r\n";

    // Each is followed by a second request, which must not be served: an ambiguous message ends the connection.
    [Theory]
    [InlineData(Post + "Content-Length: 3\r\nContent-Length: 3\r\n\r\nabc", 400)]
    [InlineData(Post + "Content-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400)]
    [InlineData(Post + "Content-Length: 3, 3\r\n\r\nabc", 400)]
    [InlineData(Post + "Content-Length: +3\r\n\r\nabc", 400)]
    [InlineData(Post + "Content-Length: -1\r\n\r\n", 400)]
    [InlineData(Post + "Content-Length: 0x3\r\n\r\nabc", 400)]
    [InlineData(Post + "Content-Length:\r\n\r\n", 400)]
    [InlineData(Post + "Content-Length: 99999999999999999999\r\n\r\n", 400)]
    [InlineData(Post + "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: identity\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: \u000bchunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData(Post + "Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501)]
    [InlineData("POST /echo HTTP/1.0\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\nX: y\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nX: a\rb\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nX: a\r\n b\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\n Host: x\r\n\r\n", 400)]
    [InlineData(Post + "Content-Length : 3\r\n\r\nabc", 400)]
    [InlineData(Post + "Transfer-Encoding\t: chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nBad Name: y\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nnocolon\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nX: a\0b\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: a b\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: a/b\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost: user@x\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1\r\nHost:\r\n\r\n", 400)]
    [InlineData("GET  /info HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a b HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/1.1 \r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET\t/info HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET info HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET * HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a%zz HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a%4 HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a%00 HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /%c0%af HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /a#b HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /\u00e9 HTTP/1.1\r\nHost: x\r\n\r\n", 400)]
    [InlineData("GET /info HTTP/2.0\r\nHost: x\r\n\r\n", 505)]
    [InlineData("CONNECT x:443 HTTP/1.1\r\nHost: x\r\n\r\n", 501)]
    [InlineData(Post + "Expect: 200-ok\r\nContent-Length: 3\r\n\r\nabc", 417)]
    [InlineData("\r\n\r\n\r\n\r\n\r\n\r\n", 400)]
    // Chunked bodies, refused while the handler reads.
    [InlineData(Chunked + "zz\r\nabc\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "-1\r\n\r\n", 400)]
    [InlineData(Chunked + "0x3\r\nabc\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "3 \r\nabc\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + " 3\r\nabc\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "\r\n", 400)]
    [InlineData(Chunked + "3\nabc\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "3;a\rb\r\nabc\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "10000000000000000\r\n", 400)]
    [InlineData(Chunked + "3\r\nabcd\r\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "3\r\nabc\n0\r\n\r\n", 400)]
    [InlineData(Chunked + "0\r\nX: a\r\n b\r\n\r\n", 400)]
    [InlineData(Chunked + "0\r\nX : a\r\n\r\n", 400)]
    public async Task AmbiguousOrMalformedRequestsAreRefusedAndTheConnectionClosed(string request, int status)
    {
        await using var rig = new HttpRig();
        (string reply, bool closed) = await rig.SendAsync(request + Get);

        Assert.StartsWith($"HTTP/1.1 {status} ", reply);
        Assert.True(closed);
        Assert.Equal(reply.IndexOf("HTTP/1.1", StringComparison.Ordinal), reply.LastIndexOf("HTTP/1.1", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("GET /info HTTP/1.1\r\nHost: x\r\nX: ", 40_000, 431)]
    [InlineData("GET /", 40_000, 414)]
    public async Task OversizedRequestsAreRefused(string start, int filler, int status)
    {
        await using var rig = new HttpRig();
        (string reply, bool closed) = await rig.SendAsync(start + new string('a', filler) + " HTTP/1.1\r\nHost: x\r\n\r\n");

        Assert.StartsWith($"HTTP/1.1 {status} ", reply);
        Assert.True(closed);
    }

    [Fact]
    public async Task TooManyFieldsOrChunkExtensionBytesAreRefused()
    {
        await using var rig = new HttpRig();
        string fields = string.Concat(Enumerable.Range(0, 101).Select(i => $"X{i}: y\r\n"));
        (string reply, bool closed) = await rig.SendAsync("GET /info HTTP/1.1\r\nHost: x\r\n" + fields + "\r\n");
        Assert.StartsWith("HTTP/1.1 431 ", reply);
        Assert.True(closed);

        (reply, closed) = await rig.SendAsync(Chunked + "3;" + new string('a', 5000) + "\r\nabc\r\n0\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 400 ", reply);
        Assert.True(closed);
    }

    [Theory]
    [InlineData(Post + "Content-Length: 10\r\n\r\nabc")]
    [InlineData(Chunked + "3\r\nabc\r\n")]
    [InlineData(Chunked + "3\r\nabc\r\n0\r\n")]
    public async Task ABodyCutShortIsAnErrorAndNeverAnEnd(string request)
    {
        await using var rig = new HttpRig();
        using var client = new TcpClient("127.0.0.1", rig.Port);
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync(Encoding.Latin1.GetBytes(request));
        client.Client.Shutdown(SocketShutdown.Send);
        var reply = new StreamReader(stream, Encoding.Latin1);

        Assert.StartsWith("HTTP/1.1 400 ", await reply.ReadToEndAsync());
        Assert.Single(rig.BodyFailures);
    }

    [Fact]
    public async Task RequestsOnOneConnectionAreServedInTurn()
    {
        await using var rig = new HttpRig();
        string requests = "\r\n" + Chunked.Replace("chunked", "Chunked") + "3;name=\"v\"\r\nabc\r\n2 ;x\r\nde\r\n000\r\nx-checksum: c1\r\n\r\n"
            + Post + "Content-Length: 4\r\n\r\nwxyz"
            + "PROPFIND http://other:81/a%2Fb%20%C3%A9?q=%20 HTTP/1.1\r\nHost: x\r\n\r\n"
            + "LOCK /info HTTP/1.1\r\nHost: [::1]:8080\r\nConnection: close\r\n\r\n";
        (string reply, bool closed) = await rig.SendAsync(requests);

        Assert.True(closed);
        Assert.Contains("X-Trailer: c1", reply);
        Assert.Contains("\r\n\r\nabcde", reply);
        Assert.Contains("\r\n\r\nwxyz", reply);
        Assert.Contains("404 Not Found", reply);
        Assert.Contains("LOCK /info /info [::1]:8080", reply);
        Assert.Equal(4, rig.Requests);
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public void TheTargetIsKeptAsSentAndDecodedOnce()
    {
        HttpRequestTarget target = HttpRequestTarget.Parse("/a%252e/%2e%2e%2Fx+%C3%A9?b=%2F&c");
        Assert.Equal("/a%252e/%2e%2e%2Fx+%C3%A9", target.RawPath);
        Assert.Equal("/a%2e/../x+\u00e9", target.Path);
        Assert.Equal("b=%2F&c", target.RawQuery);
        Assert.Throws<PermissionDeniedException>(() => VirtualPath.Root.Resolve(HttpRequestTarget.Parse("/%2e%2e%2Fx").Path));

        target = HttpRequestTarget.Parse("HTTPS://h:1?x");
        Assert.Equal(("h:1", "/", "x"), (target.Authority, target.Path, target.RawQuery));
        Assert.False(HttpRequestTarget.TryParse("ftp://h/", out _));
        Assert.False(HttpRequestTarget.TryParse("http:///x", out _));
    }

    [Fact]
    public async Task OnlyAllowedHostNamesAreServed()
    {
        await using var rig = new HttpRig(allowedHosts: ["files.test"]);
        Assert.StartsWith("HTTP/1.1 200 ", (await rig.SendAsync("GET /info HTTP/1.1\r\nHost: FILES.test:8\r\n\r\n")).Reply);
        Assert.StartsWith("HTTP/1.1 421 ", (await rig.SendAsync(Get)).Reply);
        Assert.StartsWith("HTTP/1.1 421 ", (await rig.SendAsync("GET http://x/ HTTP/1.1\r\nHost: files.test\r\n\r\n")).Reply);
    }

    [Fact]
    public async Task ContinueIsSentOnlyWhenTheHandlerReads()
    {
        await using var rig = new HttpRig();
        using RawConnection accepted = await rig.ConnectAsync();
        await accepted.SendAsync(Post + "Content-Length: 3\r\nExpect: 100-continue\r\n\r\n");
        Assert.Equal("HTTP/1.1 100 Continue\r\n\r\n", (await accepted.ReadAsync()).Reply);
        await accepted.SendAsync("abc" + Get);
        (string reply, bool closed) = await accepted.ReadAsync();
        Assert.False(closed);
        Assert.Contains("\r\n\r\nabc", reply);
        Assert.Contains("GET /info", reply);

        (reply, closed) = await rig.SendAsync("PUT /refuse HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403 ", reply);
        Assert.Contains("Connection: close", reply);
        Assert.True(closed);
    }

    [Fact]
    public async Task UnreadBodiesAreDroppedUpToTheLimit()
    {
        await using var rig = new HttpRig(new TransferLimits { MaxUnreadBodyBytes = 10 });
        const string Refuse = "PUT /refuse HTTP/1.1\r\nHost: x\r\n";
        (string reply, bool closed) = await rig.SendAsync(Refuse + "Content-Length: 10\r\n\r\n0123456789" + Get);
        Assert.False(closed);
        Assert.Contains("GET /info", reply);

        (reply, closed) = await rig.SendAsync(Refuse + "Content-Length: 11\r\n\r\n0123456789a" + Get);
        Assert.True(closed);
        Assert.Contains("Connection: close", reply);
        Assert.DoesNotContain("GET /info", reply);

        // A handler that stopped part way through a long body says that the connection is closing.
        (reply, closed) = await rig.SendAsync("POST /part HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nabc");
        Assert.Contains("Connection: close", reply);
        Assert.True(closed);

        (reply, closed) = await rig.SendAsync(Refuse + "Transfer-Encoding: chunked\r\n\r\nb\r\n0123456789a\r\n0\r\n\r\n" + Get);
        Assert.True(closed);
        Assert.DoesNotContain("GET /info", reply);
    }

    [Fact]
    public async Task ResponsesAreFramedByTheServer()
    {
        await using var rig = new HttpRig();
        (string reply, _) = await rig.SendAsync("GET /chunked HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.Contains("Transfer-Encoding: chunked", reply);
        Assert.EndsWith("\r\n\r\n6\r\nhello \r\n5\r\nworld\r\n0\r\nx-checksum: abc\r\n\r\n", reply);

        (reply, bool closed) = await rig.SendAsync("GET /chunked HTTP/1.0\r\n\r\n");
        Assert.True(closed);
        Assert.EndsWith("\r\n\r\nhello world", reply);

        (reply, closed) = await rig.SendAsync("HEAD /range HTTP/1.1\r\nHost: x\r\n\r\n" + Get);
        Assert.Contains($"Content-Length: {HttpRig.Content.Length}\r\n\r\nHTTP/1.1 200", reply);

        (reply, _) = await rig.SendAsync("GET /inject HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.DoesNotContain("Set-Cookie", reply);
        Assert.DoesNotContain("Transfer-Encoding", reply);
        Assert.DoesNotContain("999", reply);
        Assert.EndsWith("Content-Length: 2\r\n\r\nok", reply);
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task FailuresBecomeStatusesBeforeTheResponseAndACutAfter()
    {
        await using var rig = new HttpRig();
        (string reply, bool closed) = await rig.SendAsync(
            "GET /throw?notfound HTTP/1.1\r\nHost: x\r\n\r\nGET /throw?quota HTTP/1.1\r\nHost: x\r\n\r\n"
            + "GET /throw?storage HTTP/1.1\r\nHost: x\r\n\r\nGET /throw HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.False(closed);
        Assert.Equal(["404", "507", "502", "500"], reply.Split("HTTP/1.1 ").Skip(1).Select(r => r[..3]));
        Assert.DoesNotContain("test failure", reply);
        Assert.Equal(2, rig.Errors.Count);

        (reply, closed) = await rig.SendAsync("GET /fail-midway HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.True(closed);
        Assert.DoesNotContain("\r\n0\r\n", reply);

        (reply, closed) = await rig.SendAsync("GET /short HTTP/1.1\r\nHost: x\r\n\r\n");
        Assert.True(closed);
        Assert.True(reply.Length == 0 || reply.Contains("Content-Length: 100", StringComparison.Ordinal));
    }

    [Fact]
    public async Task SlowAndSilentPeersAreDroppedWithinTheirLimits()
    {
        var limits = new TransferLimits
        {
            RequestHeaderTimeout = TimeSpan.FromSeconds(1),
            RequestBodyGracePeriod = TimeSpan.FromSeconds(1),
            MinRequestBodyBytesPerSecond = 1000,
            IdleTimeout = TimeSpan.FromSeconds(3),
        };
        await using var rig = new HttpRig(limits);

        // A header that trickles: each byte arrives in time, the whole does not.
        using RawConnection header = await rig.ConnectAsync();
        await AssertDroppedAsync(header, "GET /info HTTP/1.1\r\nHost: x\r\nX: ", "HTTP/1.1 408 ", 0.8, 2.5);

        using RawConnection body = await rig.ConnectAsync();
        await AssertDroppedAsync(body, Post + "Content-Length: 1000\r\n\r\n", "HTTP/1.1 408 ", 0.8, 2.5);

        using RawConnection silent = await rig.ConnectAsync();
        var clock = Stopwatch.StartNew();
        Assert.Equal(("", true), await silent.ReadAsync(5000));
        Assert.InRange(clock.Elapsed.TotalSeconds, 0.8, 2.5);

        using RawConnection idle = await rig.ConnectAsync();
        await idle.SendAsync(Get);
        await idle.ReadAsync(2000, until: " x");
        clock.Restart();
        Assert.Equal(("", true), await idle.ReadAsync(6000));
        Assert.InRange(clock.Elapsed.TotalSeconds, 2.5, 4.5);
    }

    [Fact]
    public async Task AStalledTLSHandshakeIsDropped()
    {
        using var tls = new TlsSettings(HttpRig.SelfSigned("server"));
        await using var rig = new HttpRig(new TransferLimits { LoginTimeout = TimeSpan.FromSeconds(1) }, tls);
        using RawConnection connection = await rig.ConnectAsync();
        await connection.SendAsync("\u0016\u0003\u0001");
        var clock = Stopwatch.StartNew();

        Assert.Equal(("", true), await connection.ReadAsync(5000));
        Assert.InRange(clock.Elapsed.TotalSeconds, 0.8, 2.5);
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task SlowPeersOverTlsAreToldAndDropped()
    {
        using var tls = new TlsSettings(HttpRig.SelfSigned("server"));
        var limits = new TransferLimits { RequestHeaderTimeout = TimeSpan.FromSeconds(1), RequestBodyGracePeriod = TimeSpan.FromSeconds(1) };
        await using var rig = new HttpRig(limits, tls);
        foreach (string start in new[] { "GET /info HTTP/1.1\r\n", Post + "Content-Length: 10\r\n\r\nabc" })
        {
            using var client = new TcpClient("127.0.0.1", rig.Port);
            using var secured = new SslStream(
                client.GetStream(), false, (_, presented, _, _) => presented!.GetCertHashString() == tls.Certificate.Thumbprint);
            await secured.AuthenticateAsClientAsync("localhost");
            await secured.WriteAsync(Encoding.Latin1.GetBytes(start));
            using var reply = new StreamReader(secured, Encoding.Latin1);

            Assert.StartsWith("HTTP/1.1 408 ", await reply.ReadToEndAsync().WaitAsync(TimeSpan.FromSeconds(6)));
        }
    }

    [Fact]
    public async Task ConnectionsOverTheLimitAreClosed()
    {
        await using var rig = new HttpRig(new TransferLimits { MaxConnectionsPerAddress = 1 });
        // A connection that has made no request yet is not given up for another.
        using RawConnection first = await rig.ConnectAsync();
        using RawConnection second = await rig.ConnectAsync();

        Assert.Equal(("", true), await second.ReadAsync(3000));
        await first.SendAsync(Get);
        Assert.StartsWith("HTTP/1.1 200 ", (await first.ReadAsync(2000, until: " x")).Reply, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StoppingClosesIdleConnectionsAndLetsRequestsFinish()
    {
        var release = new TaskCompletionSource();
        var started = new TaskCompletionSource();
        var rig = new HttpRig(handler: async exchange =>
        {
            if (exchange.Target.Path == "/slow")
            {
                started.SetResult();
                await release.Task;
            }

            await HttpRig.TextAsync(exchange, "done");
        });
        using RawConnection idle = await rig.ConnectAsync();
        await idle.SendAsync(Get);
        await idle.ReadAsync(2000, until: "done");
        using RawConnection busy = await rig.ConnectAsync();
        await busy.SendAsync("GET /slow HTTP/1.1\r\nHost: x\r\n\r\n");
        await started.Task;

        Task stop = rig.Server.StopAsync();
        Assert.Equal(("", true), await idle.ReadAsync(3000));
        Assert.False(stop.IsCompleted);
        release.SetResult();
        (string reply, bool closed) = await busy.ReadAsync(3000);

        Assert.Contains("Connection: close", reply);
        Assert.EndsWith("done", reply);
        Assert.True(closed);
        await stop.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task CancellingAStopCutsOffWhatIsLeft()
    {
        var started = new TaskCompletionSource();
        var rig = new HttpRig(handler: async exchange =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, exchange.Aborted);
        });
        using RawConnection connection = await rig.ConnectAsync();
        await connection.SendAsync(Get);
        await started.Task;
        using var now = new CancellationTokenSource(100);

        await rig.Server.StopAsync(now.Token).WaitAsync(TimeSpan.FromSeconds(8));
        Assert.Equal(("", true), await connection.ReadAsync(3000));
    }

    private static async Task AssertDroppedAsync(RawConnection connection, string start, string reply, double atLeast, double atMost)
    {
        var clock = Stopwatch.StartNew();
        await connection.SendAsync(start);
        using var stop = new CancellationTokenSource();
        Task trickle = Task.Run(async () =>
        {
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    await Task.Delay(200, stop.Token);
                    await connection.SendAsync("a");
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException)
            {
            }
        });
        (string received, bool closed) = await connection.ReadAsync(5000, until: "\r\n\r\n");
        double elapsed = clock.Elapsed.TotalSeconds;
        await stop.CancelAsync();
        await trickle;

        Assert.StartsWith(reply, received);
        Assert.InRange(elapsed, atLeast, atMost);
    }
}
