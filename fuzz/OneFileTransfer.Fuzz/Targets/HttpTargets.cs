using System.Globalization;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Http;

namespace OneFileTransfer.Fuzz;

internal static class HttpTargets
{
    private static (HttpServer Server, Sandbox Sandbox)? _running;

    public static IEnumerable<FuzzTarget> All =>
    [
        new("http-fields", Fields, FieldSeeds),
        new("http-server", Server, ServerSeeds),
    ];

    private static IEnumerable<byte[]> FieldSeeds() => ((string[])[
        "/a/b%20c?x=1&y=%2F", "bytes=0-10", "bytes=-5", "W/\"abc\", \"d\"", "Sun, 06 Nov 1994 08:49:37 GMT", "Basic YWxpY2U6c2VjcmV0",
        "GET /a HTTP/1.1", "1a;name=value", "*",
    ]).Select(Fuzzing.Bytes);

    // The request line, the chunk size line and the field values handlers read.
    private static void Fields(byte[] data)
    {
        string text = Encoding.Latin1.GetString(data);
        if (HttpRequestTarget.TryParse(text, out HttpRequestTarget? target))
        {
            Fuzzing.Require(!target.Path.Contains('\0', StringComparison.Ordinal), "NUL in a path");
            Fuzzing.Require(HttpRequestTarget.TryParse(target.Raw, out HttpRequestTarget? again) && again.Path == target.Path, "a target reads differently twice");
        }

        Fuzzing.Typed(() => Http1RequestHead.ParseRequestLine(data));
        Fuzzing.Typed(() => Fuzzing.Require(Http1RequestBody.ParseChunkSize(data) >= 0, "a negative chunk size"));
        foreach (long length in ((long[])[ 0L, 1, 1000, long.MaxValue ]))
        {
            if (HttpRange.Evaluate(text, length, out HttpRange range) == RangeOutcome.Partial)
            {
                Fuzzing.Require(range.Offset >= 0 && range.Length > 0 && range.Length <= length - range.Offset, "a range outside the file");
            }
        }

        if (HttpEntityTag.TryParseList(text, out IReadOnlyList<HttpEntityTag> tags) && tags.Count > 0)
        {
            Fuzzing.Require(
                HttpEntityTag.TryParseList(string.Join(", ", tags), out IReadOnlyList<HttpEntityTag> again) && again.SequenceEqual(tags),
                "entity tags do not read back");
        }

        if (HttpDate.TryParse(text, out DateTimeOffset date))
        {
            Fuzzing.Require(HttpDate.TryParse(HttpDate.Format(date), out DateTimeOffset again) && again.ToUnixTimeSeconds() == date.ToUnixTimeSeconds(), "a date does not read back");
        }

        HttpBasicAuthentication.TryDecode(text, out _, out _);
    }

    private static IEnumerable<byte[]> ServerSeeds() => ((string[])[
        "GET /a?b=c HTTP/1.1\r\nHost: x\r\nRange: bytes=0-3\r\n\r\nHEAD /d HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        "PUT /f HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhelloGET / HTTP/1.1\r\nHost: x\r\n\r\n",
        "POST /chunked HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;e=1\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\nGET /after HTTP/1.1\r\nHost: x\r\n\r\n",
        "OPTIONS * HTTP/1.0\r\nConnection: keep-alive\r\nAuthorization: Basic YTpi\r\nIf-Match: \"a\", W/\"b\"\r\n\r\n",
        "PUT /unread HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nbodyGET /a HTTP/1.1\r\nHost: x\r\n\r\n",
    ]).Select(Fuzzing.Bytes);

    // A connection: pipelined requests, bodies and trailers, through the server's own parser.
    private static void Server(byte[] data)
    {
        (HttpServer server, Sandbox sandbox) = _running ??= Start();
        byte[] reply = Loopback.Exchange(server.LocalEndPoint, data);
        Fuzzing.Require(reply.Length == 0 || reply.AsSpan().StartsWith("HTTP/1.1 "u8), "not an HTTP reply");
        sandbox.Check();
    }

    private static (HttpServer, Sandbox) Start()
    {
        var sandbox = new Sandbox(Sandbox.Limits with { MaxConnections = 100_000, MaxConnectionsPerAddress = 100_000 });
        var server = HttpServer.Listen(new HttpServerSettings
        {
            Host = sandbox.Host,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Handler = Handle,
            OnError = sandbox.Report,
        });
        return (server, sandbox);
    }

    private static async Task Handle(HttpExchange exchange)
    {
        Fuzzing.Require(exchange.Target.Path == "*" || exchange.Target.Path.StartsWith('/'), "a relative path reached the handler");

        // Left unread, so that the server has to deal with the rest of the body itself.
        var body = new MemoryStream();
        if (!exchange.Target.Path.Contains("unread", StringComparison.Ordinal))
        {
            byte[] buffer = new byte[1024];
            int read;
            while (body.Length < Fuzzing.MaxInputBytes && (read = await exchange.RequestBody.ReadAsync(buffer)) > 0)
            {
                body.Write(buffer, 0, read);
            }

            _ = exchange.RequestTrailers["X-Sum"];
        }

        exchange.StatusCode = 200;
        exchange.ResponseHeaders.Add("X-Method", exchange.Method);
        if (!exchange.Target.Path.Contains("chunk", StringComparison.Ordinal))
        {
            exchange.ResponseContentLength = body.Length;
        }

        if (exchange.Method != "HEAD")
        {
            await exchange.ResponseBody.WriteAsync(body.ToArray());
        }
    }
}

internal static class Loopback
{
    public static TcpClient Connect(IPEndPoint server)
    {
        var client = new TcpClient(server.AddressFamily) { NoDelay = true };
        client.Connect(server);

        // Reset on close, so that a campaign does not run out of ports.
        client.LingerState = new LingerOption(true, 0);
        return client;
    }

    // Sends everything, closes the sending side and returns what comes back until the server closes.
    public static byte[] Exchange(IPEndPoint server, byte[] request) => Fuzzing.Wait(Task.Run(async () =>
    {
        using TcpClient client = Connect(server);
        NetworkStream stream = client.GetStream();
        var reply = new MemoryStream();
        Task reading = Task.Run(async () =>
        {
            byte[] buffer = new byte[4096];
            int read;
            try
            {
                while ((read = await stream.ReadAsync(buffer)) > 0)
                {
                    Fuzzing.Require(reply.Length < 4 << 20, "a reply without bound");
                    reply.Write(buffer, 0, read);
                }
            }
            catch (IOException)
            {
            }
        });
        try
        {
            await stream.WriteAsync(request);
            client.Client.Shutdown(SocketShutdown.Send);
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
        }

        await reading;
        return reply.ToArray();
    }));
}
