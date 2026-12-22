using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;

namespace OneFileTransfer.Tests;

/// <summary>A server on a free loopback port with a handler that has one behaviour per path.</summary>
internal sealed class HttpRig : IAsyncDisposable
{
    public const string Content = "0123456789abcdefghijklmnopqrstuvwxyz";

    public HttpRig(
        TransferLimits? limits = null, TlsSettings? tls = null, HttpHandler? handler = null, IReadOnlyCollection<string>? allowedHosts = null)
    {
        Rig = new Rig(limits);
        Host = Rig.Host;
        Server = HttpServer.Listen(new HttpServerSettings
        {
            Host = Host,
            Handler = handler ?? HandleAsync,
            EndPoint = new IPEndPoint(IPAddress.Loopback, 0),
            Tls = tls,
            AllowedHosts = allowedHosts,
            OnError = Errors.Add,
        });
    }

    public Rig Rig { get; }

    public TransferHost Host { get; }

    public HttpServer Server { get; }

    public List<Exception> Errors { get; } = [];

    /// <summary>Set when a handler's read of a request body fails.</summary>
    public List<TransferProtocolException> BodyFailures { get; } = [];

    public int Requests;

    public int Port => Server.LocalEndPoint.Port;

    public ValueTask DisposeAsync() => Server.DisposeAsync();

    public async Task<RawConnection> ConnectAsync()
    {
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, Port);
        return new RawConnection(client);
    }

    /// <summary>Sends bytes on a new connection and reads until the server closes it or falls quiet.</summary>
    public async Task<(string Reply, bool Closed)> SendAsync(string request)
    {
        using RawConnection connection = await ConnectAsync();
        await connection.SendAsync(request);
        return await connection.ReadAsync();
    }

    public static X509Certificate2 SelfSigned(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + name, key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }

    private async Task HandleAsync(HttpExchange exchange)
    {
        Interlocked.Increment(ref Requests);
        try
        {
            await RouteAsync(exchange);
        }
        catch (TransferProtocolException e)
        {
            BodyFailures.Add(e);
            throw;
        }
    }

    private static async Task RouteAsync(HttpExchange exchange)
    {
        CancellationToken aborted = exchange.Aborted;
        switch (exchange.Target.Path)
        {
            case "/echo":
                var body = new MemoryStream();
                await exchange.RequestBody.CopyToAsync(body, aborted);
                exchange.ResponseHeaders["X-Trailer"] = exchange.RequestTrailers["x-checksum"] ?? "none";
                exchange.ResponseContentLength = body.Length;
                await exchange.ResponseBody.WriteAsync(body.ToArray(), aborted);
                break;
            case "/count":
                byte[] buffer = new byte[64 * 1024];
                long total = 0;
                int read;
                while ((read = await exchange.RequestBody.ReadAsync(buffer, aborted)) > 0)
                {
                    total += read;
                }

                await TextAsync(exchange, total.ToString(System.Globalization.CultureInfo.InvariantCulture));
                break;
            case "/part":
                _ = await exchange.RequestBody.ReadAsync(new byte[1], aborted);
                exchange.StatusCode = 413;
                break;
            case "/refuse":
                exchange.StatusCode = 403;
                break;
            case "/info":
                await TextAsync(exchange, $"{exchange.Method} {exchange.Target.Raw} {exchange.Target.Path} {exchange.Host}");
                break;
            case "/range":
                switch (HttpRange.Evaluate(exchange.RequestHeaders["Range"], Content.Length, out HttpRange range))
                {
                    case RangeOutcome.Partial:
                        exchange.StatusCode = 206;
                        exchange.ResponseHeaders["Content-Range"] = range.ToContentRange(Content.Length);
                        await TextAsync(exchange, Content.Substring((int)range.Offset, (int)range.Length));
                        break;
                    case RangeOutcome.Unsatisfiable:
                        exchange.StatusCode = 416;
                        exchange.ResponseHeaders["Content-Range"] = $"bytes */{Content.Length}";
                        break;
                    default:
                        await TextAsync(exchange, Content);
                        break;
                }

                break;
            case "/chunked":
                await exchange.ResponseBody.WriteAsync("hello "u8.ToArray(), aborted);
                await exchange.ResponseBody.FlushAsync(aborted);
                await exchange.ResponseBody.WriteAsync("world"u8.ToArray(), aborted);
                exchange.ResponseTrailers.Add("x-checksum", "abc");
                break;
            case "/short":
                exchange.ResponseContentLength = 100;
                await exchange.ResponseBody.WriteAsync("only this"u8.ToArray(), aborted);
                break;
            case "/fail-midway":
                await exchange.ResponseBody.WriteAsync("part"u8.ToArray(), aborted);
                await exchange.ResponseBody.FlushAsync(aborted);
                throw new RemoteStorageException();
            case "/throw":
                throw exchange.Target.RawQuery switch
                {
                    "notfound" => new PathNotFoundException(),
                    "quota" => new QuotaExceededException(),
                    "storage" => new RemoteStorageException() { ReplyCode = 403 },
                    _ => new InvalidOperationException("test failure"),
                };
            case "/inject":
                Assert.Throws<ArgumentException>(() => exchange.ResponseHeaders["X-A"] = "a\r\nSet-Cookie: x");
                Assert.Throws<ArgumentException>(() => exchange.ResponseHeaders.Add("X-A: b\r\nX", "a"));
                Assert.Throws<ArgumentException>(() => exchange.ResponseHeaders.Add("X-A", "a\nb"));
                Assert.Throws<ArgumentException>(() => exchange.ResponseTrailers.Add("X-A", "a\0"));
                exchange.ResponseHeaders["Transfer-Encoding"] = "chunked";
                exchange.ResponseHeaders["Content-Length"] = "999";
                await TextAsync(exchange, "ok");
                break;
            default:
                exchange.StatusCode = 404;
                break;
        }
    }

    public static async Task TextAsync(HttpExchange exchange, string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        exchange.ResponseContentLength = bytes.Length;
        await exchange.ResponseBody.WriteAsync(bytes, exchange.Aborted);
    }
}

internal sealed class RawConnection(TcpClient client) : IDisposable
{
    private readonly NetworkStream _stream = client.GetStream();

    public async Task SendAsync(string text) => await _stream.WriteAsync(Encoding.Latin1.GetBytes(text));

    /// <summary>
    /// Reads until the server closes, or nothing arrives for <paramref name="quiet"/> milliseconds. By default that is 700, but
    /// 10 seconds for the first byte, which on a busy machine can be slow to come.
    /// </summary>
    public async Task<(string Reply, bool Closed)> ReadAsync(int? quiet = null, string? until = null)
    {
        var reply = new StringBuilder();
        byte[] buffer = new byte[4096];
        while (until is null || !reply.ToString().Contains(until, StringComparison.Ordinal))
        {
            using var limit = new CancellationTokenSource(quiet ?? (reply.Length == 0 ? 10_000 : 700));
            try
            {
                int read = await _stream.ReadAsync(buffer, limit.Token);
                if (read == 0)
                {
                    return (reply.ToString(), true);
                }

                reply.Append(Encoding.Latin1.GetString(buffer, 0, read));
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (IOException)
            {
                return (reply.ToString(), true);
            }
        }

        return (reply.ToString(), false);
    }

    public void Dispose() => client.Dispose();
}
