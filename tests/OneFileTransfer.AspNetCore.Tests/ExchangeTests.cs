using System.Net;
using System.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.AspNetCore;
using RecursiveAI.OneFileTransfer.AspNetCore.Kestrel;
using RecursiveAI.OneFileTransfer.Http;

namespace OneFileTransfer.AspNetCore.Tests;

public class ExchangeTests
{
    private static Task<Rig> StartAsync(HttpHandler handler) => Rig.StartAsync(app =>
    {
        var endpoint = new FileTransferEndpoint(app.Services.GetRequiredService<FileTransferRuntime>(), "test", handler, "", null);
        app.Map("/{**path}", (RequestDelegate)endpoint.InvokeAsync);
    });

    [Fact]
    public async Task TrailersPassInBothDirectionsOverHTTP2()
    {
        await using Rig rig = await StartAsync(async exchange =>
        {
            Assert.Empty(exchange.RequestTrailers);
            await exchange.RequestBody.CopyToAsync(Stream.Null);
            Assert.True(exchange.SupportsResponseTrailers);
            exchange.ResponseHeaders["x-echo"] = exchange.RequestTrailers["x-sent"];
            await exchange.ResponseBody.WriteAsync("body"u8.ToArray());
            exchange.ResponseTrailers["x-after"] = "done";
        });
        using HttpClient http = Rig.Client(HttpVersion.Version20);
        using var request = new HttpRequestMessage(HttpMethod.Post, rig.Https) { Content = new ByteArrayContent([1, 2, 3]) };
        using HttpResponseMessage response = await http.SendAsync(request);
        Assert.Equal("body", await response.Content.ReadAsStringAsync());
        Assert.Equal("done", response.TrailingHeaders.GetValues("x-after").Single());
    }

    [Fact]
    public async Task RequestTrailersOfAChunkedBodyAreReadOverHTTP11()
    {
        await using Rig rig = await StartAsync(async exchange =>
        {
            await exchange.RequestBody.CopyToAsync(Stream.Null);
            exchange.ResponseHeaders["x-echo"] = exchange.RequestTrailers["x-sent"];
            exchange.ResponseHeaders["x-length"] = exchange.RequestContentLength?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "chunked";

            // Kestrel sends no trailers on HTTP/1.1, and says so.
            Assert.False(exchange.SupportsResponseTrailers);
        });
        string reply = await rig.SendRawAsync(
            "POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTrailer: x-sent\r\nConnection: close\r\n\r\n"
            + "3\r\nabc\r\n0\r\nx-sent: later\r\n\r\n");
        Assert.Contains("x-echo: later", reply, StringComparison.Ordinal);
        Assert.Contains("x-length: chunked", reply, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HeaderBytesAndTheRawTargetReachTheHandlerAsSent()
    {
        string? target = null, value = null;
        await using Rig rig = await StartAsync(exchange =>
        {
            target = exchange.Target.Raw;
            value = exchange.RequestHeaders["x-amz-meta-name"];
            exchange.ResponseHeaders["x-amz-meta-name"] = value;
            return Task.CompletedTask;
        });
        string utf8 = Encoding.Latin1.GetString("caf\u00e9"u8);
        string reply = await rig.SendRawAsync(
            $"GET /a//b/./%7e%2F?x=%20&y HTTP/1.1\r\nHost: localhost\r\nx-amz-meta-name: {utf8}\r\nConnection: close\r\n\r\n");
        Assert.Equal("/a//b/./%7e%2F?x=%20&y", target);
        Assert.Equal(utf8, value);
        Assert.Contains("x-amz-meta-name: " + utf8, reply, StringComparison.Ordinal);
    }

    [Fact]
    public async Task HeaderBytesThatAreNotUtf8AreRefusedByTheWebServer()
    {
        bool served = false;
        await using Rig rig = await StartAsync(exchange =>
        {
            served = true;
            return Task.CompletedTask;
        });
        string reply = await rig.SendRawAsync("GET / HTTP/1.1\r\nHost: localhost\r\nx-note: caf\u00e9\r\nConnection: close\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 400 ", reply, StringComparison.Ordinal);
        Assert.False(served);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailureIsAnsweredOrCutsTheConnectionAndIsLogged(bool started)
    {
        await using Rig rig = await StartAsync(async exchange =>
        {
            if (started)
            {
                await exchange.ResponseBody.WriteAsync("part"u8.ToArray());
                await exchange.ResponseBody.FlushAsync();

                // A reset can overtake what was sent just before it.
                await Task.Delay(300);
            }

            throw new InvalidOperationException("a detail for the log only");
        });
        string reply = await rig.SendRawAsync("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        Assert.StartsWith(started ? "HTTP/1.1 200 " : "HTTP/1.1 500 ", reply, StringComparison.Ordinal);
        Assert.DoesNotContain("a detail", reply, StringComparison.Ordinal);

        // No last chunk: the client cannot take what it got for the whole body.
        Assert.DoesNotContain("\r\n0\r\n\r\n", reply, StringComparison.Ordinal);
        await HostingTests.WaitForAsync(() => rig.Logs.Entries.Any(e => e.Id.Id == 1100 && e.Error is InvalidOperationException));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndingAUsersSessionsDropsTheRequest(bool http2)
    {
        await using Rig rig = await Rig.StartAsync(app => app.MapWebDav("/dav"));
        using HttpClient http = Rig.Client(http2 ? HttpVersion.Version20 : HttpVersion.Version11);
        Task<HttpResponseMessage> sending = http.PutAsync(new Uri(rig.Https, "/dav/f"), new UnfinishedContent(), TestContext.Current.CancellationToken);
        TransferHost host = rig.App.Services.GetRequiredService<TransferHost>();

        // Until the request has logged in there is nothing to end.
        await HostingTests.WaitForAsync(() => rig.Logs.Entries.Any(e => e.Id.Id == 1001));
        Assert.Equal(1, await host.EndSessionsAsync("alice", TestContext.Current.CancellationToken));

        await Assert.ThrowsAnyAsync<Exception>(() => sending.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));
        Assert.Empty(rig.Uploaded);
        Assert.False(File.Exists(rig.FilePath("f")));
    }

    // Sends the head and part of the body, then nothing more until the request is over.
    private sealed class UnfinishedContent : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            await stream.WriteAsync("partial"u8.ToArray(), cancellationToken);
            await stream.FlushAsync(cancellationToken);
            await Task.Delay(TimeSpan.FromSeconds(30), cancellationToken);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 100;
            return true;
        }
    }
}
