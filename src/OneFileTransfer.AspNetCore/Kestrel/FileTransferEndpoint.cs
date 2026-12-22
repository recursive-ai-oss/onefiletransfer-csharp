using System;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;
using RecursiveAI.OneFileTransfer.AspNetCore.Logging;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Kestrel;

/// <summary>One mapped protocol: does for its handler what our own HTTP server does around one.</summary>
internal sealed class FileTransferEndpoint(
    FileTransferRuntime runtime, string protocol, HttpHandler handler, string prefix, string? pathBase)
{
    public async Task InvokeAsync(HttpContext context)
    {
        TransferLimits limits = runtime.Host.Limits;
        ApplyBodyLimits(context, limits);

        // Parsed from the target as it was sent: HttpRequest.Path is decoded and has its dot segments removed, so it is neither
        // what a signature covers nor safe to check a path by.
        string raw = context.Features.Get<IHttpRequestFeature>()?.RawTarget ?? "";
        if (!HttpRequestTarget.TryParse(raw, out HttpRequestTarget? target)
            || KestrelExchange.CopyHeaders(context.Request.Headers, runtime.RequestHeaderEncoding) is not { } headers)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        string servedUnder = context.Request.PathBase.Value ?? "";
        string expected = pathBase ?? servedUnder + prefix;
        if (servedUnder.Length != 0 && !IsUnder(expected, servedUnder))
        {
            FileTransferLog.PathBaseMismatch(runtime.Logger, protocol, servedUnder);
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        // The route matched a normalized path. The handler gets the path as sent, so that one has to be under the mapping too,
        // or a request such as /files/../other would be routed here by one path and served by another.
        if (target.Path != "*" && !IsUnder(target.Path, expected))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        using var exchange = new KestrelExchange(context, target, headers, limits);
        IDisposable admitted;
        try
        {
            // A request in progress counts against the connection limits; idle connections are the web server's business.
            admitted = runtime.Host.OpenConnection(exchange.CreateTransferConnection(protocol));
        }
        catch (LimitExceededException)
        {
            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers.RetryAfter = "1";
            return;
        }

        using (admitted)
        {
            await ServeAsync(context, exchange).ConfigureAwait(false);
        }
    }

    private static bool IsUnder(string path, string directory) =>
        directory.Length == 0
        || (path.StartsWith(directory, StringComparison.Ordinal) && (path.Length == directory.Length || path[directory.Length] == '/'));

    // Our limits in place of the web server's: storage limits the size of a file, so the 30 MB default must not.
    private static void ApplyBodyLimits(HttpContext context, TransferLimits limits)
    {
        if (context.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } size)
        {
            size.MaxRequestBodySize = null;
        }

        // Kestrel offers a rate per request on HTTP/1 only; HTTP/2 and HTTP/3 keep the server-wide one.
        if ((HttpProtocol.IsHttp11(context.Request.Protocol) || HttpProtocol.IsHttp10(context.Request.Protocol))
            && context.Features.Get<IHttpMinRequestBodyDataRateFeature>() is { } rate)
        {
            rate.MinDataRate = limits.MinRequestBodyBytesPerSecond > 0
                ? new MinDataRate(limits.MinRequestBodyBytesPerSecond, TimeSpan.FromSeconds(Math.Max(2, limits.RequestBodyGracePeriod.TotalSeconds)))
                : null;
        }
    }

    // A handler's failure is answered here, never by the application's error pages, which may show what it says.
    private async Task ServeAsync(HttpContext context, KestrelExchange exchange)
    {
        try
        {
            await handler(exchange).ConfigureAwait(false);
            if (!await exchange.CompleteAsync().ConfigureAwait(false))
            {
                FileTransferLog.RequestFailed(
                    runtime.Logger, new InvalidOperationException("The handler wrote less than the Content-Length it declared."), protocol);
            }
        }
        catch (Exception e)
        {
            if (context.RequestAborted.IsCancellationRequested)
            {
                context.Abort();
                return;
            }

            // A failed body is the peer's doing and has its own status, whatever the handler made of it.
            Exception cause = exchange.BodyFailure ?? e;
            int status = HttpStatus.FromException(cause);
            if (status is 500 or 502)
            {
                FileTransferLog.RequestFailed(runtime.Logger, cause, protocol);
            }

            if (exchange.ResponseStarted)
            {
                context.Abort();
                return;
            }

            exchange.Reset(status, cause);
            await exchange.CompleteAsync().ConfigureAwait(false);
        }
    }
}
