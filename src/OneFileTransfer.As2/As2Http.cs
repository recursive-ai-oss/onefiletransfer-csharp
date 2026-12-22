using System.Net;
using System.Net.Http;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>What the two directions of the transport share: posting over HttpClient and when to try again.</summary>
internal static class As2Http
{
    public static HttpClient Client(HttpMessageHandler? handler) =>
        handler is null
            // A redirect would send the body somewhere the partner profile does not name.
            ? new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { Timeout = Timeout.InfiniteTimeSpan }
            : new HttpClient(handler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };

    // RFC 4130 §5.3.3: the angle brackets are not part of the value.
    public static string Key(string messageId) => messageId.Trim().Trim('<', '>');

    public static async Task<HttpResponseMessage> PostAsync(
        HttpClient client, Uri url, As2Headers headers, Stream body, CancellationToken cancellationToken)
    {
        body.Position = 0;
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ResendableContent(body) };
        foreach ((string name, string value) in headers)
        {
            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!request.Headers.TryAddWithoutValidation(name, value))
            {
                request.Content.Headers.TryAddWithoutValidation(name, value);
            }
        }

        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
    }

    public static As2Headers Headers(HttpResponseMessage response)
    {
        var headers = new As2Headers();
        foreach (var field in response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated))
        {
            foreach (string value in field.Value)
            {
                // A field As2Headers will not carry is no use to us either.
                if (!value.Any(static c => char.IsControl(c) && c != '\t'))
                {
                    headers.Add(field.Key, value);
                }
            }
        }

        return headers;
    }

    /// <summary>Whether the same request may succeed later.</summary>
    public static bool IsTransient(HttpStatusCode status) =>
        status is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests || (int)status >= 500;

    // A failure to reach the peer, or to read all of its answer (RFC 4130 §5.5). Cancellation by the caller is not one.
    public static bool IsTransient(Exception error, CancellationToken caller) =>
        !caller.IsCancellationRequested && error is HttpRequestException or IOException or OperationCanceledException;

    public static TimeSpan Delay(int attempt, TimeSpan first, TimeSpan most) =>
        TimeSpan.FromTicks((long)Math.Min(first.Ticks * Math.Pow(2, attempt - 1), most.Ticks));

    // HttpContent disposes a stream it is given; this one is sent again.
    private sealed class ResendableContent(Stream body) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => body.CopyToAsync(stream);

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) =>
            body.CopyToAsync(stream, cancellationToken);

        protected override bool TryComputeLength(out long length)
        {
            length = body.Length;
            return true;
        }
    }
}
