using System.Net;
using System.Security.Cryptography.X509Certificates;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>
/// Serves one request. A failure it does not catch becomes a bare status reply if the response has not started (see
/// <see cref="HttpStatus.FromException"/>), and otherwise cuts the connection so the peer cannot take a partial body for a
/// whole one. Handlers run concurrently, one at a time per connection.
/// </summary>
public delegate Task HttpHandler(HttpExchange exchange);

/// <summary>
/// One request and its response: what a protocol handler sees, whichever server carries it. Bodies are streams that only
/// support asynchronous use. Do not keep the object or its streams after the handler returns.
/// </summary>
public abstract class HttpExchange
{
    /// <summary>The method token as sent; any method is passed through. Methods are case-sensitive.</summary>
    public abstract string Method { get; }

    /// <summary>The request target.</summary>
    public abstract HttpRequestTarget Target { get; }

    /// <summary>The request header fields as sent.</summary>
    public abstract HttpFields RequestHeaders { get; }

    /// <summary>The declared body length in bytes; 0 when there is no body, null when it is chunked.</summary>
    public abstract long? RequestContentLength { get; }

    /// <summary>
    /// The request body, without its transfer coding. It returns 0 only when the whole body has arrived; a body that is cut
    /// short, malformed or too slow throws instead. When the client sent <c>Expect: 100-continue</c>, the first read asks for
    /// the body: to refuse an upload, set the response without reading.
    /// </summary>
    /// <exception cref="TransferProtocolException">Thrown by reads; the reply code is 400 or 408.</exception>
    public abstract Stream RequestBody { get; }

    /// <summary>The request trailer fields. Empty until <see cref="RequestBody"/> has returned 0.</summary>
    public abstract HttpFields RequestTrailers { get; }

    /// <summary>The response status; 200 until set.</summary>
    /// <exception cref="InvalidOperationException">Set after the response started.</exception>
    public abstract int StatusCode { get; set; }

    /// <summary>
    /// The response header fields. The server writes <c>Date</c> and the framing fields itself and ignores any
    /// <c>Content-Length</c> or <c>Transfer-Encoding</c> set here. <c>Connection: close</c> closes after this response.
    /// </summary>
    public abstract HttpFields ResponseHeaders { get; }

    /// <summary>
    /// The response body length in bytes, or null (the default) to send it chunked. For HEAD, and for 304, the length the body
    /// would have had. Writing more than this throws; ending with less cuts the connection.
    /// </summary>
    /// <exception cref="InvalidOperationException">Set after the response started.</exception>
    public abstract long? ResponseContentLength { get; set; }

    /// <summary>
    /// The response body. The first write or flush sends the status and header fields. Writes may be buffered until
    /// <see cref="Stream.FlushAsync()"/> or the handler returns. For HEAD, what is written is dropped.
    /// </summary>
    public abstract Stream ResponseBody { get; }

    /// <summary>True once the status and header fields are fixed.</summary>
    public abstract bool ResponseStarted { get; }

    /// <summary>
    /// True when <see cref="ResponseTrailers"/> will be sent: the protocol allows it and <see cref="ResponseContentLength"/> is
    /// null.
    /// </summary>
    public abstract bool SupportsResponseTrailers { get; }

    /// <summary>Fields to send after the body; dropped unless <see cref="SupportsResponseTrailers"/>. Fill before returning.</summary>
    public abstract HttpFields ResponseTrailers { get; }

    /// <summary>The peer's address, if known.</summary>
    public abstract IPEndPoint? RemoteEndPoint { get; }

    /// <summary>The address the request arrived on, if known.</summary>
    public abstract IPEndPoint? LocalEndPoint { get; }

    /// <summary>True when the request came over TLS.</summary>
    public abstract bool IsEncrypted { get; }

    /// <summary>
    /// The certificate the client presented and the TLS settings accepted, or null. It proves possession of a key, not who the
    /// user is: log in with <see cref="Users.ClientCertificateCredential"/>. It belongs to the connection.
    /// </summary>
    public abstract X509Certificate2? ClientCertificate { get; }

    /// <summary>
    /// Cancelled when the connection fails or the server gives up waiting for the handler. A peer that leaves while nothing is
    /// being read or written is noticed at the next read or write.
    /// </summary>
    public abstract CancellationToken Aborted { get; }

    // Whether the peer has closed the connection, when the server behind the exchange can tell without cancelling Aborted.
    internal virtual bool IsGone() => false;

    // Drops the connection under the request, when the server behind the exchange can.
    internal virtual void Drop()
    {
    }

    /// <summary>The host the request was addressed to, with any port: the target's authority, else the Host field.</summary>
    public string? Host => Target.Authority ?? RequestHeaders["Host"];

    /// <summary>The connection facts to log in with, one per request.</summary>
    /// <param name="protocol">A short protocol name for audit events, such as <c>webdav</c>.</param>
    public TransferConnection CreateTransferConnection(string protocol) =>
        new(protocol, RemoteEndPoint, IsEncrypted) { IsRequestScoped = true, Drop = Drop, IsGone = IsGone, Forced = Forced };

    // Cancelled when our own server is forced down; never for another host, whose stop we cannot see.
    internal virtual CancellationToken Forced => default;

    /// <summary>
    /// Reads a request body that is a document, such as XML, into memory. A declared length over the limit is refused before
    /// the body is asked for.
    /// </summary>
    /// <param name="maxBytes">The limit, normally <see cref="Limits.TransferLimits.MaxRequestDocumentBytes"/>.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <exception cref="LimitExceededException">The body is larger; the reply code is 413.</exception>
    /// <exception cref="TransferProtocolException">The body is malformed, cut short or too slow.</exception>
    public async ValueTask<byte[]> ReadRequestDocumentAsync(int maxBytes, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        if (RequestContentLength > maxBytes)
        {
            throw TooLarge();
        }

        using var document = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while ((read = await RequestBody.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (document.Length + read > maxBytes)
            {
                throw TooLarge();
            }

            document.Write(buffer, 0, read);
        }

        return document.ToArray();

        static LimitExceededException TooLarge() => new("The request document is too large.") { ReplyCode = 413 };
    }
}
