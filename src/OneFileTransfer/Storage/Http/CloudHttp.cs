using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Stores;

/// <summary>How requests to a cloud storage service are retried.</summary>
public sealed record CloudRetrySettings
{
    /// <summary>Attempts in total for one request; 4. 1 turns retrying off.</summary>
    public int MaxAttempts { get; init; } = 4;

    /// <summary>The longest first wait; 200 ms. Each further one doubles, and the actual wait is random below it.</summary>
    public TimeSpan BaseDelay { get; init => field = Durations.Wait(value); } = TimeSpan.FromMilliseconds(200);

    /// <summary>The longest wait, also for a server's <c>Retry-After</c>; 20 seconds.</summary>
    public TimeSpan MaxDelay { get; init => field = Durations.Wait(value); } = TimeSpan.FromSeconds(20);

    /// <summary>
    /// How long one attempt may take to send its request and receive the reply, and how long a download may stall; 5 minutes.
    /// </summary>
    public TimeSpan AttemptTimeout { get; init => field = Durations.Wait(value); } = TimeSpan.FromMinutes(5);
}

/// <summary>What may safely be sent again.</summary>
internal enum RetryMode
{
    /// <summary>Sending it twice has the same effect as once, so any transient failure is retried.</summary>
    Idempotent,

    /// <summary>Only retried when the service said it did not process it (429 and 503).</summary>
    ThrottledOnly,
}

/// <summary>The outcome of one attempt that did not succeed.</summary>
/// <param name="Error">What to throw if this was the last attempt.</param>
/// <param name="Transient">Trying again may work.</param>
/// <param name="NotProcessed">The service certainly did not act on the request.</param>
internal sealed record CloudFailure(FileTransferException Error, bool Transient, bool NotProcessed = false)
{
    public TimeSpan? RetryAfter { get; init; }
}

/// <summary>A successful value or a failure.</summary>
internal readonly record struct CloudReply<T>(T? Value, CloudFailure? Failure = null)
{
    public static implicit operator CloudReply<T>(CloudFailure failure) => new(default, failure);
}

internal static class CloudReply
{
    public static CloudReply<T> Ok<T>(T value) => new(value);
}

/// <summary>
/// The HTTP and retry layer under the cloud storage clients. Requests are rebuilt, and so signed afresh, for every attempt.
/// Nothing from a request or response body, header or query string is put into an exception.
/// </summary>
internal sealed class CloudHttp
{
    private readonly HttpMessageInvoker _invoker;
    private readonly TimeProvider _time;

    public CloudHttp(HttpMessageHandler? handler, CloudRetrySettings retry, TimeProvider time)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(retry.MaxAttempts, 1, nameof(retry));
        _invoker = handler is null ? Shared.Invoker : new HttpMessageInvoker(handler, disposeHandler: false);
        Retry = retry;
        _time = time;
    }

    public CloudRetrySettings Retry { get; }

    /// <summary>
    /// Sends a request until <paramref name="read"/> accepts the response, or the failure is final. <paramref name="read"/> is
    /// told whether an earlier attempt may have taken effect. It owns the response only when it returns a value.
    /// </summary>
    public async ValueTask<T> SendAsync<T>(
        string operation,
        RetryMode mode,
        Func<CancellationToken, ValueTask<HttpRequestMessage>> create,
        Func<HttpResponseMessage, bool, CancellationToken, ValueTask<CloudReply<T>>> read,
        CancellationToken cancellationToken)
    {
        bool mayHaveHappened = false;
        for (int attempt = 1; ; attempt++)
        {
            CloudFailure failure;
            HttpResponseMessage? response = null;
            bool kept = false;
            using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                timeout.CancelAfter(Retry.AttemptTimeout);
                try
                {
                    using HttpRequestMessage request = await create(timeout.Token).ConfigureAwait(false);
                    response = await _invoker.SendAsync(request, timeout.Token).ConfigureAwait(false);
                    CloudReply<T> reply = await read(response, mayHaveHappened, timeout.Token).ConfigureAwait(false);
                    if (reply.Failure is null)
                    {
                        kept = true;
                        return reply.Value!;
                    }

                    failure = reply.Failure with { RetryAfter = reply.Failure.RetryAfter ?? RetryAfter(response) };
                }
                catch (Exception e) when (e is HttpRequestException or IOException
                    || (e is OperationCanceledException && !cancellationToken.IsCancellationRequested))
                {
                    // The message is not passed on: it can name the request URI.
                    string problem = e is HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError }
                        ? "the TLS handshake failed or the service's certificate was not accepted"
                        : "the service could not be reached or the connection broke";
                    failure = new CloudFailure(
                        new RemoteStorageException($"{operation} failed: {problem} ({e.GetType().Name})."),
                        Transient: true);
                }
                finally
                {
                    if (!kept)
                    {
                        response?.Dispose();
                    }
                }
            }

            bool retry = failure.Transient && attempt < Retry.MaxAttempts && (mode == RetryMode.Idempotent || failure.NotProcessed);
            if (!retry)
            {
                throw failure.Error;
            }

            mayHaveHappened |= !failure.NotProcessed;
            await Task.Delay(Delay(attempt, failure.RetryAfter), _time, cancellationToken).ConfigureAwait(false);
        }
    }

    public static bool IsTransient(HttpStatusCode status) =>
        status is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests or HttpStatusCode.InternalServerError
            or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    public static bool IsThrottle(HttpStatusCode status) => status is HttpStatusCode.TooManyRequests or HttpStatusCode.ServiceUnavailable;

    /// <summary>Reads a response body, refusing one over <paramref name="limit"/> bytes.</summary>
    public static async ValueTask<byte[]> ReadBodyAsync(HttpContent content, int limit, CancellationToken cancellationToken)
    {
        Stream stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var body = new MemoryStream();
        byte[] chunk = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (body.Length + read > limit)
                {
                    throw new RemoteStorageException("The service sent a response that is too large.");
                }

                body.Write(chunk, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(chunk);
        }

        return body.ToArray();
    }

    // Real replies nest a handful of levels. Text extraction recurses, and a stack overflow ends the process.
    private const int MaxXmlDepth = 32;

    /// <summary>Parses a response document: no DTD, no external references, bounded size and nesting.</summary>
    public static XmlElement ParseXml(byte[] body)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = body.Length + 1,

            // Object keys may hold characters XML 1.0 cannot, sent as character references by some services.
            CheckCharacters = false,
        };
        var document = new XmlDocument { XmlResolver = null, PreserveWhitespace = true };
        try
        {
            // Checked before a tree is built: nothing may walk a deeper one.
            using (var check = XmlReader.Create(Document(body), settings))
            {
                while (check.Read())
                {
                    if (check.Depth > MaxXmlDepth)
                    {
                        throw new RemoteStorageException("The service sent a response that is nested too deeply.");
                    }
                }
            }

            using var reader = XmlReader.Create(Document(body), settings);
            document.Load(reader);
        }
        catch (XmlException)
        {
            throw new RemoteStorageException("The service sent a malformed response.");
        }

        return document.DocumentElement!;
    }

    // S3 keeps a slow copy or completion alive with white space, which may not stand before an XML declaration.
    private static MemoryStream Document(byte[] body)
    {
        int start = body.AsSpan().IndexOfAnyExcept(" \t\r\n"u8);
        return start < 0 ? new MemoryStream([]) : new MemoryStream(body, start, body.Length - start);
    }

    private TimeSpan Delay(int attempt, TimeSpan? retryAfter)
    {
        double ceiling = Math.Min(Retry.BaseDelay.TotalMilliseconds * (1L << Math.Min(attempt - 1, 20)), Retry.MaxDelay.TotalMilliseconds);
        TimeSpan delay = TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32((int)Math.Clamp(ceiling, 0, int.MaxValue - 1) + 1));
        if (retryAfter is { } asked && asked > delay)
        {
            delay = asked < Retry.MaxDelay ? asked : Retry.MaxDelay;
        }

        return delay;
    }

    private static TimeSpan? RetryAfter(HttpResponseMessage response) => response.Headers.RetryAfter?.Delta;

    private static class Shared
    {
        public static readonly HttpMessageInvoker Invoker = new(Handler(useProxy: true));
    }

    // Clients given the same roots share one handler, and with it its connections.
    private static readonly ConditionalWeakTable<X509Certificate2Collection, SocketsHttpHandler> TrustingHandlers = [];

    /// <summary>The handler a client's settings ask for: its own, one that trusts the given roots, or null for the shared one.</summary>
    public static HttpMessageHandler? Trusting(X509Certificate2Collection? roots, HttpMessageHandler? handler)
    {
        if (roots is null)
        {
            return handler;
        }

        return handler is null
            ? TrustingHandlers.GetValue(roots, static roots =>
            {
                var policy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    RevocationMode = X509RevocationMode.NoCheck,
                };
                policy.CustomTrustStore.AddRange(roots);
                SocketsHttpHandler trusting = Handler(useProxy: true);
                trusting.SslOptions.CertificateChainPolicy = policy;
                return trusting;
            })
            : throw new ArgumentException("Set TrustedRoots or HttpHandler, not both; a handler of your own decides what it trusts.");
    }

    /// <summary>A handler that follows no redirects and keeps no cookies, so a signed request only goes where it was signed for.</summary>
    public static SocketsHttpHandler Handler(bool useProxy) => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = useProxy,
        ConnectTimeout = TimeSpan.FromSeconds(15),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };

    public static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
}
