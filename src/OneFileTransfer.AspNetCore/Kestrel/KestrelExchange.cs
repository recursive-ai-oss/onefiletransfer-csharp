using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.AspNetCore.Kestrel;

/// <summary>One request on Kestrel, as the protocol handlers see it.</summary>
internal sealed class KestrelExchange : HttpExchange, IDisposable
{
    private readonly HttpContext _context;
    private readonly TransferLimits _limits;
    private readonly RequestStream _requestBody;
    private readonly ResponseStream _responseBody;
    private readonly HttpFields _requestTrailers = new();
    private bool _trailersRead;
    private int _statusCode = StatusCodes.Status200OK;
    private long? _responseLength;
    private long _written;
    private bool _started;
    private bool _completed;

    public KestrelExchange(HttpContext context, HttpRequestTarget target, HttpFields requestHeaders, TransferLimits limits)
    {
        _context = context;
        _limits = limits;
        Target = target;
        RequestHeaders = requestHeaders;

        // HTTP/2 can carry a body without declaring its length, so the header fields alone do not answer this.
        bool hasBody = context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody ?? true;
        RequestContentLength = hasBody ? context.Request.ContentLength : 0;
        _requestBody = new RequestStream(this);
        _responseBody = new ResponseStream(this);
    }

    public override string Method => _context.Request.Method;

    public override HttpRequestTarget Target { get; }

    public override HttpFields RequestHeaders { get; }

    public override long? RequestContentLength { get; }

    public override Stream RequestBody => _requestBody;

    public override HttpFields RequestTrailers
    {
        get
        {
            HttpRequest request = _context.Request;
            if (!_trailersRead && _requestBody.Ended && request.SupportsTrailers() && request.CheckTrailersAvailable()
                && _context.Features.Get<IHttpRequestTrailersFeature>() is { } feature)
            {
                _trailersRead = true;
                foreach ((string name, StringValues values) in feature.Trailers)
                {
                    foreach (string? value in values)
                    {
                        TryAdd(_requestTrailers, name, value ?? "");
                    }
                }
            }

            return _requestTrailers;
        }
    }

    public override int StatusCode
    {
        get => _statusCode;
        set
        {
            ThrowIfStarted();
            ArgumentOutOfRangeException.ThrowIfLessThan(value, 200);
            ArgumentOutOfRangeException.ThrowIfGreaterThan(value, 999);
            _statusCode = value;
        }
    }

    public override HttpFields ResponseHeaders { get; } = new();

    public override long? ResponseContentLength
    {
        get => _responseLength;
        set
        {
            ThrowIfStarted();
            if (value is < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(value));
            }

            _responseLength = value;
        }
    }

    public override Stream ResponseBody => _responseBody;

    public override bool ResponseStarted => _started || _context.Response.HasStarted;

    public override bool SupportsResponseTrailers =>
        _context.Response.SupportsTrailers() && !IsHead && !IsBodyless && _responseLength is null;

    public override HttpFields ResponseTrailers { get; } = new();

    public override IPEndPoint? RemoteEndPoint =>
        _context.Connection.RemoteIpAddress is { } address ? new IPEndPoint(address, _context.Connection.RemotePort) : null;

    public override IPEndPoint? LocalEndPoint =>
        _context.Connection.LocalIpAddress is { } address ? new IPEndPoint(address, _context.Connection.LocalPort) : null;

    // The scheme Kestrel set from the connection, or that the forwarded headers middleware set for a trusted proxy.
    public override bool IsEncrypted => _context.Request.IsHttps;

    public override X509Certificate2? ClientCertificate => _context.Connection.ClientCertificate;

    public override CancellationToken Aborted => _context.RequestAborted;

    internal override void Drop() => _context.Abort();

    /// <summary>The failure of the request body, if reading it failed.</summary>
    public TransferProtocolException? BodyFailure => _requestBody.Failure;

    private bool IsHead => HttpMethods.IsHead(_context.Request.Method);

    private bool IsBodyless => _statusCode is StatusCodes.Status204NoContent or StatusCodes.Status304NotModified;

    private bool IsHttp1 => HttpProtocol.IsHttp11(_context.Request.Protocol) || HttpProtocol.IsHttp10(_context.Request.Protocol);

    /// <summary>
    /// Copies the request header fields, with the characters standing for the bytes received, as the protocol handlers read
    /// them: a signature covers those bytes.
    /// </summary>
    /// <param name="headers">The fields as Kestrel decoded them.</param>
    /// <param name="encoding">The encoding Kestrel decoded a named field with, or null for its default, UTF-8.</param>
    /// <returns>The fields, or null when one cannot be represented.</returns>
    public static HttpFields? CopyHeaders(IHeaderDictionary headers, Func<string, Encoding?> encoding)
    {
        var fields = new HttpFields();
        foreach ((string name, StringValues values) in headers)
        {
            // HTTP/2 pseudo-header fields are not header fields.
            if (name.StartsWith(':'))
            {
                continue;
            }

            foreach (string? raw in values)
            {
                string value = raw ?? "";
                if (!System.Text.Ascii.IsValid(value))
                {
                    value = Encoding.Latin1.GetString((encoding(name) ?? Encoding.UTF8).GetBytes(value));
                }

                if (!TryAdd(fields, name, value))
                {
                    return null;
                }
            }
        }

        return fields;
    }

    /// <summary>The request is over: the streams refuse further use.</summary>
    public void Dispose()
    {
        _completed = true;
        _requestBody.Dispose();
        _responseBody.Dispose();
    }

    /// <summary>Replaces whatever the handler had set with a bare status reply.</summary>
    public void Reset(int status, Exception cause)
    {
        ResponseHeaders.Remove("Content-Type");
        foreach (string name in Names(ResponseHeaders))
        {
            ResponseHeaders.Remove(name);
        }

        _statusCode = status;
        _responseLength = 0;
        if (cause is AuthenticationFailedException { RetryAfter: { } wait })
        {
            ResponseHeaders["Retry-After"] =
                Math.Max(1, (long)Math.Ceiling(wait.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Finishes the response once the handler has returned.</summary>
    /// <returns>False when the handler wrote less than it declared, and the connection was cut.</returns>
    public async Task<bool> CompleteAsync()
    {
        if (!_started)
        {
            if (_responseLength is null && !IsHead && !IsBodyless)
            {
                _responseLength = 0;
            }

            await StartAsync(handlerDone: true).ConfigureAwait(false);
        }

        _completed = true;
        if (!IsHead && !IsBodyless && _responseLength is { } length && _written != length)
        {
            _context.Abort();
            return false;
        }

        if (_context.Response.SupportsTrailers() && _responseLength is null && !IsHead && !IsBodyless)
        {
            foreach ((string name, string value) in ResponseTrailers)
            {
                if (!IsFramingField(name))
                {
                    _context.Response.AppendTrailer(name, value);
                }
            }
        }

        return true;
    }

    private static List<string> Names(HttpFields fields)
    {
        var names = new List<string>();
        foreach ((string name, _) in fields)
        {
            names.Add(name);
        }

        return names;
    }

    private static bool TryAdd(HttpFields fields, string name, string value)
    {
        try
        {
            fields.Add(name, value);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool IsFramingField(string name) =>
        name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase);

    private void ThrowIfStarted()
    {
        if (ResponseStarted)
        {
            throw new InvalidOperationException("The response has started.");
        }
    }

    private async ValueTask StartAsync(bool handlerDone = false, CancellationToken cancellationToken = default)
    {
        if (_started)
        {
            return;
        }

        _started = true;
        HttpResponse response = _context.Response;
        response.StatusCode = _statusCode;
        foreach ((string name, string value) in ResponseHeaders)
        {
            // HTTP/2 has no connection-specific fields.
            if (!IsFramingField(name) && !name.Equals("Date", StringComparison.OrdinalIgnoreCase)
                && (IsHttp1 || !name.Equals("Connection", StringComparison.OrdinalIgnoreCase)))
            {
                response.Headers.Append(name, value);
            }
        }

        // A body nobody has asked for is not worth reading through just to keep the connection.
        if (handlerDone && IsHttp1 && !_requestBody.Touched && RequestContentLength > _limits.MaxUnreadBodyBytes)
        {
            response.Headers.Connection = "close";
        }

        if (_statusCode != StatusCodes.Status204NoContent && _responseLength is { } length)
        {
            response.ContentLength = length;
        }

        await response.StartAsync(cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask WriteBodyAsync(ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_completed, _responseBody);
        if (IsBodyless && !IsHead && !data.IsEmpty)
        {
            throw new InvalidOperationException("This status has no body.");
        }

        ThrowIfAborted();
        await StartAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        if (IsHead || data.IsEmpty)
        {
            return;
        }

        if (_responseLength is { } length && data.Length > length - _written)
        {
            throw new InvalidOperationException("More than the declared Content-Length was written.");
        }

        _written += data.Length;
        await _context.Response.Body.WriteAsync(data, cancellationToken).ConfigureAwait(false);
        ThrowIfAborted();
    }

    // Kestrel discards what is written after the client has gone, without failing. A download cut short must fail, or it is
    // reported as made.
    private void ThrowIfAborted()
    {
        if (_context.RequestAborted.IsCancellationRequested)
        {
            throw new IOException("The connection was lost while the response was being sent.");
        }
    }

    private sealed class RequestStream(KestrelExchange exchange) : Stream
    {
        private long _received;

        public bool Touched { get; private set; }

        public bool Ended { get; private set; }

        public TransferProtocolException? Failure { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _received;
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Failure is not null)
            {
                throw new TransferProtocolException(Failure.Message) { ReplyCode = Failure.ReplyCode };
            }

            Touched = true;
            if (exchange.RequestContentLength == 0)
            {
                Ended = true;
                return 0;
            }

            int read;
            try
            {
                read = await exchange._context.Request.Body.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (BadHttpRequestException e)
            {
                throw Fail("The request body is malformed, too large or too slow.", e.StatusCode, e);
            }
            catch (IOException e)
            {
                throw Fail("The request body was cut short.", StatusCodes.Status400BadRequest, e);
            }
            catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
            {
                throw Fail("The request body was cut short.", StatusCodes.Status400BadRequest, e);
            }

            if (read == 0 && !buffer.IsEmpty)
            {
                // The end of the stream is what commits an upload, so it has to be the end of the body.
                if (exchange.RequestContentLength is { } declared ? _received < declared : exchange.Aborted.IsCancellationRequested)
                {
                    throw Fail("The request body was cut short.", StatusCodes.Status400BadRequest, null);
                }

                Ended = true;
            }

            _received += read;
            return read;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException("The request body is read asynchronously.");

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        private TransferProtocolException Fail(string message, int status, Exception? inner)
        {
            Failure = new TransferProtocolException(message, inner) { ReplyCode = status };
            return Failure;
        }
    }

    private sealed class ResponseStream(KestrelExchange exchange) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => exchange._written;
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            exchange.WriteBodyAsync(buffer, cancellationToken);

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            exchange.WriteBodyAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            exchange.ThrowIfAborted();
            await exchange.StartAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            await exchange._context.Response.Body.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        // A writer disposing its stream flushes it; the flush that matters is the asynchronous one.
        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException("The response body is written asynchronously.");
    }
}
