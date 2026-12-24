using System.Buffers;
using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>One exchange on an HTTP/1.x connection: the request body's framing and the response's.</summary>
internal sealed class Http1Exchange : HttpExchange, IDisposable
{
    private const int OutputSize = 32 * 1024;

    private readonly Http1Connection _connection;
    private readonly Http1RequestHead _head;
    private readonly Http1RequestBody _requestBody;
    private readonly ResponseStream _responseBody;
    private int _statusCode = 200;
    private long? _responseLength;
    private long _written;
    private byte[]? _output;
    private int _buffered;
    private bool _started;
    private bool _chunked;
    private bool _keepAlive;
    private bool _completed;

    public Http1Exchange(Http1Connection connection, Http1RequestHead head)
    {
        _connection = connection;
        _head = head;
        _requestBody = new Http1RequestBody(connection, this, head);
        _responseBody = new ResponseStream(this);
        RequestHeaders.IsReadOnly = true;
    }

    internal override bool IsGone() => _connection.IsGone;

    public override string Method => _head.Method;

    public override HttpRequestTarget Target => _head.Target;

    public override HttpFields RequestHeaders => _head.Headers;

    public override long? RequestContentLength => _head.ContentLength;

    public override Stream RequestBody => _requestBody;

    public override HttpFields RequestTrailers => _requestBody.Trailers;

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

    public override bool ResponseStarted => _started;

    public override bool SupportsResponseTrailers => !_head.IsHttp10 && !IsHead && !IsBodyless && _responseLength is null;

    public override HttpFields ResponseTrailers { get; } = new();

    public override IPEndPoint? RemoteEndPoint => _connection.RemoteEndPoint;

    public override IPEndPoint? LocalEndPoint => _connection.LocalEndPoint;

    public override bool IsEncrypted => _connection.IsEncrypted;

    public override X509Certificate2? ClientCertificate => _connection.ClientCertificate;

    public override CancellationToken Aborted => _connection.Aborted;

    internal override CancellationToken Forced => _connection.Server.Aborting;

    internal override void Drop()
    {
        _connection.Fail();
        _connection.Abort();
    }

    public TransferProtocolException? BodyFailure => _requestBody.Failure;

    public bool HasWholeRequest => _requestBody.IsComplete;

    private bool IsHead => _head.Method == "HEAD";

    private bool IsBodyless => _statusCode is 204 or 304;

    public void Dispose()
    {
        _completed = true;
        _requestBody.Release();
        if (_output is not null)
        {
            ArrayPool<byte>.Shared.Return(_output);
            _output = null;
        }
    }

    /// <summary>Replaces a response that has not started with a bare status.</summary>
    public void Reset(int status, Exception cause)
    {
        ResponseHeaders.Clear();
        _statusCode = status;
        _responseLength = 0;
        if (cause is AuthenticationFailedException { RetryAfter: { } wait })
        {
            ResponseHeaders["Retry-After"] = Math.Max(1, (long)Math.Ceiling(wait.TotalSeconds)).ToString(CultureInfo.InvariantCulture);
        }
    }

    /// <summary>Ends the response. True when the connection can carry another request.</summary>
    public async ValueTask<bool> CompleteAsync()
    {
        if (!_started)
        {
            if (_responseLength is null && !IsHead && !IsBodyless)
            {
                _responseLength = 0;
            }

            Start(handlerDone: true);
        }

        if (!IsHead && !IsBodyless && _responseLength is { } length && _written != length)
        {
            _connection.Server.Report(new InvalidOperationException("The handler wrote less than the Content-Length it declared."));
            _connection.Abort();
            return false;
        }

        if (_chunked)
        {
            var end = new StringBuilder("0\r\n");
            foreach ((string name, string value) in ResponseTrailers)
            {
                if (!IsFramingField(name))
                {
                    end.Append(name).Append(": ").Append(value).Append("\r\n");
                }
            }

            await AppendAsync(Encoding.Latin1.GetBytes(end.Append("\r\n").ToString())).ConfigureAwait(false);
        }

        await FlushBufferAsync().ConfigureAwait(false);
        _completed = true;
        return _keepAlive && await _requestBody.DrainAsync().ConfigureAwait(false);
    }

    private static bool IsFramingField(string name) =>
        name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
        || name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase);

    // Fixes the status and fields and puts them in the buffer.
    private void Start(bool handlerDone = false)
    {
        if (_started)
        {
            return;
        }

        _started = true;
        ResponseHeaders.IsReadOnly = true;

        // A body nobody has asked for is not worth waiting through: unsent because of Expect, or too long to drop.
        _keepAlive = _head.KeepAlive
            && !_connection.Server.Stopping.IsCancellationRequested
            && !ResponseHeaders.HasToken("Connection", "close")
            && _requestBody.Failure is null
            && !(handlerDone && _requestBody.IsTooLongToDrop)
            && (_requestBody.Touched
                || (!_requestBody.ContinuePending && !(_head.ContentLength > _connection.Limits.MaxUnreadBodyBytes)));

        var text = new StringBuilder(256);
        text.Append(CultureInfo.InvariantCulture, $"HTTP/1.1 {_statusCode} {HttpStatus.ReasonPhrase(_statusCode)}\r\n");
        text.Append("Date: ").Append(HttpDate.Format(DateTimeOffset.UtcNow)).Append("\r\n");
        foreach ((string name, string value) in ResponseHeaders)
        {
            if (!IsFramingField(name)
                && !name.Equals("Connection", StringComparison.OrdinalIgnoreCase)
                && !name.Equals("Date", StringComparison.OrdinalIgnoreCase))
            {
                text.Append(name).Append(": ").Append(value).Append("\r\n");
            }
        }

        if (_statusCode != 204 && _responseLength is { } length)
        {
            text.Append(CultureInfo.InvariantCulture, $"Content-Length: {length}\r\n");
        }
        else if (!IsBodyless && !IsHead)
        {
            if (_head.IsHttp10)
            {
                // The body ends where the connection does.
                _connection.EndsAtClose = true;
                _keepAlive = false;
            }
            else
            {
                _chunked = true;
                text.Append("Transfer-Encoding: chunked\r\n");
            }
        }

        if (!_keepAlive)
        {
            text.Append("Connection: close\r\n");
        }
        else if (_head.IsHttp10)
        {
            text.Append("Connection: keep-alive\r\n");
        }

        byte[] bytes = Encoding.Latin1.GetBytes(text.Append("\r\n").ToString());
        _output = ArrayPool<byte>.Shared.Rent(Math.Max(OutputSize, bytes.Length));
        bytes.CopyTo(_output, 0);
        _buffered = bytes.Length;
    }

    private async ValueTask WriteBodyAsync(ReadOnlyMemory<byte> data)
    {
        ObjectDisposedException.ThrowIf(_completed, _responseBody);
        if (IsBodyless && !IsHead && !data.IsEmpty)
        {
            throw new InvalidOperationException("This status has no body.");
        }

        Start();
        if (IsHead || data.IsEmpty)
        {
            return;
        }

        if (_responseLength is { } length && data.Length > length - _written)
        {
            throw new InvalidOperationException("More than the declared Content-Length was written.");
        }

        _written += data.Length;
        if (_chunked)
        {
            await AppendAsync(Encoding.ASCII.GetBytes(data.Length.ToString("x", CultureInfo.InvariantCulture) + "\r\n")).ConfigureAwait(false);
            await AppendAsync(data).ConfigureAwait(false);
            await AppendAsync("\r\n"u8.ToArray()).ConfigureAwait(false);
        }
        else
        {
            await AppendAsync(data).ConfigureAwait(false);
        }
    }

    private async ValueTask AppendAsync(ReadOnlyMemory<byte> data)
    {
        byte[] output = _output!;
        if (data.Length > output.Length - _buffered)
        {
            await FlushBufferAsync().ConfigureAwait(false);
            if (data.Length >= output.Length / 2)
            {
                await _connection.WriteAsync(data).ConfigureAwait(false);
                return;
            }
        }

        data.CopyTo(output.AsMemory(_buffered));
        _buffered += data.Length;
    }

    private async ValueTask FlushBufferAsync()
    {
        if (_buffered > 0)
        {
            int count = _buffered;
            _buffered = 0;
            await _connection.WriteAsync(_output.AsMemory(0, count)).ConfigureAwait(false);
        }
    }

    private void ThrowIfStarted()
    {
        if (_started)
        {
            throw new InvalidOperationException("The response has already started.");
        }
    }

    // Writes go out under the connection's own timeout; a caller's token is only checked before each one, since a write cut off
    // part way would leave the response unframed.
    private sealed class ResponseStream(Http1Exchange exchange) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return exchange.WriteBodyAsync(buffer);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ObjectDisposedException.ThrowIf(exchange._completed, this);
            exchange.Start();
            await exchange.FlushBufferAsync().ConfigureAwait(false);
        }

        // Writers call this when disposed; there is nothing it can do without blocking.
        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException("Response bodies are written asynchronously.");
    }
}
