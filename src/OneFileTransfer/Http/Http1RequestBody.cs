using System.Diagnostics;
using System.Net.Sockets;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>
/// A request body without its framing (RFC 9112 §6 and §7). It returns 0 only for a body that arrived whole, and once it has
/// failed it keeps failing, so that a cut-off upload can never be taken for a finished one.
/// </summary>
internal sealed class Http1RequestBody : Stream
{
    private const int MaxChunkLineBytes = 4096;
    private const int MaxChunkSizeDigits = 15;

    private readonly Http1Connection _connection;
    private readonly Http1Exchange _exchange;
    private readonly bool _chunked;
    private long _remaining;
    private bool _chunkEndDue;
    private bool _done;
    private bool _disposed;
    private double _allowance;
    private CancellationTokenSource? _timer;

    public Http1RequestBody(Http1Connection connection, Http1Exchange exchange, Http1RequestHead head)
    {
        _connection = connection;
        _exchange = exchange;
        _chunked = head.ContentLength is null;
        _remaining = head.ContentLength ?? 0;
        _done = head.ContentLength == 0;
        Trailers.IsReadOnly = true;
        ContinuePending = head.ExpectsContinue;
        _allowance = connection.Limits.RequestBodyGracePeriod.TotalSeconds;
    }

    /// <summary>The client is still waiting to be told to send.</summary>
    public bool ContinuePending { get; private set; }

    /// <summary>Whether all of the body has been read.</summary>
    public bool IsComplete => _done;

    /// <summary>Something has tried to read.</summary>
    public bool Touched { get; private set; }

    public TransferProtocolException? Failure { get; private set; }

    public HttpFields Trailers { get; } = new();

    /// <summary>The declared length says more is left than will be read and dropped.</summary>
    public bool IsTooLongToDrop => !_done && !_chunked && _remaining > _connection.Limits.MaxUnreadBodyBytes;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Failure is not null)
        {
            throw new TransferProtocolException(Failure.Message) { ReplyCode = Failure.ReplyCode };
        }

        if (_done || buffer.IsEmpty)
        {
            return 0;
        }

        Touched = true;
        cancellationToken.ThrowIfCancellationRequested();
        if (ContinuePending)
        {
            if (_exchange.ResponseStarted)
            {
                throw Failure = Http1Input.Malformed("The response started before the body was asked for.");
            }

            ContinuePending = false;
            await _connection.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray()).ConfigureAwait(false);
        }

        TimeSpan timeout = _connection.Limits.IdleTimeout;
        bool rated = _connection.Limits.MinRequestBodyBytesPerSecond > 0;
        if (rated && _allowance < timeout.TotalSeconds)
        {
            timeout = TimeSpan.FromSeconds(Math.Max(0, _allowance));
        }

        CancellationTokenSource timer = Timer(cancellationToken);
        long started = Stopwatch.GetTimestamp();
        int count = 0;
        try
        {
            timer.CancelAfter(timeout);
            count = await ReadFramedAsync(buffer, timer.Token).ConfigureAwait(false);
            if (_done)
            {
                _connection.WatchForPeer();
            }

            return count;
        }
        catch (TransferProtocolException e)
        {
            Failure = e;
            throw;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && !_connection.Aborted.IsCancellationRequested)
        {
            throw Failure = Http1Input.Malformed("The request body arrived too slowly.", 408);
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // A read cut off part way leaves the framing unknown.
            _connection.Fail();
            Failure = new TransferProtocolException("The request body could not be read.", e) { ReplyCode = 400 };
            if (e is OperationCanceledException)
            {
                throw;
            }

            throw Failure;
        }
        finally
        {
            timer.CancelAfter(Timeout.InfiniteTimeSpan);
            if (cancellationToken.CanBeCanceled)
            {
                timer.Dispose();
            }

            if (rated)
            {
                // Time spent waiting is paid for by the bytes that came, up to the grace period again.
                _allowance = Math.Min(
                    _connection.Limits.RequestBodyGracePeriod.TotalSeconds,
                    _allowance - Stopwatch.GetElapsedTime(started).TotalSeconds
                    + ((double)count / _connection.Limits.MinRequestBodyBytesPerSecond));
            }
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Drops what nobody read. False when there is too much of it or it cannot be read.</summary>
    public async ValueTask<bool> DrainAsync()
    {
        if (_done)
        {
            return true;
        }

        long left = _connection.Limits.MaxUnreadBodyBytes;
        if (ContinuePending || Failure is not null || IsTooLongToDrop)
        {
            return false;
        }

        byte[] discard = new byte[16 * 1024];
        try
        {
            int read;
            while ((read = await ReadAsync(discard).ConfigureAwait(false)) > 0)
            {
                left -= read;
                if (left < 0)
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception e) when (e is TransferProtocolException or OperationCanceledException)
        {
            return false;
        }
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        throw new NotSupportedException("Request bodies are read asynchronously.");

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <summary>Called when the exchange ends. A handler disposing the stream changes nothing: what is left is still drained.</summary>
    public void Release()
    {
        _disposed = true;
        _timer?.Dispose();
    }

    private CancellationTokenSource Timer(CancellationToken cancellationToken)
    {
        if (cancellationToken.CanBeCanceled)
        {
            return CancellationTokenSource.CreateLinkedTokenSource(_connection.Aborted, cancellationToken);
        }

        if (_timer is null || !_timer.TryReset())
        {
            _timer?.Dispose();
            _timer = CancellationTokenSource.CreateLinkedTokenSource(_connection.Aborted);
        }

        return _timer;
    }

    private async ValueTask<int> ReadFramedAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        Http1Input input = _connection.Input;
        if (_chunked && _remaining == 0)
        {
            if (_chunkEndDue)
            {
                await ReadChunkEndAsync(input, cancellationToken).ConfigureAwait(false);
                _chunkEndDue = false;
            }

            ReadOnlyMemory<byte> line = await input.ReadLineAsync(MaxChunkLineBytes, 400, cancellationToken).ConfigureAwait(false)
                ?? throw Http1Input.Malformed("The body ended early.");
            _remaining = ParseChunkSize(line.Span);
            if (_remaining == 0)
            {
                await Http1RequestHead.ReadFieldsAsync(
                    input, Trailers, _connection.Limits.MaxRequestHeaderBytes, _connection.Limits.MaxRequestHeaders, cancellationToken)
                    .ConfigureAwait(false);
                _done = true;
                return 0;
            }
        }

        int count = await input.ReadAsync(buffer[..(int)Math.Min(buffer.Length, _remaining)], cancellationToken).ConfigureAwait(false);
        if (count == 0)
        {
            throw Http1Input.Malformed("The body ended early.");
        }

        _remaining -= count;
        if (_remaining == 0)
        {
            _chunkEndDue = _chunked;
            _done = !_chunked;
        }

        return count;
    }

    private static async ValueTask ReadChunkEndAsync(Http1Input input, CancellationToken cancellationToken)
    {
        ReadOnlyMemory<byte>? end = await input.ReadLineAsync(2, 400, cancellationToken).ConfigureAwait(false);
        if (end is not { IsEmpty: true })
        {
            throw Http1Input.Malformed("Chunk data is not followed by CRLF.");
        }
    }

    // chunk-size [ BWS ";" chunk-ext ] (§7.1); extensions are checked for control characters and ignored.
    internal static long ParseChunkSize(ReadOnlySpan<byte> line)
    {
        long size = 0;
        int digits = 0;
        while (digits < line.Length && char.IsAsciiHexDigit((char)line[digits]))
        {
            if (digits == MaxChunkSizeDigits)
            {
                throw Http1Input.Malformed("Invalid chunk size.");
            }

            int c = line[digits++];
            size = (size * 16) + (c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        }

        ReadOnlySpan<byte> rest = line[digits..];
        ReadOnlySpan<byte> extension = rest.TrimStart(" \t"u8);
        if (digits == 0 || (!rest.IsEmpty && (extension.IsEmpty || extension[0] != ';')))
        {
            throw Http1Input.Malformed("Invalid chunk size.");
        }

        foreach (byte b in extension)
        {
            if (b != '\t' && (b < ' ' || b == 0x7f))
            {
                throw Http1Input.Malformed("Invalid chunk extension.");
            }
        }

        return size;
    }
}
