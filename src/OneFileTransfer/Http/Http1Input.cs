namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>Buffered reading of one connection: CRLF lines with a bound, and body bytes.</summary>
internal sealed class Http1Input(Stream stream)
{
    private const int InitialSize = 8 * 1024;

    private byte[] _buffer = new byte[InitialSize];
    private int _start;
    private int _end;

    public int Buffered => _end - _start;

    // A read started while nobody needed one. Every other read of the stream takes its result first.
    private Task<bool>? _ahead;

    /// <summary>Starts a read if nothing is buffered; <paramref name="ended"/> is called if the stream ends or fails.</summary>
    public void ReadAhead(Action ended, CancellationToken cancellationToken)
    {
        if (_ahead is null && Buffered == 0)
        {
            _ahead = ReadAheadAsync(ended, cancellationToken);
        }
    }

    /// <summary>Waits for bytes. False at the end of the stream.</summary>
    public async ValueTask<bool> WaitForDataAsync(CancellationToken cancellationToken)
    {
        await SettleAsync(cancellationToken).ConfigureAwait(false);
        return Buffered > 0 || await FillAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The next line without its CRLF, valid until the next read. Null when the stream ended before any of it. A line ended by
    /// a bare LF is refused; a bare CR stays in the line for the caller's character checks to refuse.
    /// </summary>
    /// <param name="maxBytes">The longest line, counting the CRLF.</param>
    /// <param name="tooLongStatus">The reply code when it is longer.</param>
    /// <param name="cancellationToken">Ends the wait.</param>
    public async ValueTask<ReadOnlyMemory<byte>?> ReadLineAsync(int maxBytes, int tooLongStatus, CancellationToken cancellationToken)
    {
        await SettleAsync(cancellationToken).ConfigureAwait(false);
        int scanned = 0;
        while (true)
        {
            int found = _buffer.AsSpan(_start + scanned, Buffered - scanned).IndexOf((byte)'\n');
            if (found >= 0)
            {
                int length = scanned + found;
                if (length >= maxBytes)
                {
                    throw Malformed("The line is too long.", tooLongStatus);
                }

                if (length == 0 || _buffer[_start + length - 1] != '\r')
                {
                    throw Malformed("A line ends without a carriage return.");
                }

                ReadOnlyMemory<byte> line = _buffer.AsMemory(_start, length - 1);
                _start += length + 1;
                return line;
            }

            scanned = Buffered;
            if (scanned >= maxBytes)
            {
                throw Malformed("The line is too long.", tooLongStatus);
            }

            if (!await FillAsync(cancellationToken).ConfigureAwait(false))
            {
                return scanned == 0 ? null : throw Malformed("The connection ended inside a line.");
            }
        }
    }

    /// <summary>Reads body bytes, from the buffer first. 0 at the end of the stream.</summary>
    public async ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        await SettleAsync(cancellationToken).ConfigureAwait(false);
        if (Buffered == 0)
        {
            // Large reads go straight to the caller's buffer.
            if (destination.Length >= InitialSize)
            {
                return await stream.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
            }

            if (!await FillAsync(cancellationToken).ConfigureAwait(false))
            {
                return 0;
            }
        }

        int count = Math.Min(destination.Length, Buffered);
        _buffer.AsMemory(_start, count).CopyTo(destination);
        _start += count;
        return count;
    }

    public static TransferProtocolException Malformed(string message, int status = 400) => new(message) { ReplyCode = status };

    private async ValueTask SettleAsync(CancellationToken cancellationToken)
    {
        if (_ahead is { } ahead)
        {
            await ahead.WaitAsync(cancellationToken).ConfigureAwait(false);
            _ahead = null;
        }
    }

    private async Task<bool> ReadAheadAsync(Action ended, CancellationToken cancellationToken)
    {
        bool more = false;
        try
        {
            more = await FillAsync(cancellationToken).ConfigureAwait(false);
            return more;
        }
        finally
        {
            if (!more)
            {
                ended();
            }
        }
    }

    private async ValueTask<bool> FillAsync(CancellationToken cancellationToken)
    {
        if (_start == _end)
        {
            _start = _end = 0;
        }
        else if (_end == _buffer.Length)
        {
            // Lines are bounded by the caller, which bounds the growth.
            byte[] target = _start > _buffer.Length / 2 ? _buffer : new byte[_buffer.Length * 2];
            Buffer.BlockCopy(_buffer, _start, target, 0, Buffered);
            _buffer = target;
            _end -= _start;
            _start = 0;
        }

        int read = await stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
        _end += read;
        return read > 0;
    }
}
