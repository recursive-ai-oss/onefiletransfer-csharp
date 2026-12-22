using System.Buffers;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Ftp.Client;

/// <summary>A server reply (RFC 959 §4.2): the code and the text of each line, without the code on the first and last.</summary>
internal sealed record FtpReply(int Code, IReadOnlyList<string> Lines)
{
    public bool IsPreliminary => Code < 200;

    public bool IsCompletion => Code is >= 200 and < 300;

    /// <summary>The last line's text, made safe to put in a message or a log.</summary>
    public string Text
    {
        get
        {
            string line = Lines.Count == 0 ? "" : Lines[^1];
            var text = new StringBuilder(Math.Min(line.Length, 200));
            foreach (char c in line.AsSpan(0, Math.Min(line.Length, 200)))
            {
                text.Append(char.IsControl(c) ? '?' : c);
            }

            return text.ToString();
        }
    }

    /// <summary>The typed error for a reply that refuses <paramref name="verb"/>.</summary>
    public FileTransferException ToException(string verb)
    {
        // RFC 959 §4.2.1. 550 covers both "no such file" and "not allowed"; the server does not say which.
        string message = $"The server refused {verb}: {Code} {Text}";
        return Code switch
        {
            430 or 530 or 532 => new AuthenticationFailedException(message) { ReplyCode = Code },
            451 => new RemoteStorageException(message) { ReplyCode = Code },
            452 or 552 => new QuotaExceededException(message) { ReplyCode = Code },
            // RFC 959 appendix II: the directory already exists.
            521 when verb == "MKD" => new PathConflictException(message) { ReplyCode = Code },
            550 => new PathNotFoundException(message) { ReplyCode = Code },
            553 => new PermissionDeniedException(message) { ReplyCode = Code },
            500 or 501 or 502 or 504 => new OperationNotSupportedException(message) { ReplyCode = Code },
            _ => new TransferProtocolException(message) { ReplyCode = Code },
        };
    }
}

/// <summary>Reads replies from the control connection, bounding line and reply size.</summary>
internal sealed class FtpReplyReader(Stream stream, int maxReplyBytes)
{
    private const int MaxReplyLines = 4096;

    private readonly byte[] _buffer = new byte[4096];
    private readonly ArrayBufferWriter<byte> _line = new();
    private int _start;
    private int _end;

    /// <summary>True when bytes have arrived that no reply has used.</summary>
    public bool HasBufferedData => _start < _end;

    /// <exception cref="TransferProtocolException">The reply is malformed or too long, or the connection ended.</exception>
    public async ValueTask<FtpReply> ReadAsync(CancellationToken cancellationToken)
    {
        int total = 0;
        List<string> lines = [];
        string first = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
        total += first.Length + 2;
        if (first.Length < 3 || !char.IsAsciiDigit(first[0]) || !char.IsAsciiDigit(first[1]) || !char.IsAsciiDigit(first[2])
            || first[0] is < '1' or > '6' || (first.Length > 3 && first[3] is not (' ' or '-')))
        {
            throw new TransferProtocolException("The server sent a malformed reply.");
        }

        int code = ((first[0] - '0') * 100) + ((first[1] - '0') * 10) + (first[2] - '0');
        lines.Add(first.Length > 4 ? first[4..] : "");
        if (first.Length > 3 && first[3] == '-')
        {
            string prefix = first[..3];
            while (true)
            {
                string line = await ReadLineAsync(cancellationToken).ConfigureAwait(false);
                total += line.Length + 2;
                if (total > maxReplyBytes || lines.Count >= MaxReplyLines)
                {
                    throw new TransferProtocolException("The server's reply is too long.");
                }

                if (line.StartsWith(prefix, StringComparison.Ordinal) && (line.Length == 3 || line[3] == ' '))
                {
                    lines.Add(line.Length > 4 ? line[4..] : "");
                    break;
                }

                lines.Add(line);
            }
        }

        return new FtpReply(code, lines);
    }

    private async ValueTask<string> ReadLineAsync(CancellationToken cancellationToken)
    {
        _line.ResetWrittenCount();
        while (true)
        {
            if (_start == _end)
            {
                _start = 0;
                _end = await stream.ReadAsync(_buffer, cancellationToken).ConfigureAwait(false);
                if (_end == 0)
                {
                    throw new TransferProtocolException("The server closed the connection.");
                }
            }

            int newline = Array.IndexOf(_buffer, (byte)'\n', _start, _end - _start);
            int count = (newline < 0 ? _end : newline) - _start;
            if (_line.WrittenCount + count > maxReplyBytes)
            {
                throw new TransferProtocolException("The server's reply is too long.");
            }

            _line.Write(_buffer.AsSpan(_start, count));
            _start += count;
            if (newline >= 0)
            {
                _start++;
                ReadOnlySpan<byte> bytes = _line.WrittenSpan;
                if (bytes.EndsWith((byte)'\r'))
                {
                    bytes = bytes[..^1];
                }

                // RFC 2640 names UTF-8. Bytes that are not show up as replacement characters, which listings refuse.
                return Encoding.UTF8.GetString(bytes);
            }
        }
    }
}
