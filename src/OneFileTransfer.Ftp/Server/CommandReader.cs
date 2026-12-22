using System.Text;

namespace RecursiveAI.OneFileTransfer.Ftp.Server;

internal enum CommandLineStatus
{
    Line,
    EndOfStream,
    TooLong,
    NotUtf8,
}

/// <param name="Status">What was read.</param>
/// <param name="Verb">The command name in upper case; empty when the line does not start with one.</param>
/// <param name="Argument">Everything after the first space, unaltered; empty when there is none.</param>
internal readonly record struct CommandLine(CommandLineStatus Status, string Verb = "", string Argument = "");

/// <summary>Reads command lines from the control connection, holding at most one line of the longest allowed length.</summary>
internal sealed class CommandReader(Stream stream, int maxCommandBytes)
{
    // RFC 854: IAC, followed by a command; WILL, WONT, DO and DONT take one more byte.
    private const byte Iac = 0xFF;
    private const byte Will = 0xFB;
    private const byte Dont = 0xFE;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly byte[] _buffer = new byte[maxCommandBytes + 2];
    private Stream _stream = stream;
    private int _start;
    private int _end;

    /// <summary>
    /// Continues on another stream, dropping anything already read. After <c>AUTH TLS</c> this is what stops bytes sent in clear
    /// text ahead of the handshake from being run as commands of the protected session.
    /// </summary>
    public void Reset(Stream replacement)
    {
        _stream = replacement;
        _start = _end = 0;
    }

    public async ValueTask<CommandLine> ReadAsync(CancellationToken cancellationToken)
    {
        int scanned = _start;
        while (true)
        {
            int newline = _buffer.AsSpan(scanned, _end - scanned).IndexOf((byte)'\n');
            if (newline >= 0)
            {
                int end = scanned + newline;
                var line = _buffer.AsMemory(_start, end - _start);
                _start = end + 1;
                if (line.Length > 0 && line.Span[^1] == '\r')
                {
                    line = line[..^1];
                }

                return line.Length > maxCommandBytes ? new CommandLine(CommandLineStatus.TooLong) : Parse(line.Span);
            }

            if (_start > 0)
            {
                _buffer.AsSpan(_start, _end - _start).CopyTo(_buffer);
                _end -= _start;
                _start = 0;
            }

            scanned = _end;
            if (_end == _buffer.Length)
            {
                return new CommandLine(CommandLineStatus.TooLong);
            }

            int read = await _stream.ReadAsync(_buffer.AsMemory(_end), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return new CommandLine(CommandLineStatus.EndOfStream);
            }

            _end += read;
        }
    }

    /// <summary>Parses one line without its end. Telnet commands, which precede <c>ABOR</c>, are removed; the span is overwritten.</summary>
    internal static CommandLine Parse(Span<byte> line)
    {
        int length = 0;
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] != Iac)
            {
                line[length++] = line[i];
            }
            else if (i + 1 < line.Length && line[i + 1] >= 0xF0)
            {
                i += line[i + 1] is >= Will and <= Dont ? 2 : 1;
            }
        }

        string text;
        try
        {
            text = StrictUtf8.GetString(line[..length]);
        }
        catch (DecoderFallbackException)
        {
            return new CommandLine(CommandLineStatus.NotUtf8);
        }

        int space = text.IndexOf(' ', StringComparison.Ordinal);
        string verb = space < 0 ? text : text[..space];
        if (verb.Length is 0 or > 8 || verb.AsSpan().ContainsAnyExceptInRange('A', 'z'))
        {
            return new CommandLine(CommandLineStatus.Line);
        }

        return new CommandLine(CommandLineStatus.Line, verb.ToUpperInvariant(), space < 0 ? "" : text[(space + 1)..]);
    }
}
