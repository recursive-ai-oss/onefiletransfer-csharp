using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Text;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>
/// The little of MIME that AS2 needs. It never rewrites what it reads: a part is a byte range of its source, so digests are taken
/// over exactly what arrived.
/// </summary>
internal sealed record MimeEntity(As2Headers Headers, Stream Source, long Offset, long BodyOffset, long End)
{
    /// <summary>Header block and body as received.</summary>
    public Stream Whole() => new SliceStream(Source, Offset, End - Offset);

    public Stream Body() => new SliceStream(Source, BodyOffset, End - BodyOffset);

    public MimeValue ContentType => MimeValue.Parse(Headers["Content-Type"] ?? "application/octet-stream");

    /// <summary>Reads the header block at <paramref name="offset"/> of a seekable stream.</summary>
    public static MimeEntity Read(Stream source, long offset, long end, As2Limits limits)
    {
        var headers = new As2Headers();
        source.Position = offset;
        long position = offset;
        var line = new MemoryStream();
        var window = new SliceStream(source, offset, end - offset);
        byte[] buffer = new byte[4096];
        int count = 0, at = 0;
        var pending = new StringBuilder();
        while (true)
        {
            if (at == count)
            {
                count = window.Read(buffer);
                at = 0;
                if (count == 0)
                {
                    throw new TransferProtocolException("A MIME header block is not terminated by an empty line.");
                }
            }

            byte b = buffer[at++];
            position++;
            if (position - offset > limits.MaxHeaderBytes)
            {
                throw new LimitExceededException("A MIME header block is too large.");
            }

            if (b != '\n')
            {
                line.WriteByte(b);
                continue;
            }

            string text = Decode(line.GetBuffer().AsSpan(0, (int)line.Length));
            line.SetLength(0);
            if (pending.Length > 0 && text.Length > 0 && text[0] is ' ' or '\t')
            {
                pending.Append(text);
                continue;
            }

            if (pending.Length > 0)
            {
                AddField(headers, pending.ToString(), limits);
                pending.Clear();
            }

            if (text.Length == 0)
            {
                return new MimeEntity(headers, source, offset, position, end);
            }

            pending.Append(text);
        }
    }

    private static string Decode(ReadOnlySpan<byte> line)
    {
        if (line.Length > 0 && line[^1] == '\r')
        {
            line = line[..^1];
        }

        return Encoding.UTF8.GetString(line);
    }

    private static void AddField(As2Headers headers, string field, As2Limits limits)
    {
        int colon = field.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0 || headers.Count >= limits.MaxHeaders)
        {
            throw colon <= 0
                ? new TransferProtocolException("A MIME header line has no field name.")
                : new LimitExceededException("Too many MIME header fields.");
        }

        try
        {
            headers.Add(field[..colon].TrimEnd(), field[(colon + 1)..].Trim());
        }
        catch (ArgumentException e)
        {
            throw new TransferProtocolException("A MIME header holds an illegal character.", e);
        }
    }
}

/// <summary>A structured header value: a token and its parameters (RFC 2045 §5.1, RFC 2231).</summary>
internal sealed record MimeValue(string Value, IReadOnlyDictionary<string, string> Parameters)
{
    public string? this[string name] => Parameters.TryGetValue(name, out string? v) ? v : null;

    public static MimeValue Parse(string text)
    {
        var parameters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int i = text.IndexOf(';', StringComparison.Ordinal);
        string value = (i < 0 ? text : text[..i]).Trim().ToLowerInvariant();
        while (i >= 0 && i < text.Length && parameters.Count < 32)
        {
            i++;
            // Stop at whichever comes first, so that a run of empty parameters is scanned once.
            int equals = i + text.AsSpan(i).IndexOfAny('=', ';');
            if (equals < i)
            {
                break;
            }

            if (text[equals] == ';')
            {
                i = equals;
                continue;
            }

            string name = text[i..equals].Trim();
            int p = equals + 1;
            while (p < text.Length && text[p] is ' ' or '\t')
            {
                p++;
            }

            var b = new StringBuilder();
            if (p < text.Length && text[p] == '"')
            {
                for (p++; p < text.Length && text[p] != '"'; p++)
                {
                    // Only a quote or backslash is taken as escaped: senders put Windows paths in file names unescaped.
                    if (text[p] == '\\' && p + 1 < text.Length && text[p + 1] is '"' or '\\')
                    {
                        p++;
                    }

                    b.Append(text[p]);
                }

                i = text.IndexOf(';', Math.Min(p + 1, text.Length));
            }
            else
            {
                i = text.IndexOf(';', p);
                b.Append(text.AsSpan(p, (i < 0 ? text.Length : i) - p).Trim());
            }

            parameters.TryAdd(name, b.ToString());
        }

        // RFC 2231 §4: name*=charset'language'percent-encoded. Only UTF-8 and ASCII are read.
        foreach (string extended in parameters.Keys.Where(k => k.Length > 1 && k[^1] == '*').ToArray())
        {
            string[] pieces = parameters[extended].Split('\'', 3);
            if (pieces.Length == 3 && pieces[0].ToUpperInvariant() is "UTF-8" or "US-ASCII" or "")
            {
                // Bytes that are not UTF-8 make a name nobody can mean: NUL stands for it, which the path rules refuse.
                parameters[extended[..^1]] = PercentDecoded(pieces[2]) ?? "\0";
            }
        }

        return new MimeValue(value, parameters);
    }

    // Null when the bytes named are not UTF-8. A percent sign with no two hex digits after it stands for itself.
    private static string? PercentDecoded(string text)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(text);
        int length = 0;
        for (int i = 0; i < bytes.Length; i++)
        {
            if (bytes[i] == '%' && i + 2 < bytes.Length && char.IsAsciiHexDigit((char)bytes[i + 1]) && char.IsAsciiHexDigit((char)bytes[i + 2]))
            {
                bytes[length++] = (byte)((Uri.FromHex((char)bytes[i + 1]) << 4) | Uri.FromHex((char)bytes[i + 2]));
                i += 2;
            }
            else
            {
                bytes[length++] = bytes[i];
            }
        }

        try
        {
            return StrictUtf8.GetString(bytes, 0, length);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary><c>filename="x"</c>, or the RFC 2231 form for a name that does not fit in a quoted ASCII string.</summary>
    public static string Parameter(string name, string value)
    {
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                throw new ArgumentException("A file name holds a control character.", nameof(value));
            }
        }

        if (value.All(c => c < 127))
        {
            return name + "=\"" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal) + "\"";
        }

        return name + "*=UTF-8''" + Uri.EscapeDataString(value);
    }
}

internal static class Multipart
{
    /// <summary>
    /// The parts of a multipart body as byte ranges (RFC 2046 §5.1.1). The line break before a delimiter belongs to the
    /// delimiter. A body without its closing delimiter is refused: it was cut short.
    /// </summary>
    public static async Task<List<MimeEntity>> SplitAsync(MimeEntity multipart, string? boundary, As2Limits limits, CancellationToken cancellationToken, bool requireNullEpilogue = false)
    {
        if (string.IsNullOrEmpty(boundary) || boundary.Length > 70 || boundary.Any(c => c is < ' ' or > '~'))
        {
            throw new TransferProtocolException("A multipart body has no usable boundary.");
        }

        byte[] delimiter = Encoding.ASCII.GetBytes("--" + boundary);
        Stream body = multipart.Body();
        var ranges = new List<(long Start, long End)>();

        const int Lookahead = 1024;
        byte[] buffer = new byte[64 * 1024];
        long bufferStart = 0;
        int count = 0, search = 0;
        long partStart = -1;
        bool eof = false, closed = false;
        while (!closed)
        {
            int found = buffer.AsSpan(search, count - search).IndexOf(delimiter);
            int match = found < 0 ? -1 : search + found;
            if (match >= 0 && (eof || count - match >= delimiter.Length + Lookahead))
            {
                search = match + 1;
                long at = bufferStart + match;
                if (at != 0 && (match == 0 || buffer[match - 1] != '\n'))
                {
                    continue;
                }

                int p = match + delimiter.Length;
                bool last = p + 1 < count && buffer[p] == '-' && buffer[p + 1] == '-';
                p += last ? 2 : 0;
                while (p < count && p - match < Lookahead && buffer[p] is (byte)' ' or (byte)'\t')
                {
                    p++;
                }

                if (p < count && buffer[p] == '\r')
                {
                    p++;
                }

                if (p < count ? buffer[p] != '\n' : !(eof && last))
                {
                    continue;
                }

                if (partStart >= 0)
                {
                    long end = at;
                    end -= match >= 1 && buffer[match - 1] == '\n' ? 1 : 0;
                    end -= match >= 2 && buffer[match - 2] == '\r' ? 1 : 0;
                    if (ranges.Count >= limits.MaxParts)
                    {
                        throw new LimitExceededException("A multipart body has too many parts.");
                    }

                    ranges.Add((partStart, Math.Max(partStart, end)));
                }

                closed = last;
                partStart = bufferStart + Math.Min(p + 1, count);
                continue;
            }

            if (eof)
            {
                throw new TransferProtocolException("A multipart body ends without its closing boundary.");
            }

            // Keep an unexamined match, or the tail a delimiter could be starting in, with the two bytes before it.
            int keep = match >= 0 ? match : Math.Max(search, count - delimiter.Length + 1);
            int drop = Math.Max(0, keep - 2);
            buffer.AsSpan(drop, count - drop).CopyTo(buffer);
            count -= drop;
            bufferStart += drop;
            search = keep - drop;
            int n = await body.ReadAsync(buffer.AsMemory(count), cancellationToken).ConfigureAwait(false);
            count += n;
            eof = n == 0;
        }

        // RFC 4130 §5.2.2: multiparts have null epilogues. Line breaks are let through; anything else after a signed body is
        // content the signature does not cover.
        if (requireNullEpilogue)
        {
            Stream rest = new SliceStream(body, partStart, body.Length - partStart);
            byte[] tail = new byte[9];
            int length = await rest.ReadAtLeastAsync(tail, tail.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
            if (length == tail.Length || tail.AsSpan(0, length).ContainsAnyExcept((byte)'\r', (byte)'\n'))
            {
                throw new TransferProtocolException("A signed multipart body has content after its closing boundary.");
            }
        }

        var parts = new List<MimeEntity>(ranges.Count);
        foreach ((long start, long end) in ranges)
        {
            parts.Add(MimeEntity.Read(multipart.Source, multipart.BodyOffset + start, multipart.BodyOffset + end, limits));
        }

        return parts;
    }
}

internal static class TransferEncoding
{
    public static bool IsIdentity(string? encoding) =>
        encoding is null || encoding.Trim().ToLowerInvariant() is "" or "7bit" or "8bit" or "binary";

    /// <summary>Decodes a body to <paramref name="output"/> (RFC 2045 §6). Damage is refused, not skipped over.</summary>
    public static async Task DecodeAsync(string? encoding, Stream input, Stream output, CancellationToken cancellationToken)
    {
        switch (encoding?.Trim().ToLowerInvariant())
        {
            case "base64":
                await DecodeBase64Async(input, output, cancellationToken).ConfigureAwait(false);
                break;
            case "quoted-printable":
                await DecodeQuotedPrintableAsync(input, output, cancellationToken).ConfigureAwait(false);
                break;
            case var other when IsIdentity(other):
                await input.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
                break;
            default:
                throw new TransferProtocolException("The content transfer encoding is not supported.");
        }
    }

    private static async Task DecodeBase64Async(Stream input, Stream output, CancellationToken cancellationToken)
    {
        byte[] read = new byte[64 * 1024];
        byte[] pending = new byte[64 * 1024 + 4];
        byte[] decoded = new byte[64 * 1024];
        int held = 0;
        bool padded = false;
        int n;
        while ((n = await input.ReadAsync(read, cancellationToken).ConfigureAwait(false)) > 0)
        {
            for (int i = 0; i < n; i++)
            {
                if (read[i] is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n'))
                {
                    pending[held++] = read[i];
                }
            }

            int whole = held & ~3;
            if (whole == 0)
            {
                continue;
            }

            if (padded || Base64.DecodeFromUtf8(pending.AsSpan(0, whole), decoded, out int consumed, out int written) != OperationStatus.Done || consumed != whole)
            {
                throw new TransferProtocolException("The base64 content is damaged.");
            }

            padded = pending[whole - 1] == '=';
            await output.WriteAsync(decoded.AsMemory(0, written), cancellationToken).ConfigureAwait(false);
            pending.AsSpan(whole, held - whole).CopyTo(pending);
            held -= whole;
        }

        if (held != 0)
        {
            throw new TransferProtocolException("The base64 content is cut short.");
        }
    }

    private static async Task DecodeQuotedPrintableAsync(Stream input, Stream output, CancellationToken cancellationToken)
    {
        byte[] read = new byte[64 * 1024];
        var line = new List<byte>();
        var decoded = new MemoryStream();
        int n;
        do
        {
            n = await input.ReadAsync(read, cancellationToken).ConfigureAwait(false);
            for (int i = 0; i < n; i++)
            {
                line.Add(read[i]);
                if (read[i] == '\n')
                {
                    DecodeLine(line, decoded);
                }
                else if (line.Count > 4096)
                {
                    // RFC 2045 §6.7 limits encoded lines to 76 characters.
                    throw new TransferProtocolException("A quoted-printable line is too long.");
                }
            }

            if (n == 0)
            {
                DecodeLine(line, decoded);
            }

            await output.WriteAsync(decoded.GetBuffer().AsMemory(0, (int)decoded.Length), cancellationToken).ConfigureAwait(false);
            decoded.SetLength(0);
        }
        while (n > 0);
    }

    private static void DecodeLine(List<byte> line, MemoryStream output)
    {
        int end = line.Count;
        bool newline = end > 0 && line[end - 1] == '\n';
        end -= newline ? 1 : 0;
        while (end > 0 && line[end - 1] is (byte)'\r' or (byte)' ' or (byte)'\t')
        {
            end--;
        }

        bool soft = end > 0 && line[end - 1] == '=';
        end -= soft ? 1 : 0;
        for (int i = 0; i < end; i++)
        {
            byte b = line[i];
            if (b == '=')
            {
                if (i + 2 >= end || !byte.TryParse([line[i + 1], line[i + 2]], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out b))
                {
                    throw new TransferProtocolException("The quoted-printable content is damaged.");
                }

                i += 2;
            }

            output.WriteByte(b);
        }

        if (newline && !soft)
        {
            output.Write("\r\n"u8);
        }

        line.Clear();
    }
}
