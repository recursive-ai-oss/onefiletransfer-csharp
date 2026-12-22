using System.Globalization;
using System.Net;
using RecursiveAI.OneFileTransfer.Clients;

namespace RecursiveAI.OneFileTransfer.Ftp.Client;

/// <summary>Parsers for what a server says about data connections and files. All of it is untrusted.</summary>
internal static class FtpParsers
{
    private static readonly string[] Months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

    /// <summary>The address and port of a 227 reply. RFC 1123 §4.1.2.6: find the digits; the parentheses are not guaranteed.</summary>
    public static IPEndPoint ParsePassive(string text)
    {
        int start = 0;
        while (start < text.Length && !char.IsAsciiDigit(text[start]))
        {
            start++;
        }

        int end = start;
        while (end < text.Length && (char.IsAsciiDigit(text[end]) || text[end] == ','))
        {
            end++;
        }

        string[] parts = text[start..end].Split(',');
        Span<byte> numbers = stackalloc byte[6]; // Six fields, fixed by RFC 959.
        bool valid = parts.Length == 6;
        for (int i = 0; valid && i < 6; i++)
        {
            valid = byte.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out numbers[i]);
        }

        int port = (numbers[4] << 8) | numbers[5];
        return valid && port != 0
            ? new IPEndPoint(new IPAddress(numbers[..4]), port)
            : throw new TransferProtocolException("The server's passive reply is malformed.");
    }

    /// <summary>The port of a 229 reply, <c>(|||port|)</c> with any delimiter (RFC 2428 §3).</summary>
    public static int ParseExtendedPassive(string text)
    {
        int open = text.IndexOf('(', StringComparison.Ordinal);
        if (open >= 0 && open + 4 < text.Length)
        {
            char delimiter = text[open + 1];
            int close = text.IndexOf(delimiter, open + 4);
            if (text[open + 2] == delimiter && text[open + 3] == delimiter && close > 0
                && int.TryParse(text.AsSpan(open + 4, close - open - 4), NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                && port is > 0 and <= 65535)
            {
                return port;
            }
        }

        throw new TransferProtocolException("The server's extended passive reply is malformed.");
    }

    /// <summary>The <c>yyyyMMddHHmmss[.fff]</c> time value of RFC 3659 §2.3, which is UTC.</summary>
    public static DateTimeOffset? ParseTime(ReadOnlySpan<char> text)
    {
        int dot = text.IndexOf('.');
        return DateTimeOffset.TryParseExact(
            dot < 0 ? text : text[..dot],
            FtpWire.TimeFormat,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out DateTimeOffset time)
            ? time
            : null;
    }

    /// <summary>One <c>MLSD</c> or <c>MLST</c> line: facts, a space, the name (RFC 3659 §7.2).</summary>
    public static (string Name, RemoteEntryKind? Kind, long? Length, DateTimeOffset? Modified) ParseFacts(string line)
    {
        int space = line.IndexOf(' ', StringComparison.Ordinal);
        if (space < 0 || space == line.Length - 1)
        {
            throw new TransferProtocolException("The server sent a malformed listing line.");
        }

        RemoteEntryKind? kind = RemoteEntryKind.Other;
        long? length = null;
        DateTimeOffset? modified = null;
        foreach (string fact in line[..space].Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            int equals = fact.IndexOf('=', StringComparison.Ordinal);
            if (equals < 0)
            {
                throw new TransferProtocolException("The server sent a malformed listing fact.");
            }

            string name = fact[..equals];
            string value = fact[(equals + 1)..];
            if (name.Equals("type", StringComparison.OrdinalIgnoreCase))
            {
                // A null kind marks the listed directory itself and its parent.
                kind = value.ToUpperInvariant() switch
                {
                    "FILE" => RemoteEntryKind.File,
                    "DIR" => RemoteEntryKind.Directory,
                    "CDIR" or "PDIR" => null,
                    var other when other.StartsWith("OS.UNIX=SLINK", StringComparison.Ordinal)
                        || other.StartsWith("OS.UNIX=SYMLINK", StringComparison.Ordinal) => RemoteEntryKind.Link,
                    _ => RemoteEntryKind.Other,
                };
            }
            else if (name.Equals("size", StringComparison.OrdinalIgnoreCase))
            {
                length = long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long size) ? size : null;
            }
            else if (name.Equals("modify", StringComparison.OrdinalIgnoreCase))
            {
                modified = ParseTime(value);
            }
        }

        return (line[(space + 1)..], kind, length, modified);
    }

    /// <summary>
    /// One <c>LIST</c> line in the Unix (<c>ls -l</c>) or DOS form. No standard defines either; these are the shapes servers print.
    /// Times carry no zone and are read as UTC. Returns null for the <c>total</c> line and blank lines.
    /// </summary>
    /// <exception cref="TransferProtocolException">The line is in neither form.</exception>
    public static (string Name, RemoteEntryKind Kind, long? Length, DateTimeOffset? Modified)? ParseList(string line, DateTimeOffset now)
    {
        if (line.Length == 0 || line.StartsWith("total ", StringComparison.Ordinal))
        {
            return null;
        }

        return (char.IsAsciiDigit(line[0]) ? ParseDos(line) : ParseUnix(line, now))
            ?? throw new TransferProtocolException("The server's listing is in a form that is not understood.");
    }

    private static (string, RemoteEntryKind, long?, DateTimeOffset?)? ParseUnix(string line, DateTimeOffset now)
    {
        if (line[0] is not ('-' or 'd' or 'l' or 'b' or 'c' or 'p' or 's'))
        {
            return null;
        }

        // permissions links owner [group] size month day time-or-year name: find the month, which fixes the rest.
        Span<Range> fields = stackalloc Range[9]; // The month is at most the sixth field, so nine fields reach the name.
        int count = 0;
        for (int at = 0; count < fields.Length;)
        {
            while (at < line.Length && line[at] == ' ')
            {
                at++;
            }

            if (at == line.Length)
            {
                break;
            }

            int end = line.IndexOf(' ', at);
            end = end < 0 ? line.Length : end;
            fields[count++] = at..end;
            at = end;
        }

        for (int i = 3; i <= 5 && i + 3 < count; i++)
        {
            int month = Array.IndexOf(Months, line[fields[i]]) + 1;
            if (month == 0
                || !long.TryParse(line.AsSpan()[fields[i - 1]], NumberStyles.None, CultureInfo.InvariantCulture, out long size)
                || !int.TryParse(line.AsSpan()[fields[i + 1]], NumberStyles.None, CultureInfo.InvariantCulture, out int day))
            {
                continue;
            }

            // Exactly one space separates the time from the name, which may itself begin with spaces.
            int nameStart = fields[i + 2].End.Value + 1;
            if (nameStart >= line.Length)
            {
                return null;
            }

            string name = line[nameStart..];
            RemoteEntryKind kind = line[0] switch
            {
                '-' => RemoteEntryKind.File,
                'd' => RemoteEntryKind.Directory,
                'l' => RemoteEntryKind.Link,
                _ => RemoteEntryKind.Other,
            };
            if (kind == RemoteEntryKind.Link && name.IndexOf(" -> ", StringComparison.Ordinal) is > 0 and var arrow)
            {
                name = name[..arrow];
            }

            return (name, kind, kind == RemoteEntryKind.File ? size : null, ParseUnixTime(month, day, line[fields[i + 2]], now));
        }

        return null;
    }

    private static DateTimeOffset? ParseUnixTime(int month, int day, string last, DateTimeOffset now)
    {
        int colon = last.IndexOf(':', StringComparison.Ordinal);
        int year = now.Year;
        int hour = 0;
        int minute = 0;
        if (colon < 0)
        {
            if (!int.TryParse(last, NumberStyles.None, CultureInfo.InvariantCulture, out year))
            {
                return null;
            }
        }
        else if (!int.TryParse(last.AsSpan(0, colon), NumberStyles.None, CultureInfo.InvariantCulture, out hour)
            || !int.TryParse(last.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out minute))
        {
            return null;
        }

        if (year is < 1 or > 9999 || hour > 23 || minute > 59 || day < 1)
        {
            return null;
        }

        // A line with a time and no year is from the last twelve months, or barely in the future.
        if (colon >= 0 && (day > DateTime.DaysInMonth(year, month)
            || new DateTimeOffset(year, month, day, hour, minute, 0, TimeSpan.Zero) > now.AddDays(1)))
        {
            year--;
        }

        return year >= 1 && day <= DateTime.DaysInMonth(year, month)
            ? new DateTimeOffset(year, month, day, hour, minute, 0, TimeSpan.Zero)
            : null;
    }

    private static (string, RemoteEntryKind, long?, DateTimeOffset?)? ParseDos(string line)
    {
        // MM-dd-yy  hh:mmtt  <DIR>|size  name
        string[] head = line.Split(' ', 4, StringSplitOptions.RemoveEmptyEntries);
        if (head.Length < 4)
        {
            return null;
        }

        DateTimeOffset? modified = DateTimeOffset.TryParseExact(
            head[0] + " " + head[1],
            ["MM-dd-yy hh:mmtt", "MM-dd-yyyy hh:mmtt", "MM-dd-yy HH:mm", "MM-dd-yyyy HH:mm"],
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal,
            out DateTimeOffset time)
            ? time
            : null;
        if (modified is null)
        {
            return null;
        }

        // Splitting removes the padding, so a name cannot begin with a space in this form.
        string field = head[2];
        string name = head[3];
        if (field == "<DIR>")
        {
            return (name, RemoteEntryKind.Directory, null, modified);
        }

        return long.TryParse(field, NumberStyles.None, CultureInfo.InvariantCulture, out long size)
            ? (name, RemoteEntryKind.File, size, modified)
            : null;
    }
}
