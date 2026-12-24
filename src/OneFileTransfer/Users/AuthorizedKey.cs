using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO.Enumeration;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Users;

/// <summary>
/// One line of an <c>authorized_keys</c> file, as described under "AUTHORIZED_KEYS FILE FORMAT" in OpenSSH's sshd(8): optional
/// options, key type, base64 key, comment. A line carrying a restriction that cannot be enforced here is refused, because
/// ignoring it would let the key do more than its writer meant.
/// </summary>
internal sealed class AuthorizedKey
{
    // sshd(8): longer lines are ignored.
    public const int MaxLineLength = 256 * 1024;

    // sshd(8): the smallest RSA modulus it accepts.
    private const int MinRsaBits = 1024;

    private static readonly HashSet<string> KeyTypes = new(StringComparer.Ordinal)
    {
        "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp384@openssh.com", "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "ssh-ed25519", "ssh-mldsa44-ed25519",
        "ssh-mldsa87-p384", "ssh-rsa",
    };

    private FromList? _from;

    private bool _hasCommand;

    // Every expiry-time, and whether it was written in UTC.
    private readonly List<(DateTime Time, bool Utc)> _expiries = [];

    private AuthorizedKey()
    {
    }

    public byte[] Blob { get; private set; } = [];

    /// <summary>Whether the options allow this connection at this time.</summary>
    public bool Allows(TransferConnection connection, DateTimeOffset now, TimeZoneInfo zone)
    {
        foreach ((DateTime time, bool utc) in _expiries)
        {
            // A local time that occurs twice is taken as its earlier occurrence.
            TimeSpan offset = utc ? TimeSpan.Zero
                : zone.IsAmbiguousTime(time) ? zone.GetAmbiguousTimeOffsets(time).Max()
                : zone.GetUtcOffset(time);
            if (now.UtcDateTime >= time - offset)
            {
                return false;
            }
        }

        if (_from is null)
        {
            return true;
        }

        if (connection.RemoteEndPoint?.Address is not { } address)
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        else if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
        {
            address = new IPAddress(address.GetAddressBytes());
        }

        return _from.Matches(address);
    }

    /// <summary>
    /// Parses a line that is not empty and not a comment. The reason for a refusal never repeats any of the input.
    /// </summary>
    public static bool TryParse(string line, [NotNullWhen(true)] out AuthorizedKey? key, [NotNullWhen(false)] out string? reason)
    {
        key = null;
        if (line.Length > MaxLineLength)
        {
            reason = "the line is too long";
            return false;
        }

        // sshd reads a line up to its first NUL; nothing that writes these files puts one there, so the line is not used.
        if (line.Contains('\0', StringComparison.Ordinal))
        {
            reason = "the line contains a NUL character";
            return false;
        }

        // Only space and tab separate fields. A CR is dropped at the end, where CRLF files have it; anywhere else before the
        // comment it is part of the field it is in (black-box observation of OpenSSH 10.2 sshd).
        var result = new AuthorizedKey();
        ReadOnlySpan<char> rest = line.AsSpan().TrimStart(" \t").TrimEnd(" \t\r");
        if (!KeyTypes.Contains(FirstWord(rest).ToString()))
        {
            reason = result.ReadOptions(rest, out int length);
            if (reason is not null)
            {
                return false;
            }

            // sshd refuses a CR between options and accepts some inside a quoted value; all are refused here.
            if (rest[..length].Contains('\r'))
            {
                reason = "the options contain a carriage return";
                return false;
            }

            rest = rest[length..].TrimStart(" \t");
        }

        ReadOnlySpan<char> type = FirstWord(rest);
        ReadOnlySpan<char> data = FirstWord(rest[type.Length..].TrimStart(" \t"));
        string typeName = type.ToString();
        if (!KeyTypes.Contains(typeName))
        {
            reason = "no supported key type where one is expected";
            return false;
        }

        if (!TryReadBlob(data, typeName, out byte[]? blob))
        {
            reason = "the key is damaged or is not of the type named";
            return false;
        }

        result.Blob = blob;
        key = result;
        reason = null;
        return true;
    }

    /// <summary>
    /// The keys that can be read on a line that is not used, so that no other line lets one of them in without what this one
    /// asked for. None for a <c>cert-authority</c> line, whose key is an authority's and signs nobody in by itself.
    /// </summary>
    public static List<byte[]> KeysOnRefusedLine(string line)
    {
        var keys = new List<byte[]>();
        if (IsAuthorityLine(line))
        {
            return keys;
        }

        Find(line, keys);

        // sshd skips a CR inside the base64 of a key, so the line is read once more without them.
        if (line.Contains('\r', StringComparison.Ordinal))
        {
            Find(line.Replace("\r", string.Empty, StringComparison.Ordinal), keys);
        }

        return keys;

        // Damaged options leave no telling where the key begins, so every word that could part them from it separates here.
        static void Find(string text, List<byte[]> keys)
        {
            string[] words = text.Split([' ', '\t', '\r', '\0', '\v', '\f', '"', ','], StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i + 1 < words.Length; i++)
            {
                if (KeyTypes.Contains(words[i]) && TryReadBlob(words[i + 1], words[i], out byte[]? blob))
                {
                    keys.Add(blob);
                }
            }
        }
    }

    // Whether cert-authority is one of the options: the names between the commas, up to the first blank outside quotes.
    private static bool IsAuthorityLine(ReadOnlySpan<char> line)
    {
        line = line.TrimStart(" \t");
        bool quoted = false;
        int start = 0;
        for (int at = 0; at <= line.Length; at++)
        {
            char c = at < line.Length ? line[at] : ' ';
            if (c == '"')
            {
                quoted = !quoted;
            }
            else if (quoted && c == '\\' && at + 1 < line.Length && line[at + 1] == '"')
            {
                at++;
            }
            else if (!quoted && c is ',' or ' ' or '\t')
            {
                if (line[start..at].Equals("cert-authority", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }

                if (c != ',')
                {
                    break;
                }

                start = at + 1;
            }
        }

        return false;
    }

    private static bool TryReadBlob(ReadOnlySpan<char> data, string type, [NotNullWhen(true)] out byte[]? blob)
    {
        var bytes = new byte[data.Length * 3 / 4];
        blob = !data.IsEmpty && Convert.TryFromBase64Chars(data, bytes, out int written) && IsKeyOfType(bytes.AsSpan(0, written), type)
            ? bytes[..written]
            : null;
        return blob is not null;
    }

    private static ReadOnlySpan<char> FirstWord(ReadOnlySpan<char> text)
    {
        int end = text.IndexOfAny(' ', '\t');
        return end < 0 ? text : text[..end];
    }

    // The blob starts with the key type's name (RFC 4253 §6.6); an RSA key goes on with the exponent and modulus.
    private static bool IsKeyOfType(ReadOnlySpan<byte> blob, string type)
    {
        if (!TryReadString(ref blob, out ReadOnlySpan<byte> name)
            || !name.SequenceEqual(Encoding.ASCII.GetBytes(type))
            || blob.IsEmpty)
        {
            return false;
        }

        return type != "ssh-rsa"
            || (TryReadString(ref blob, out _)
                && TryReadString(ref blob, out ReadOnlySpan<byte> modulus)
                && new BigInteger(modulus, isUnsigned: true, isBigEndian: true).GetBitLength() >= MinRsaBits);
    }

    private static bool TryReadString(ref ReadOnlySpan<byte> data, out ReadOnlySpan<byte> value)
    {
        value = default;
        if (data.Length < 4)
        {
            return false;
        }

        uint length = BinaryPrimitives.ReadUInt32BigEndian(data);
        if (length > data.Length - 4)
        {
            return false;
        }

        value = data.Slice(4, (int)length);
        data = data[(4 + (int)length)..];
        return true;
    }

    // Comma-separated, no blanks outside double quotes, \" for a quote inside them. Returns why the line is refused, or null.
    private string? ReadOptions(ReadOnlySpan<char> text, out int length)
    {
        int at = 0;
        length = 0;
        var value = new StringBuilder();
        while (true)
        {
            int start = at;
            while (at < text.Length && text[at] is not (',' or '=' or ' ' or '\t' or '"'))
            {
                at++;
            }

            // Keywords are case-insensitive.
            string name = text[start..at].ToString().ToLowerInvariant();
            bool hasValue = at < text.Length && text[at] == '=';
            value.Clear();
            if (hasValue)
            {
                at++;
                if (at >= text.Length || text[at] != '"')
                {
                    return "an option value must be in double quotes";
                }

                for (at++; at < text.Length && text[at] != '"'; at++)
                {
                    if (text[at] == '\\' && at + 1 < text.Length && text[at + 1] == '"')
                    {
                        at++;
                    }

                    value.Append(text[at]);
                }

                if (at >= text.Length)
                {
                    return "a quoted option value is not closed";
                }

                at++;
            }

            if (Apply(name, hasValue ? value.ToString() : null) is { } refusal)
            {
                return refusal;
            }

            if (at < text.Length && text[at] == ',')
            {
                at++;
                continue;
            }

            if (at < text.Length && text[at] is not (' ' or '\t'))
            {
                return "the options are malformed";
            }

            length = at;
            return null;
        }
    }

    private string? Apply(string name, string? value)
    {
        switch (name)
        {
            // Restrictions on things a file-transfer server never offers (terminals, forwarding, start-up files) hold by
            // themselves, and permissions for them grant nothing. A touch is required by default, so waiving it may be ignored.
            case "restrict" or "no-agent-forwarding" or "no-port-forwarding" or "no-pty" or "no-user-rc" or "no-x11-forwarding"
                or "agent-forwarding" or "port-forwarding" or "pty" or "user-rc" or "x11-forwarding" or "no-touch-required"
                when value is null:
                return null;

            // These configure the same things.
            case "permitopen" or "permitlisten" or "tunnel" or "environment" when value is not null:
                return null;

            // A key confined to the in-process SFTP server is confined to what is served here anyway.
            // sshd refuses a line with two of these, or two from= options (observed behaviour).
            case "command" when value is not null && !_hasCommand:
                _hasCommand = true;
                return value == "internal-sftp" ? null : "command= is honoured only as command=\"internal-sftp\"";

            case "from" when value is not null && _from is null:
                if (!FromList.TryParse(value, out FromList? list))
                {
                    return "from= has a pattern that cannot be enforced: a malformed address or a negated host name";
                }

                _from = list;
                return null;

            case "expiry-time" when value is not null:
                bool utc = value.EndsWith('Z');
                if (!DateTime.TryParseExact(
                    utc ? value[..^1] : value,
                    ["yyyyMMdd", "yyyyMMddHHmm", "yyyyMMddHHmmss"],
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out DateTime time))
                {
                    return "expiry-time= is not YYYYMMDD[Z] or YYYYMMDDHHMM[SS][Z]";
                }

                _expiries.Add((time, utc));
                return null;

            case "principals":
                return "principals= belongs to certificate authorities, which are not supported";

            case "cert-authority":
                return "cert-authority keys sign certificates; certificate logins are not supported";

            case "verify-required":
                return "verify-required cannot be checked";

            default:
                return "an unknown option, a misused one, or an unsupported key type";
        }
    }

    /// <summary>The pattern list of a <c>from=</c> option (ssh_config(5), PATTERNS), matched against the address only.</summary>
    private sealed class FromList
    {
        private readonly List<(bool Negated, Func<IPAddress, bool> Matches)> _patterns = [];

        // At least one pattern must match, and no negated one.
        public bool Matches(IPAddress address)
        {
            bool matched = false;
            foreach ((bool negated, Func<IPAddress, bool> matches) in _patterns)
            {
                if (matches(address))
                {
                    if (negated)
                    {
                        return false;
                    }

                    matched = true;
                }
            }

            return matched;
        }

        public static bool TryParse(string text, [NotNullWhen(true)] out FromList? list)
        {
            list = null;
            var result = new FromList();
            foreach (string part in text.Split(','))
            {
                bool negated = part.StartsWith('!');
                string pattern = negated ? part[1..] : part;
                if (pattern.Length == 0)
                {
                    return false;
                }

                if (pattern.Contains('/', StringComparison.Ordinal))
                {
                    // A prefix with bits set beyond the mask is refused, as are IPv4 forms that could be read two ways.
                    if (!IPNetwork.TryParse(pattern, out IPNetwork network)
                        || (network.BaseAddress.AddressFamily == AddressFamily.InterNetwork
                            && !pattern.StartsWith(network.BaseAddress + "/", StringComparison.Ordinal)))
                    {
                        return false;
                    }

                    result._patterns.Add((negated, network.Contains));
                }
                else if (IPAddress.TryParse(pattern, out IPAddress? exact)
                    && (exact.AddressFamily == AddressFamily.InterNetworkV6 || exact.ToString() == pattern))
                {
                    result._patterns.Add((negated, exact.Equals));
                }
                else if (IsAddressPattern(pattern))
                {
                    result._patterns.Add((negated, address => FileSystemName.MatchesSimpleExpression(pattern, address.ToString())));
                }
                else if (negated)
                {
                    // A host name: names are not looked up, so it cannot be excluded. (A positive one just never matches.)
                    return false;
                }
            }

            list = result;
            return true;
        }

        // sshd(8): a pattern that can only match addresses has a colon, or only digits, dots and wildcards with at least one
        // digit and one dot.
        private static bool IsAddressPattern(string pattern) =>
            pattern == "*"
            || pattern.Contains(':', StringComparison.Ordinal)
            || (pattern.All(static c => char.IsAsciiDigit(c) || c is '.' or '*' or '?')
                && pattern.Any(char.IsAsciiDigit)
                && pattern.Contains('.', StringComparison.Ordinal));
    }
}
