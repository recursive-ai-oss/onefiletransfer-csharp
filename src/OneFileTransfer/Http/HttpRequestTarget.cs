using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Text;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>
/// The target of a request (RFC 9112 §3.2), both exactly as sent, which request signatures cover, and with the path
/// percent-decoded once. Decoding does not remove dot segments and turns <c>%2F</c> into a slash: resolve <see cref="Path"/>
/// with <see cref="VirtualPath"/> before it names anything.
/// </summary>
public sealed class HttpRequestTarget
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private HttpRequestTarget(string raw, string? authority, string rawPath, string? rawQuery, string path)
    {
        Raw = raw;
        Authority = authority;
        RawPath = rawPath;
        RawQuery = rawQuery;
        Path = path;
    }

    /// <summary>The target as sent.</summary>
    public string Raw { get; }

    /// <summary>The authority of an absolute-form target (<c>http://host/path</c>), which replaces the Host field; otherwise null.</summary>
    public string? Authority { get; }

    /// <summary>The path as sent, still percent-encoded; <c>*</c> for the asterisk form.</summary>
    public string RawPath { get; }

    /// <summary>The query as sent, without the <c>?</c> and not decoded; null when there is none.</summary>
    public string? RawQuery { get; }

    /// <summary>The path percent-decoded once, as strict UTF-8; <c>*</c> for the asterisk form.</summary>
    public string Path { get; }

    /// <summary>Parses a target.</summary>
    /// <exception cref="TransferProtocolException">The target is malformed; its reply code is 400.</exception>
    public static HttpRequestTarget Parse(string raw) =>
        TryParse(raw, out HttpRequestTarget? target) ? target : throw new TransferProtocolException("Malformed request target.") { ReplyCode = 400 };

    /// <summary>
    /// Parses a target in origin, absolute (<c>http</c> or <c>https</c>) or asterisk form. Returns false for anything else: a
    /// character that is not visible ASCII, a <c>#</c>, a broken percent escape, a path that is not UTF-8 once decoded, or an
    /// encoded NUL.
    /// </summary>
    public static bool TryParse(string raw, [NotNullWhen(true)] out HttpRequestTarget? target)
    {
        ArgumentNullException.ThrowIfNull(raw);
        target = null;
        if (raw.Length == 0 || raw.AsSpan().ContainsAnyExceptInRange('!', '~') || raw.Contains('#', StringComparison.Ordinal))
        {
            return false;
        }

        if (raw == "*")
        {
            target = new HttpRequestTarget(raw, null, raw, null, raw);
            return true;
        }

        string rest = raw;
        string? authority = null;
        if (raw[0] != '/')
        {
            int skip = raw.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? 7
                : raw.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? 8 : 0;
            if (skip == 0)
            {
                return false;
            }

            int end = raw.AsSpan(skip).IndexOfAny('/', '?');
            end = end < 0 ? raw.Length : skip + end;
            authority = raw[skip..end];
            if (!IsHost(authority))
            {
                return false;
            }

            rest = raw[end..];
            if (rest.Length == 0 || rest[0] == '?')
            {
                rest = "/" + rest;
            }
        }

        int question = rest.IndexOf('?', StringComparison.Ordinal);
        string rawPath = question < 0 ? rest : rest[..question];
        string? query = question < 0 ? null : rest[(question + 1)..];
        if (!TryDecode(rawPath, out string? path))
        {
            return false;
        }

        target = new HttpRequestTarget(raw, authority, rawPath, query, path);
        return true;
    }

    // host [ ":" port ] (RFC 3986 §3.2), without user information.
    internal static bool IsHost(ReadOnlySpan<char> value)
    {
        ReadOnlySpan<char> host = HostName(value);
        if (host.IsEmpty)
        {
            return false;
        }

        ReadOnlySpan<char> port = value[host.Length..];
        if (!port.IsEmpty && (port[0] != ':' || port.Length > 6 || port[1..].ContainsAnyExceptInRange('0', '9')))
        {
            return false;
        }

        if (host[0] == '[')
        {
            return IPAddress.TryParse(host[1..^1], out IPAddress? address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        }

        foreach (char c in host)
        {
            if (!char.IsAsciiLetterOrDigit(c) && !"-._~!$&'()*+,;=%".Contains(c, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    // The host without the port.
    internal static ReadOnlySpan<char> HostName(ReadOnlySpan<char> value)
    {
        if (!value.IsEmpty && value[0] == '[')
        {
            int close = value.IndexOf(']');
            return close < 0 ? default : value[..(close + 1)];
        }

        int colon = value.IndexOf(':');
        return colon < 0 ? value : value[..colon];
    }

    private static bool TryDecode(string rawPath, [NotNullWhen(true)] out string? path)
    {
        path = null;
        if (!rawPath.Contains('%', StringComparison.Ordinal))
        {
            path = rawPath;
            return true;
        }

        byte[] bytes = new byte[rawPath.Length];
        int length = 0;
        for (int i = 0; i < rawPath.Length; i++)
        {
            int value = rawPath[i];
            if (value == '%')
            {
                if (i + 2 >= rawPath.Length || !char.IsAsciiHexDigit(rawPath[i + 1]) || !char.IsAsciiHexDigit(rawPath[i + 2]))
                {
                    return false;
                }

                value = Convert.FromHexString(rawPath.AsSpan(i + 1, 2))[0];
                i += 2;
                if (value == 0)
                {
                    return false;
                }
            }

            bytes[length++] = (byte)value;
        }

        try
        {
            path = StrictUtf8.GetString(bytes, 0, length);
            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }
}
