using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Clients;
using RecursiveAI.OneFileTransfer.Http;

namespace RecursiveAI.OneFileTransfer.WebDav.Client;

/// <summary>One <c>response</c> of a multistatus reply (RFC 4918 section 14.24).</summary>
internal sealed record DavResource(
    IReadOnlyList<string> Segments,
    int? Status,
    RemoteEntryKind Kind,
    long? Length,
    DateTimeOffset? Modified,
    long? QuotaAvailable,
    long? QuotaUsed);

/// <summary>Reads what a server says. All of it is untrusted.</summary>
internal static class DavReplies
{
    private const int MaxDepth = 32;
    // Elements, attributes and CDATA sections, which is what the tree is made of. A listing of 100 000 entries with two
    // propstats each needs about 1.3 million.
    private const int MaxNodes = 1_500_000;

    public static readonly XNamespace D = "DAV:";

    private static readonly UTF8Encoding Strict = new(false, throwOnInvalidBytes: true);

    /// <summary>Parses a document with no DTD, no external reference and bounded nesting.</summary>
    public static XElement Parse(MemoryStream document)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,

            // Neither is read, and each would be kept in the tree.
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            // Checked before a tree is built, which is what the depth limit is there to prevent.
            document.Position = 0;
            using (var check = XmlReader.Create(document, settings))
            {
                int nodes = 0;
                while (check.Read())
                {
                    if (check.NodeType is XmlNodeType.Element or XmlNodeType.CDATA)
                    {
                        nodes += 1 + check.AttributeCount;
                    }

                    if (check.Depth > MaxDepth || nodes > MaxNodes)
                    {
                        throw new LimitExceededException("The server's reply is nested too deeply or holds too much.");
                    }
                }
            }

            document.Position = 0;
            using var reader = XmlReader.Create(document, settings);
            return XDocument.Load(reader).Root ?? throw new TransferProtocolException("The server's reply is empty.");
        }
        catch (XmlException e)
        {
            throw new TransferProtocolException("The server's reply is not acceptable XML.", e);
        }
    }

    /// <summary>The resources of a multistatus document, each with its href checked and decoded.</summary>
    public static List<DavResource> Multistatus(XElement root, Uri origin, int maxResources)
    {
        if (root.Name != D + "multistatus")
        {
            throw new TransferProtocolException("The server did not send a multistatus reply.");
        }

        List<DavResource> resources = [];
        foreach (XElement response in root.Elements(D + "response"))
        {
            // Room for the collection itself.
            if (resources.Count > maxResources)
            {
                throw new LimitExceededException("The listing has too many entries.");
            }

            XElement[] hrefs = [.. response.Elements(D + "href")];
            if (hrefs.Length != 1)
            {
                throw new TransferProtocolException("A response does not name one resource.");
            }

            var kind = RemoteEntryKind.File;
            long? length = null, available = null, used = null;
            DateTimeOffset? modified = null;
            foreach (XElement propstat in response.Elements(D + "propstat"))
            {
                if (StatusOf(propstat.Element(D + "status")) is not (>= 200 and < 300))
                {
                    continue;
                }

                foreach (XElement property in propstat.Elements(D + "prop").Elements())
                {
                    if (property.Name == D + "resourcetype" && property.Element(D + "collection") is not null)
                    {
                        kind = RemoteEntryKind.Directory;
                    }
                    else if (property.Name == D + "getcontentlength")
                    {
                        length = Number(property.Value);
                    }
                    else if (property.Name == D + "getlastmodified")
                    {
                        modified = HttpDate.TryParse(property.Value.Trim(), out DateTimeOffset when) ? when : null;
                    }
                    else if (property.Name == D + "quota-available-bytes")
                    {
                        available = Number(property.Value);
                    }
                    else if (property.Name == D + "quota-used-bytes")
                    {
                        used = Number(property.Value);
                    }
                }
            }

            resources.Add(new DavResource(
                Href(hrefs[0].Value.Trim(), origin),
                StatusOf(response.Element(D + "status")),
                kind,
                kind == RemoteEntryKind.Directory ? null : length,
                modified,
                available,
                used));
        }

        return resources;
    }

    /// <summary>The code in a <c>status</c> element, such as <c>HTTP/1.1 200 OK</c>.</summary>
    public static int? StatusOf(XElement? status)
    {
        if (status is null)
        {
            return null;
        }

        string[] parts = status.Value.Trim().Split(' ', 3);
        return parts.Length >= 2 && int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int code)
            ? code
            : throw new TransferProtocolException("The server sent a malformed status.");
    }

    private static long? Number(string text) =>
        long.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out long value) ? value : null;

    /// <summary>
    /// The decoded names of an href (RFC 4918 section 8.3): an absolute path, or a URL on the same scheme, host and port. It is
    /// taken apart here and not by a URL class, which would tidy away the very segments that have to be refused.
    /// </summary>
    public static IReadOnlyList<string> Href(string href, Uri origin)
    {
        if (href.Length == 0 || href.Length > 32 * 1024 || href.AsSpan().ContainsAny('?', '#'))
        {
            throw Refused();
        }

        if (href[0] != '/' || href.StartsWith("//", StringComparison.Ordinal))
        {
            int scheme = href.IndexOf("://", StringComparison.Ordinal);
            if (scheme <= 0)
            {
                throw Refused();
            }

            int path = href.IndexOf('/', scheme + 3);
            string authority = path < 0 ? href : href[..path];
            if (!Uri.TryCreate(authority, UriKind.Absolute, out Uri? named) || !SameOrigin(named, origin) || named.UserInfo.Length > 0
                || authority.Contains('\\', StringComparison.Ordinal))
            {
                throw Refused();
            }

            href = path < 0 ? "/" : href[path..];
        }

        return Segments(href);
    }

    public static bool SameOrigin(Uri one, Uri other) =>
        one.Scheme == other.Scheme && one.Port == other.Port && string.Equals(one.IdnHost, other.IdnHost, StringComparison.OrdinalIgnoreCase);

    /// <summary>Splits an absolute URL path into decoded names, refusing any that is not a single well-formed name.</summary>
    public static IReadOnlyList<string> Segments(string path)
    {
        string[] raw = path.Split('/');
        List<string> names = [];
        for (int i = 1; i < raw.Length; i++)
        {
            if (raw[i].Length == 0)
            {
                // Only a trailing slash may leave an empty name.
                if (i == raw.Length - 1)
                {
                    break;
                }

                throw Refused();
            }

            string name = Decode(raw[i]);
            if (name is "." or ".." || name.Contains('/', StringComparison.Ordinal) || name.Contains('\uFFFD', StringComparison.Ordinal)
                || name.Any(char.IsControl))
            {
                throw Refused();
            }

            names.Add(name);
        }

        return names;
    }

    private static string Decode(string segment)
    {
        if (!segment.Contains('%', StringComparison.Ordinal))
        {
            return segment;
        }

        byte[] bytes = new byte[Encoding.UTF8.GetByteCount(segment)];
        int length = 0;
        for (int i = 0; i < segment.Length;)
        {
            if (segment[i] == '%')
            {
                if (i + 2 >= segment.Length || !char.IsAsciiHexDigit(segment[i + 1]) || !char.IsAsciiHexDigit(segment[i + 2]))
                {
                    throw Refused();
                }

                bytes[length++] = byte.Parse(segment.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                i += 3;
            }
            else
            {
                int next = segment.IndexOf('%', i);
                next = next < 0 ? segment.Length : next;
                length += Encoding.UTF8.GetBytes(segment.AsSpan(i, next - i), bytes.AsSpan(length));
                i = next;
            }
        }

        try
        {
            return Strict.GetString(bytes, 0, length);
        }
        catch (DecoderFallbackException)
        {
            throw Refused();
        }
    }

    private static PermissionDeniedException Refused() =>
        new("The server named a resource that is not a well-formed name on this server.");
}
