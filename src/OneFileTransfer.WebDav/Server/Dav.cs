using System.Xml;
using System.Xml.Linq;
using RecursiveAI.OneFileTransfer.Http;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>XML in and out. Request documents may not have a DTD, reach outside themselves or nest deeply.</summary>
internal static class Dav
{
    private const int MaxDepth = 32;
    private const int MaxNodes = 10_000;

    public static readonly XNamespace Ns = "DAV:";

    /// <summary>The namespace of the properties the Windows client sets.</summary>
    public static readonly XNamespace Windows = "urn:schemas-microsoft-com:";

    /// <summary>The root element of a request body, or null when there is no body.</summary>
    /// <exception cref="DavException">Not well-formed, has a DTD, or is too deep or large (400).</exception>
    public static XElement? Parse(byte[] document)
    {
        if (document.Length == 0)
        {
            return null;
        }

        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        try
        {
            // Walked once first: building a tree from a deeply nested document is what the depth limit is there to prevent.
            using (XmlReader check = XmlReader.Create(new MemoryStream(document), settings))
            {
                int nodes = 0;
                while (check.Read())
                {
                    nodes += 1 + check.AttributeCount;
                    if (check.Depth > MaxDepth || nodes > MaxNodes)
                    {
                        throw new DavException(400);
                    }
                }
            }

            using XmlReader reader = XmlReader.Create(new MemoryStream(document), settings);
            return XDocument.Load(reader).Root;
        }
        catch (XmlException)
        {
            throw new DavException(400);
        }
    }

    /// <summary>A name or value from storage or a peer may hold characters XML cannot.</summary>
    public static string Text(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (char.IsHighSurrogate(value[i]) && i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
            {
                i++;
            }
            else if (!XmlConvert.IsXmlChar(value[i]))
            {
                value = string.Concat(value.AsSpan(0, i), "?", value.AsSpan(i + 1));
            }
        }

        return value;
    }

    public static string Status(int status) => $"HTTP/1.1 {status} {HttpStatus.ReasonPhrase(status)}";
}

/// <summary>Writes a document to the response a piece at a time, so that a long listing is not held in memory.</summary>
internal sealed class DavWriter : IDisposable
{
    private const int FlushBytes = 32 * 1024;

    private readonly HttpExchange _exchange;
    private readonly MemoryStream _buffer = new();

    public DavWriter(HttpExchange exchange, int status, string root)
    {
        _exchange = exchange;
        exchange.StatusCode = status;
        exchange.ResponseHeaders["Content-Type"] = "application/xml; charset=utf-8";
        Xml = XmlWriter.Create(_buffer, new XmlWriterSettings { Encoding = new System.Text.UTF8Encoding(false), CloseOutput = false });
        Xml.WriteStartDocument();
        Xml.WriteStartElement("D", root, Dav.Ns.NamespaceName);
    }

    public XmlWriter Xml { get; }

    public void Element(XElement element) => element.WriteTo(Xml);

    /// <summary>Sends what has collected once there is enough of it.</summary>
    public async ValueTask FlushIfLargeAsync()
    {
        Xml.Flush();
        if (_buffer.Length >= FlushBytes)
        {
            await SendAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask EndAsync()
    {
        Xml.WriteEndElement();
        Xml.Flush();
        await SendAsync().ConfigureAwait(false);
    }

    public void Dispose() => Xml.Dispose();

    private async ValueTask SendAsync()
    {
        await _exchange.ResponseBody.WriteAsync(_buffer.GetBuffer().AsMemory(0, (int)_buffer.Length), _exchange.Aborted).ConfigureAwait(false);
        _buffer.SetLength(0);
    }
}
