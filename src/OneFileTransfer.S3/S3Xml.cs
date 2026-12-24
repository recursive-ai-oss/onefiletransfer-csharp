using System.Globalization;
using System.Text;
using System.Xml;

namespace RecursiveAI.OneFileTransfer.S3;

// The XML documents of the Amazon S3 API reference.
internal static class S3Xml
{
    private const string Namespace = "http://s3.amazonaws.com/doc/2006-03-01/";

    private static readonly XmlWriterSettings WriterSettings = new()
    {
        Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
        // Names have no control characters; anything else a name can hold is written as it is.
        CheckCharacters = false,
    };

    public static byte[] Write(string root, Action<XmlWriter> content, bool inNamespace = true)
    {
        var buffer = new MemoryStream();
        using (var writer = XmlWriter.Create(buffer, WriterSettings))
        {
            writer.WriteStartDocument();
            if (inNamespace)
            {
                writer.WriteStartElement(root, Namespace);
            }
            else
            {
                writer.WriteStartElement(root);
            }

            content(writer);
            writer.WriteEndElement();
            writer.WriteEndDocument();
        }

        return buffer.ToArray();
    }

    public static void Element(this XmlWriter writer, string name, string value) => writer.WriteElementString(name, value);

    public static void Element(this XmlWriter writer, string name, long value) =>
        writer.WriteElementString(name, value.ToString(CultureInfo.InvariantCulture));

    public static void Element(this XmlWriter writer, string name, bool value) => writer.WriteElementString(name, value ? "true" : "false");

    public static void Element(this XmlWriter writer, string name, DateTimeOffset value) =>
        writer.WriteElementString(name, value.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture));

    public static void Group(this XmlWriter writer, string name, Action content)
    {
        writer.WriteStartElement(name);
        content();
        writer.WriteEndElement();
    }

    // Reads a request document into a tree of name, text and children. No DTD, no external reference, bounded depth and count.
    public static XmlNode Read(byte[] document, string expectedRoot, int maxElements)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = document.Length + 1L,
            IgnoreComments = true,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            using var reader = XmlReader.Create(new MemoryStream(document, writable: false), settings);
            Stack<XmlNode> open = new();
            XmlNode? root = null;
            int elements = 0;
            while (reader.Read())
            {
                switch (reader.NodeType)
                {
                    case XmlNodeType.Element:
                        if (++elements > maxElements)
                        {
                            throw S3Error.MalformedXml();
                        }

                        var node = new XmlNode(reader.LocalName);
                        if (open.TryPeek(out XmlNode? parent))
                        {
                            parent.Children.Add(node);
                        }
                        else
                        {
                            root = node;
                        }

                        if (!reader.IsEmptyElement)
                        {
                            open.Push(node);
                            if (open.Count > 8)
                            {
                                throw S3Error.MalformedXml();
                            }
                        }

                        break;
                    case XmlNodeType.Text or XmlNodeType.CDATA or XmlNodeType.Whitespace or XmlNodeType.SignificantWhitespace:
                        // A key may be nothing but spaces, so white space counts where there are no child elements.
                        open.Peek().Append(reader.Value);
                        break;
                    case XmlNodeType.EndElement:
                        open.Pop();
                        break;
                }
            }

            return root?.Name == expectedRoot ? root : throw S3Error.MalformedXml();
        }
        catch (Exception e) when (e is XmlException or InvalidOperationException or ArgumentException)
        {
            throw S3Error.MalformedXml();
        }
    }

    public sealed class XmlNode(string name)
    {
        private StringBuilder? _text;

        public string Name { get; } = name;

        public string Text => _text?.ToString() ?? "";

        public List<XmlNode> Children { get; } = [];

        public void Append(string text) => (_text ??= new StringBuilder()).Append(text);

        public string? Value(string name) => Children.Find(c => c.Name == name)?.Text;
    }
}
