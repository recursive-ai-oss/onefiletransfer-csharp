using System.Linq;
using System.Text;
using RecursiveAI.OneFileTransfer.Limits;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>A parsed request line and header section, with the body framing they decide.</summary>
internal sealed class Http1RequestHead
{
    private const int MaxLeadingEmptyLines = 4;

    public required string Method { get; init; }

    public required HttpRequestTarget Target { get; init; }

    public required HttpFields Headers { get; init; }

    public required bool IsHttp10 { get; init; }

    /// <summary>The body length, or null for a chunked body.</summary>
    public long? ContentLength { get; private set; }

    public bool ExpectsContinue { get; private set; }

    public bool KeepAlive { get; private set; }

    /// <summary>Reads one head. Null when the stream ends before it starts.</summary>
    /// <exception cref="TransferProtocolException">Refused; the reply code is the status to send before closing.</exception>
    public static async ValueTask<Http1RequestHead?> ReadAsync(Http1Input input, TransferLimits limits, CancellationToken cancellationToken)
    {
        int budget = limits.MaxRequestHeaderBytes;
        ReadOnlyMemory<byte>? line;

        // RFC 9112 §2.2: empty lines before the request line are ignored.
        int empty = 0;
        do
        {
            line = await input.ReadLineAsync(budget, 414, cancellationToken).ConfigureAwait(false);
            if (line is null)
            {
                return null;
            }

            if (line.Value.IsEmpty && ++empty > MaxLeadingEmptyLines)
            {
                throw Http1Input.Malformed("Empty lines in place of a request.");
            }
        }
        while (line.Value.IsEmpty);

        budget -= line.Value.Length + 2;
        (string method, HttpRequestTarget target, bool http10) = ParseRequestLine(line.Value.Span);

        var headers = new HttpFields();
        await ReadFieldsAsync(input, headers, budget, limits.MaxRequestHeaders, cancellationToken).ConfigureAwait(false);

        var head = new Http1RequestHead { Method = method, Target = target, Headers = headers, IsHttp10 = http10 };
        head.Interpret();
        return head;
    }

    /// <summary>Reads field lines up to the empty line that ends a header or trailer section.</summary>
    public static async ValueTask ReadFieldsAsync(
        Http1Input input, HttpFields fields, int budget, int maxFields, CancellationToken cancellationToken)
    {
        while (true)
        {
            if (budget < 2)
            {
                throw Http1Input.Malformed("The fields are too large.", 431);
            }

            ReadOnlyMemory<byte> line = await input.ReadLineAsync(budget, 431, cancellationToken).ConfigureAwait(false)
                ?? throw Http1Input.Malformed("The connection ended inside the fields.");
            if (line.IsEmpty)
            {
                return;
            }

            budget -= line.Length + 2;
            if (fields.Count == maxFields)
            {
                throw Http1Input.Malformed("Too many fields.", 431);
            }

            AddField(fields, line.Span);
        }
    }

    private static void AddField(HttpFields fields, ReadOnlySpan<byte> line)
    {
        // RFC 9112 §5.2: a line folded onto the one before is refused.
        if (line[0] is (byte)' ' or (byte)'\t')
        {
            throw Http1Input.Malformed("A field line starts with white space.");
        }

        int colon = line.IndexOf((byte)':');
        if (colon <= 0)
        {
            throw Http1Input.Malformed("A field line has no name.");
        }

        // The token check also refuses white space before the colon (§5.1).
        string name = Encoding.Latin1.GetString(line[..colon]);
        string value = Encoding.Latin1.GetString(line[(colon + 1)..].Trim(" \t"u8));
        if (!HttpFields.IsToken(name) || !HttpFields.IsFieldValue(value))
        {
            throw Http1Input.Malformed("A field holds a forbidden character.");
        }

        fields.Append(name, value);
    }

    internal static (string Method, HttpRequestTarget Target, bool Http10) ParseRequestLine(ReadOnlySpan<byte> line)
    {
        int first = line.IndexOf((byte)' ');
        int last = line.LastIndexOf((byte)' ');
        if (first <= 0 || last == first)
        {
            throw Http1Input.Malformed("Malformed request line.");
        }

        string method = Encoding.Latin1.GetString(line[..first]);
        string target = Encoding.Latin1.GetString(line[(first + 1)..last]);
        ReadOnlySpan<byte> version = line[(last + 1)..];
        if (!HttpFields.IsToken(method)
            || version.Length != 8 || !version.StartsWith("HTTP/"u8)
            || !char.IsAsciiDigit((char)version[5]) || version[6] != '.' || !char.IsAsciiDigit((char)version[7]))
        {
            throw Http1Input.Malformed("Malformed request line.");
        }

        if (version[5] != '1')
        {
            throw Http1Input.Malformed("Unsupported HTTP version.", 505);
        }

        if (method == "CONNECT")
        {
            throw Http1Input.Malformed("CONNECT is not supported.", 501);
        }

        // RFC 9112 §3.2.4: the asterisk form is for OPTIONS alone.
        if (!HttpRequestTarget.TryParse(target, out HttpRequestTarget? parsed) || (target == "*" && method != "OPTIONS"))
        {
            throw Http1Input.Malformed("Malformed request target.");
        }

        return (method, parsed, version[7] == '0');
    }

    // RFC 9112 §3.2 and §6: Host, the framing of the body, expectations and persistence.
    private void Interpret()
    {
        IReadOnlyList<string> hosts = Headers.GetValues("Host");
        if (hosts.Count > 1 || (hosts.Count == 0 && !IsHttp10) || (hosts.Count == 1 && !HttpRequestTarget.IsHost(hosts[0])))
        {
            throw Http1Input.Malformed("A request needs exactly one valid Host field.");
        }

        IReadOnlyList<string> codings = Headers.GetValues("Transfer-Encoding");
        IReadOnlyList<string> lengths = Headers.GetValues("Content-Length");
        if (codings.Count > 0)
        {
            // Anything that two readers could frame differently is refused rather than repaired.
            if (IsHttp10 || lengths.Count > 0 || codings.Count > 1)
            {
                throw Http1Input.Malformed("Ambiguous message framing.");
            }

            string[] list = codings[0].Split(',', StringSplitOptions.TrimEntries);
            bool endsChunked = string.Equals(list[^1], "chunked", StringComparison.OrdinalIgnoreCase);
            if (!endsChunked || list[..^1].Any(c => string.Equals(c, "chunked", StringComparison.OrdinalIgnoreCase)))
            {
                throw Http1Input.Malformed("Chunked must be the last coding and applied once.");
            }

            if (list.Length > 1)
            {
                throw Http1Input.Malformed("Unsupported transfer coding.", 501);
            }

            ContentLength = null;
        }
        else if (lengths.Count > 0)
        {
            string text = lengths[0];
            if (lengths.Count > 1 || text.Length is 0 or > 18 || text.AsSpan().ContainsAnyExceptInRange('0', '9'))
            {
                throw Http1Input.Malformed("Invalid Content-Length.");
            }

            ContentLength = long.Parse(text, System.Globalization.CultureInfo.InvariantCulture);
        }
        else
        {
            ContentLength = 0;
        }

        if (Headers["Expect"] is { } expect)
        {
            if (!string.Equals(expect, "100-continue", StringComparison.OrdinalIgnoreCase))
            {
                throw Http1Input.Malformed("Unsupported expectation.", 417);
            }

            ExpectsContinue = !IsHttp10 && ContentLength != 0;
        }

        KeepAlive = !Headers.HasToken("Connection", "close") && (!IsHttp10 || Headers.HasToken("Connection", "keep-alive"));
    }
}
