using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using RecursiveAI.OneFileTransfer.Http;

namespace OneFileTransfer.Fuzz;

// A request and its response in memory, for driving a handler without a server in front of it.
internal sealed class MemoryExchange : HttpExchange
{
    private readonly HttpRequestTarget _target;
    private readonly MemoryStream _response;

    public MemoryExchange(string method, HttpRequestTarget target, HttpFields headers, byte[] body)
        : this(method, target, headers, body, new MemoryStream())
    {
    }

    private MemoryExchange(string method, HttpRequestTarget target, HttpFields headers, byte[] body, MemoryStream response)
    {
        Method = method;
        _response = response;
        _target = target;
        RequestHeaders = headers;
        RequestBody = new MemoryStream(body, writable: false);
        RequestContentLength = headers["Transfer-Encoding"] is null ? body.Length : null;
    }

    public override string Method { get; }

    public override HttpRequestTarget Target => _target;

    public override HttpFields RequestHeaders { get; }

    public override long? RequestContentLength { get; }

    public override Stream RequestBody { get; }

    public override HttpFields RequestTrailers { get; } = new();

    public override int StatusCode { get; set; } = 200;

    public override HttpFields ResponseHeaders { get; } = new();

    public override long? ResponseContentLength { get; set; }

    public override Stream ResponseBody => _response;

    public override bool ResponseStarted => _response.Length > 0;

    public override bool SupportsResponseTrailers => true;

    public override HttpFields ResponseTrailers { get; } = new();

    public override IPEndPoint? RemoteEndPoint { get; } = new(IPAddress.Loopback, 50000);

    public override IPEndPoint? LocalEndPoint { get; } = new(IPAddress.Loopback, 443);

    public override bool IsEncrypted => true;

    public override X509Certificate2? ClientCertificate => null;

    public override CancellationToken Aborted => default;

    public byte[] Response => _response.ToArray();
}

// One request of a script: a line "METHOD target", header lines, an empty line and the body. Requests are separated by a
// line holding only "~". {lock}, {upload} and {etag} stand for what an earlier response gave.
internal sealed class ScriptedRequest
{
    public required string Method { get; init; }

    public required string Target { get; set; }

    public required List<(string Name, string Value)> Headers { get; init; }

    public required byte[] Body { get; set; }

    public string? Header(string name) => Headers.Find(h => string.Equals(h.Name, name, StringComparison.OrdinalIgnoreCase)).Value;

    public static ScriptedRequest? Read(byte[] record, IReadOnlyDictionary<string, string> remembered)
    {
        // Latin-1 keeps every byte of a body as it is.
        string text = Encoding.Latin1.GetString(record);
        foreach ((string name, string value) in remembered)
        {
            text = text.Replace(name, value, StringComparison.Ordinal);
        }

        int split = text.IndexOf("\n\n", StringComparison.Ordinal);
        string[] head = (split < 0 ? text : text[..split]).Split('\n');
        string[] line = head[0].Split(' ', 2);
        if (line.Length < 2 || line[0].Length == 0)
        {
            return null;
        }

        var headers = new List<(string, string)>();
        foreach (string field in head.Skip(1).Take(32))
        {
            if (field.IndexOf(':', StringComparison.Ordinal) is var colon and > 0)
            {
                headers.Add((field[..colon], field[(colon + 1)..].Trim()));
            }
        }

        return new ScriptedRequest
        {
            Method = line[0],
            Target = line[1],
            Headers = headers,
            Body = split < 0 ? [] : Encoding.Latin1.GetBytes(text[(split + 2)..]),
        };
    }

    // Null where the HTTP server would have refused the request before any handler saw it.
    public MemoryExchange? ToExchange()
    {
        if (!HttpRequestTarget.TryParse(Target, out HttpRequestTarget? target) || !Method.All(char.IsAsciiLetterUpper))
        {
            return null;
        }

        var fields = new HttpFields();
        foreach ((string name, string value) in Headers)
        {
            try
            {
                fields.Add(name, value);
            }
            catch (ArgumentException)
            {
                return null;
            }
        }

        return new MemoryExchange(Method, target, fields, Body);
    }
}
