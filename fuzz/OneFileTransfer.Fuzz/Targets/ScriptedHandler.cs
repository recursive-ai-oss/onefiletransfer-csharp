using System.Globalization;
using System.Net;
using System.Net.Http;

namespace OneFileTransfer.Fuzz;

// The server a client talks to: each request takes the next scripted response, a status line, header lines, an empty line
// and the body, separated by a line holding only "~". When they run out, every request is answered 404.
internal sealed class ScriptedHandler(byte[] script) : HttpMessageHandler
{
    private readonly List<byte[]> _responses = Fuzzing.Split(script, "\n~\n", 48);
    private int _next;
    private int _requests;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // A client that keeps asking would otherwise go on for ever.
        Fuzzing.Require(Interlocked.Increment(ref _requests) <= 2000, "requests without bound");
        if (request.Content is { } content)
        {
            await content.CopyToAsync(Stream.Null, cancellationToken);
        }

        int index = Interlocked.Increment(ref _next) - 1;
        string text = index < _responses.Count ? Encoding.Latin1.GetString(_responses[index]) : "404\n\n";
        int split = text.IndexOf("\n\n", StringComparison.Ordinal);
        string[] head = (split < 0 ? text : text[..split]).Split('\n');
        int.TryParse(head[0], CultureInfo.InvariantCulture, out int status);
        var response = new HttpResponseMessage((HttpStatusCode)(status is >= 100 and <= 599 ? status : 500))
        {
            RequestMessage = request,
            Content = new ByteArrayContent(split < 0 ? [] : Encoding.Latin1.GetBytes(text[(split + 2)..])),
        };
        foreach (string field in head.Skip(1).Take(32))
        {
            if (field.IndexOf(':', StringComparison.Ordinal) is var colon and > 0)
            {
                string name = field[..colon];
                string value = field[(colon + 1)..].Trim();
                // A name no HTTP client would accept from a server is left out.
                try
                {
                    if (!response.Headers.TryAddWithoutValidation(name, value))
                    {
                        response.Content.Headers.Remove(name);
                        response.Content.Headers.TryAddWithoutValidation(name, value);
                    }
                }
                catch (FormatException)
                {
                }
            }
        }

        return response;
    }
}
