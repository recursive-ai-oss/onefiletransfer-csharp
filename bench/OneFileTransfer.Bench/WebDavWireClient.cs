using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using System.Xml;

namespace OneFileTransfer.Bench;

/// <summary>The one WebDAV client both servers are driven with: HttpClient over HTTP/1.1, with Basic authentication sent at once.</summary>
internal sealed class WebDavWireClient : IBenchClient
{
    // Both servers are asked for the same four properties, so that both send the same amount back.
    private const string Properties =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><propfind xmlns=\"DAV:\"><prop><resourcetype/><getcontentlength/>"
        + "<getlastmodified/><displayname/></prop></propfind>";

    private readonly HttpClient _http;

    public WebDavWireClient(int port, Tls tls, string user, string password)
    {
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            ConnectCallback = async (context, cancellationToken) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, cancellationToken);
                var stream = new SslStream(new NetworkStream(socket, ownsSocket: true));
                await stream.AuthenticateAsClientAsync(tls.Options(), cancellationToken);
                tls.Record(stream);
                return stream;
            },
        };

        // The connection is already secured by the callback, so the address is written as http to stop a second handshake.
        _http = new HttpClient(handler) { BaseAddress = new Uri($"http://localhost:{port}/"), Timeout = TimeSpan.FromMinutes(5) };
        _http.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}")));
    }

    public async Task UploadAsync(string path, ReadOnlyMemory<byte> content) =>
        (await SendAsync(HttpMethod.Put, path, new ReadOnlyMemoryContent(content))).Dispose();

    public async Task<int> DownloadAsync(string path, byte[] into)
    {
        using HttpResponseMessage response = await SendAsync(HttpMethod.Get, path, null);
        await using Stream body = await response.Content.ReadAsStreamAsync();
        int length = 0;
        int read;
        while (length < into.Length && (read = await body.ReadAsync(into.AsMemory(length))) > 0)
        {
            length += read;
        }

        return await body.ReadAsync(new byte[1]) == 0 ? length : throw new IOException("The server sent more than the file holds.");
    }

    public async Task<int> ListAsync(string path)
    {
        var content = new StringContent(Properties, Encoding.UTF8, "application/xml");
        using HttpResponseMessage response = await SendAsync(new HttpMethod("PROPFIND"), path + "/", content);
        await using Stream body = await response.Content.ReadAsStreamAsync();
        using var xml = XmlReader.Create(body, new XmlReaderSettings { Async = true, DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        int responses = 0;
        while (await xml.ReadAsync())
        {
            if (xml.NodeType == XmlNodeType.Element && xml.LocalName == "response" && xml.NamespaceURI == "DAV:")
            {
                responses++;
            }
        }

        // The directory itself is one of them.
        return responses - 1;
    }

    public ValueTask DisposeAsync()
    {
        _http.Dispose();
        return default;
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, HttpContent? content)
    {
        using var request = new HttpRequestMessage(method, path) { Content = content, Version = HttpVersion.Version11 };
        if (method.Method == "PROPFIND")
        {
            request.Headers.Add("Depth", "1");
        }

        HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
        return response.IsSuccessStatusCode
            ? response
            : throw new IOException($"{method} {path}: {(int)response.StatusCode} {response.ReasonPhrase}");
    }
}
