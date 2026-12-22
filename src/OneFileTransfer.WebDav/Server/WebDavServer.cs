using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.WebDav;

/// <summary>A WebDAV server (RFC 4918 classes 1 and 2) over a <see cref="TransferHost"/>. It serves from the moment it is created.</summary>
public sealed class WebDavServer : IAsyncDisposable
{
    private readonly HttpServer _http;

    private WebDavServer(HttpServer http) => _http = http;

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint => _http.LocalEndPoint;

    /// <summary>Starts an HTTPS WebDAV server with Basic authentication.</summary>
    /// <param name="port">The port, 443 by convention; 0 picks a free one.</param>
    /// <param name="tls">The server's certificate.</param>
    /// <param name="authenticator">Decides who may log in and where their files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static WebDavServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator authenticator,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null) =>
        Start(new WebDavServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = authenticator, Events = new TransferEvents { OnUpload = onUpload } }),
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            Tls = tls,
        });

    /// <summary>Starts a server.</summary>
    /// <exception cref="ArgumentException">The settings are out of range, or there is no TLS and plaintext was not allowed.</exception>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    public static WebDavServer Start(WebDavServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.EndPoint);
        if (settings.Tls is null && !settings.AllowBasicOverPlaintext)
        {
            throw new ArgumentException("Without TLS, set AllowBasicOverPlaintext to serve plaintext.", nameof(settings));
        }

        var handler = new WebDavHandler(settings);
        return new WebDavServer(HttpServer.Listen(new HttpServerSettings
        {
            Host = settings.Host,
            EndPoint = settings.EndPoint,
            Tls = settings.Tls,
            Handler = handler.HandleAsync,
            Protocol = WebDavHandler.Protocol,
            AllowedHosts = settings.AllowedHosts,
            OnError = settings.OnError,
        }));
    }

    /// <summary>Stops accepting and waits for requests in progress; cancelling the token cuts off what is left.</summary>
    public Task StopAsync(CancellationToken cancellationToken = default) => _http.StopAsync(cancellationToken);

    /// <summary>Stops, giving requests in progress 10 seconds.</summary>
    public ValueTask DisposeAsync() => _http.DisposeAsync();
}
