using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.As2;

/// <summary>An AS2 server over a <see cref="TransferHost"/>. It accepts connections from the moment it is created.</summary>
public sealed class As2Server : IAsyncDisposable
{
    private readonly HttpServer _http;
    private readonly As2Handler _handler;

    private As2Server(HttpServer http, As2Handler handler)
    {
        _http = http;
        _handler = handler;
    }

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint => _http.LocalEndPoint;

    /// <summary>
    /// Starts a server that takes signed and encrypted messages from the partners given, as their profiles say, at any path.
    /// Each partner's files go to the user the authenticator gives for a <see cref="PartnerCredential"/>, which configured users
    /// answer under the partner's name. Messages already received are remembered in memory only.
    /// </summary>
    /// <param name="port">The port; 0 picks a free one.</param>
    /// <param name="identity">Our name and keys.</param>
    /// <param name="partners">The partners.</param>
    /// <param name="authenticator">Decides where each partner's files live.</param>
    /// <param name="onUpload">Called once for each file, after it is committed.</param>
    /// <param name="tls">The server's certificate for HTTPS; plain HTTP when null.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        IUserAuthenticator authenticator,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        TlsSettings? tls = null,
        IPAddress? address = null) =>
        Start(new As2ServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = authenticator, Events = new TransferEvents { OnUpload = onUpload } }),
            Identity = identity,
            Partners = partners,
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            Tls = tls,
        });

    /// <summary>Starts a server.</summary>
    /// <exception cref="ArgumentException">There is no endpoint, or the settings contradict each other.</exception>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    public static As2Server Start(As2ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        if (settings.EndPoint is not { } endPoint)
        {
            throw new ArgumentException("A listening server needs an endpoint.", nameof(settings));
        }

        var handler = new As2Handler(settings);
        HttpServer http = HttpServer.Listen(new HttpServerSettings
        {
            Host = settings.Host,
            Handler = handler.HandleAsync,
            EndPoint = endPoint,
            Tls = settings.Tls,
            Protocol = "as2",
            OnError = settings.OnError,
        });
        return new As2Server(http, handler);
    }

    /// <summary>
    /// Stops accepting, and lets the requests in progress and then the delayed receipts still being posted finish until
    /// <paramref name="cancellationToken"/> is cancelled, after which they are cut off.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _http.StopAsync(cancellationToken).ConfigureAwait(false);
        await _handler.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Stops, giving requests in progress 10 seconds.</summary>
    public async ValueTask DisposeAsync()
    {
        await _http.DisposeAsync().ConfigureAwait(false);
        await _handler.DisposeAsync().ConfigureAwait(false);
    }
}
