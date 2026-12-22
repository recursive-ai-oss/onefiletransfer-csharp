using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Http;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.S3;

/// <summary>
/// An S3-compatible server over a <see cref="TransferHost"/>: the objects and multipart operations of the Amazon S3 REST API,
/// with AWS Signature Version 4 in headers, presigned URLs and chunked payloads. Each user's buckets are the directories at the
/// top of their root. It accepts connections from the moment it is created.
/// </summary>
public sealed class S3Server : IAsyncDisposable
{
    private readonly HttpServer _server;

    private S3Server(HttpServer server) => _server = server;

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint => _server.LocalEndPoint;

    /// <summary>Starts a server.</summary>
    /// <param name="port">The port; 0 picks a free one.</param>
    /// <param name="tls">
    /// The server's certificate, or null to serve plaintext HTTP, where anyone on the path can read the data and reuse a
    /// presigned URL until it expires.
    /// </param>
    /// <param name="authenticator">
    /// Decides who may sign requests and where their files live. It has to look up access keys (<see cref="IAccessKeyProvider"/>),
    /// as the built-in providers do.
    /// </param>
    /// <param name="onUpload">Called once for each completed object, after it is committed.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="ArgumentException">The authenticator has no access keys to look up.</exception>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static S3Server Listen(
        int port,
        TlsSettings? tls,
        IUserAuthenticator authenticator,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null) =>
        Start(new S3ServerSettings
        {
            Host = new TransferHost(new TransferHostSettings
            {
                Authenticator = authenticator,
                AccessKeys = authenticator as IAccessKeyProvider
                    ?? throw new ArgumentException("The authenticator has no access keys to look up.", nameof(authenticator)),
                Events = new TransferEvents { OnUpload = onUpload },
            }),
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            Tls = tls,
        });

    /// <summary>Starts a server.</summary>
    /// <exception cref="ArgumentException">The settings contradict each other.</exception>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    public static S3Server Start(S3ServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        var handler = new S3RequestHandler(settings);
        return new S3Server(HttpServer.Listen(new HttpServerSettings
        {
            Host = settings.Host,
            Handler = handler.HandleAsync,
            EndPoint = settings.EndPoint,
            Tls = settings.Tls,
            Protocol = S3RequestHandler.Protocol,
            OnError = settings.OnError,
        }));
    }

    /// <summary>
    /// Stops accepting and closes idle connections; requests in progress are allowed to finish until
    /// <paramref name="cancellationToken"/> is cancelled, after which they are cut off.
    /// </summary>
    public Task StopAsync(CancellationToken cancellationToken = default) => _server.StopAsync(cancellationToken);

    /// <summary>Stops the server, cutting off requests that do not end within a few seconds.</summary>
    public ValueTask DisposeAsync() => _server.DisposeAsync();
}
