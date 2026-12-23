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

    /// <summary>
    /// The host this server logs users in on, its own when it was started with <c>Listen</c>. Use it to end a user's sessions
    /// (<see cref="TransferHost.EndSessionsAsync"/>).
    /// </summary>
    public TransferHost Host => _http.Settings.Host;

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint => _http.LocalEndPoint;

    /// <summary>
    /// Starts an HTTPS WebDAV server with Basic authentication. Other events, limits and audit are set through <see
    /// cref="Start"/>.
    /// </summary>
    /// <param name="port">The port, 443 by convention; 0 picks a free one.</param>
    /// <param name="tls">The server's certificate.</param>
    /// <param name="auth">Decides who may log in and where their files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed, with the user, the path and the
    /// file open for reading; the stream is closed when the callback returns. A callback that needs nothing to await can be
    /// a plain lambda; for one that does, use <c>async</c>. What it throws is not sent to the client, which already has the
    /// file stored: it is audited as a failed handler. Opening the file is one read request on cloud storage; the form
    /// taking an <see cref="UploadEvent"/> opens nothing.</param>
    /// <param name="preCommit">Asked once the whole file has arrived and before anyone can see it, with the user, the path
    /// and the staged content. False refuses the upload and nothing is stored. When null, every upload is accepted.</param>
    /// <param name="onError">Told of an exception thrown by <paramref name="onUpload"/>, <paramref name="preCommit"/> or
    /// <paramref name="auth"/>, and of storage failures. When null, each one's type and stack trace, without its message, is
    /// written to standard error.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static WebDavServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator auth,
        Func<User, VirtualPath, Stream, Task> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, tls, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    /// <inheritdoc cref="Listen(int, TlsSettings, IUserAuthenticator, Func{User, VirtualPath, Stream, Task}, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static WebDavServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator auth,
        Action<User, VirtualPath, Stream> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, tls, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    /// <summary>
    /// The same server, told of each upload as an <see cref="UploadEvent"/>, which carries the file's details and the connection.
    /// </summary>
    /// <param name="port">The port, 443 by convention; 0 picks a free one.</param>
    /// <param name="tls">The server's certificate.</param>
    /// <param name="auth">Decides who may log in and where their files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed; none when null.</param>
    /// <param name="preCommit">Asked once the whole file has arrived and before anyone can see it, with the user, the path
    /// and the staged content. False refuses the upload and nothing is stored. When null, every upload is accepted.</param>
    /// <param name="onError">Told of an exception thrown by <paramref name="onUpload"/>, <paramref name="preCommit"/> or
    /// <paramref name="auth"/>, and of storage failures. When null, each one's type and stack trace, without its message, is
    /// written to standard error.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    public static WebDavServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator auth,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, tls, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    private static WebDavServer StartWith(int port, TlsSettings tls, IUserAuthenticator auth, TransferEvents events, IPAddress? address) =>
        Start(new WebDavServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = auth, Events = events }),
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            Tls = tls,
            OnError = events.OnHandlerError ?? ErrorReport.ToStandardError,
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
    /// <summary>
    /// Serves until Ctrl+C or SIGTERM, until <paramref name="cancellationToken"/> is cancelled, or until the server is stopped
    /// some other way; then returns once it has stopped. A signal or the token stops it as <see cref="StopAsync"/> does, giving
    /// transfers in progress 10 seconds before they are cut off; a second signal ends the process. The signals are taken only
    /// while this is being awaited.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken = default) =>
        ServerRun.UntilStoppedAsync(StopAsync, _http.Stopping, cancellationToken);

    /// <summary>Stops, giving requests in progress 10 seconds.</summary>
    public ValueTask DisposeAsync() => _http.DisposeAsync();
}
