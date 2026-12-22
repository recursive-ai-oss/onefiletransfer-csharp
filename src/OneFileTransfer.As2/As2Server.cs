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
    /// Starts a server as the form taking an authenticator does, with no users to set up: the partners' files go to a storage target.
    /// </summary>
    /// <param name="port">The port; 0 picks a free one.</param>
    /// <param name="identity">Our name and keys.</param>
    /// <param name="partners">The partners.</param>
    /// <param name="storage">Where received files go. By default each partner has a directory of its own, named by its <see
    /// cref="As2Partner.UserName"/> or else its name, which has to be usable as one.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed, with the user, the path and the
    /// file open for reading; the stream is closed when the callback returns. A callback that needs nothing to await can be
    /// a plain lambda; for one that does, use <c>async</c>. What it throws is not sent to the client, which already has the
    /// file stored: it is audited as a failed handler. Opening the file is one read request on cloud storage; the form
    /// taking an <see cref="UploadEvent"/> opens nothing.</param>
    /// <param name="preCommit">Asked once the whole file has arrived and before anyone can see it, with the user, the path
    /// and the staged content. False refuses the upload and nothing is stored. When null, every upload is accepted.</param>
    /// <param name="onError">Told of an exception thrown by <paramref name="onUpload"/>, <paramref name="preCommit"/>, and of storage failures. When null, each one's type and stack trace, without its message, is
    /// written to standard error.</param>
    /// <param name="tls">The server's certificate for HTTPS; plain HTTP when null.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        Storage storage,
        Func<User, VirtualPath, Stream, Task> onUpload,
        TlsSettings? tls = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        Listen(port, identity, partners, new PartnerFolders(storage, partners), onUpload, tls, address, preCommit, onError);

    /// <inheritdoc cref="Listen(int, As2Identity, IReadOnlyList{As2Partner}, Storage, Func{User, VirtualPath, Stream, Task}, TlsSettings, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        Storage storage,
        Action<User, VirtualPath, Stream> onUpload,
        TlsSettings? tls = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        Listen(port, identity, partners, new PartnerFolders(storage, partners), onUpload, tls, address, preCommit, onError);

    /// <inheritdoc cref="Listen(int, As2Identity, IReadOnlyList{As2Partner}, Storage, Func{User, VirtualPath, Stream, Task}, TlsSettings, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        Storage storage,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        TlsSettings? tls = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        Listen(port, identity, partners, new PartnerFolders(storage, partners), onUpload, tls, address, preCommit, onError);

    /// <summary>
    /// Starts a server that takes signed and encrypted messages from the partners given, as their profiles say, at any
    /// path. Each partner's files go to the user the authenticator gives for a <see cref="PartnerCredential"/>, which
    /// configured users answer under the partner's name. Messages already received are remembered in memory only.
    /// </summary>
    /// <param name="port">The port; 0 picks a free one.</param>
    /// <param name="identity">Our name and keys.</param>
    /// <param name="partners">The partners.</param>
    /// <param name="auth">Decides where each partner's files live.</param>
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
    /// <param name="tls">The server's certificate for HTTPS; plain HTTP when null.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        IUserAuthenticator auth,
        Func<User, VirtualPath, Stream, Task> onUpload,
        TlsSettings? tls = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, identity, partners, auth, HandlerEvents.Create(onUpload, preCommit, onError), tls, address);

    /// <inheritdoc cref="Listen(int, As2Identity, IReadOnlyList{As2Partner}, IUserAuthenticator, Func{User, VirtualPath, Stream, Task}, TlsSettings, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        IUserAuthenticator auth,
        Action<User, VirtualPath, Stream> onUpload,
        TlsSettings? tls = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, identity, partners, auth, HandlerEvents.Create(onUpload, preCommit, onError), tls, address);

    /// <summary>
    /// The same server, told of each upload as an <see cref="UploadEvent"/>, which carries the file's details and the connection.
    /// </summary>
    /// <param name="port">The port; 0 picks a free one.</param>
    /// <param name="identity">Our name and keys.</param>
    /// <param name="partners">The partners.</param>
    /// <param name="auth">Decides where each partner's files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed; none when null.</param>
    /// <param name="preCommit">Asked once the whole file has arrived and before anyone can see it, with the user, the path
    /// and the staged content. False refuses the upload and nothing is stored. When null, every upload is accepted.</param>
    /// <param name="onError">Told of an exception thrown by <paramref name="onUpload"/>, <paramref name="preCommit"/> or
    /// <paramref name="auth"/>, and of storage failures. When null, each one's type and stack trace, without its message, is
    /// written to standard error.</param>
    /// <param name="tls">The server's certificate for HTTPS; plain HTTP when null.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    public static As2Server Listen(
        int port,
        As2Identity identity,
        IReadOnlyList<As2Partner> partners,
        IUserAuthenticator auth,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        TlsSettings? tls = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, identity, partners, auth, HandlerEvents.Create(onUpload, preCommit, onError), tls, address);

    private static As2Server StartWith(
        int port, As2Identity identity, IReadOnlyList<As2Partner> partners, IUserAuthenticator auth, TransferEvents events, TlsSettings? tls, IPAddress? address) =>
        Start(new As2ServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = auth, Events = events }),
            Identity = identity,
            Partners = partners,
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            Tls = tls,
            OnError = events.OnHandlerError ?? ErrorReport.ToStandardError,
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
    /// <summary>
    /// Serves until Ctrl+C or SIGTERM, until <paramref name="cancellationToken"/> is cancelled, or until the server is stopped
    /// some other way; then returns once it has stopped. A signal or the token stops it as <see cref="StopAsync"/> does, giving
    /// transfers in progress 10 seconds before they are cut off; a second signal ends the process. The signals are taken only
    /// while this is being awaited.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken = default) =>
        ServerRun.UntilStoppedAsync(StopAsync, _http.Stopping, cancellationToken);

    /// <summary>Stops, giving requests in progress 10 seconds.</summary>
    public async ValueTask DisposeAsync()
    {
        await _http.DisposeAsync().ConfigureAwait(false);
        await _handler.DisposeAsync().ConfigureAwait(false);
    }

    // Only the partners, each as a user of the storage. Made at the start, so that a name no directory can have fails there.
    private sealed class PartnerFolders : IUserAuthenticator
    {
        private readonly Dictionary<string, User> _users = new(StringComparer.Ordinal);

        public PartnerFolders(Storage storage, IReadOnlyList<As2Partner> partners)
        {
            ArgumentNullException.ThrowIfNull(storage);
            ArgumentNullException.ThrowIfNull(partners);
            foreach (As2Partner partner in partners)
            {
                string name = partner.UserName ?? partner.Name;
                _users[name] = new User(name, storage);
            }
        }

        public ValueTask<User?> AuthenticateAsync(Credential credential, TransferConnection connection, CancellationToken cancellationToken) =>
            new(credential is PartnerCredential { UserName: { } name } ? _users.GetValueOrDefault(name) : null);
    }
}
