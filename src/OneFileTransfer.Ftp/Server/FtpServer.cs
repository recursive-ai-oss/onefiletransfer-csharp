using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Ftp.Server;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;
using RecursiveAI.OneFileTransfer.Users;

namespace RecursiveAI.OneFileTransfer.Ftp;

/// <summary>An FTP and FTPS server over a <see cref="TransferHost"/>. It accepts connections from the moment it is created.</summary>
public sealed class FtpServer : IAsyncDisposable
{
    private readonly Socket _listener;
    private readonly CancellationTokenSource _stopping = new();
    private readonly CancellationTokenSource _abort = new();
    private readonly ConcurrentDictionary<Task, byte> _connections = new();
    private readonly Task _accepting;

    private FtpServer(FtpServerSettings settings, Socket listener)
    {
        Settings = settings;
        _listener = listener;
        LocalEndPoint = (IPEndPoint)listener.LocalEndPoint!;
        _accepting = AcceptAsync();
    }

    /// <summary>
    /// The host this server logs users in on, its own when it was started with <c>Listen</c>. Use it to end a user's sessions
    /// (<see cref="TransferHost.EndSessionsAsync"/>).
    /// </summary>
    public TransferHost Host => Settings.Host;

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint { get; }

    internal FtpServerSettings Settings { get; }

    /// <summary>
    /// Starts an FTPS server: explicit TLS (<c>AUTH TLS</c>), protected data connections only, no anonymous logins. Other
    /// events, limits and audit are set through <see cref="Start"/>.
    /// </summary>
    /// <param name="port">The port, 21 by convention; 0 picks a free one.</param>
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
    public static FtpServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator auth,
        Func<User, VirtualPath, Stream, Task> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, tls, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    /// <inheritdoc cref="Listen(int, TlsSettings, IUserAuthenticator, Func{User, VirtualPath, Stream, Task}, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static FtpServer Listen(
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
    /// <param name="port">The port, 21 by convention; 0 picks a free one.</param>
    /// <param name="tls">The server's certificate.</param>
    /// <param name="auth">Decides who may log in and where their files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed; none when null.</param>
    /// <param name="preCommit">Asked once the whole file has arrived and before anyone can see it, with the user, the path
    /// and the staged content. False refuses the upload and nothing is stored. When null, every upload is accepted.</param>
    /// <param name="onError">Told of an exception thrown by <paramref name="onUpload"/>, <paramref name="preCommit"/> or
    /// <paramref name="auth"/>, and of storage failures. When null, each one's type and stack trace, without its message, is
    /// written to standard error.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    public static FtpServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator auth,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, tls, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    private static FtpServer StartWith(int port, TlsSettings tls, IUserAuthenticator auth, TransferEvents events, IPAddress? address) =>
        Start(new FtpServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = auth, Events = events }),
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            Tls = tls,
        });

    /// <summary>Starts a server.</summary>
    /// <exception cref="ArgumentException">The settings contradict each other.</exception>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    public static FtpServer Start(FtpServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Host);
        ArgumentNullException.ThrowIfNull(settings.EndPoint);
        if (settings.ImplicitTls && settings.Tls is null)
        {
            throw new ArgumentException("Implicit FTPS needs TLS settings.", nameof(settings));
        }

        if (settings.PassivePorts is { } ports && (ports.First < 1 || ports.Last > IPEndPoint.MaxPort || ports.Last < ports.First))
        {
            throw new ArgumentException("The passive port range is empty or out of bounds.", nameof(settings));
        }

        if (settings.PublicAddress is { AddressFamily: not AddressFamily.InterNetwork })
        {
            throw new ArgumentException("The public address must be an IPv4 address.", nameof(settings));
        }

        var listener = new Socket(settings.EndPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (settings.EndPoint.Address.Equals(IPAddress.IPv6Any))
            {
                listener.DualMode = true;
            }

            listener.Bind(settings.EndPoint);
            listener.Listen(512);
            return new FtpServer(settings, listener);
        }
        catch
        {
            listener.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Stops accepting and closes idle connections with reply 421; transfers in progress are allowed to finish until
    /// <paramref name="cancellationToken"/> is cancelled, after which they are cut off (uploads are kept for resume where the
    /// storage target can). For two seconds after its last transfer a client may still ask for a file's size or times, or set
    /// them, before being told 421. Returns when every connection has ended.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _stopping.CancelAsync().ConfigureAwait(false);
        _listener.Dispose();
        await _accepting.ConfigureAwait(false);
        using (cancellationToken.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), _abort))
        {
            await Task.WhenAll(_connections.Keys).ConfigureAwait(false);
        }
    }
    /// <summary>
    /// Serves until Ctrl+C or SIGTERM, until <paramref name="cancellationToken"/> is cancelled, or until the server is stopped
    /// some other way; then returns once it has stopped. A signal or the token stops it as <see cref="StopAsync"/> does, giving
    /// transfers in progress 10 seconds before they are cut off; a second signal ends the process. The signals are taken only
    /// while this is being awaited.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken = default) =>
        ServerRun.UntilStoppedAsync(StopAsync, _stopping.Token, cancellationToken);

    /// <summary>Stops at once: transfers in progress are cut off.</summary>
    public async ValueTask DisposeAsync()
    {
        await _abort.CancelAsync().ConfigureAwait(false);
        await StopAsync().ConfigureAwait(false);
    }

    private async Task AcceptAsync()
    {
        while (!_stopping.IsCancellationRequested)
        {
            Socket socket;
            try
            {
                socket = await _listener.AcceptAsync(_stopping.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                if (_stopping.IsCancellationRequested)
                {
                    return;
                }

                // Out of descriptors or a connection reset while queued: carry on without spinning.
                await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
                continue;
            }

            Task connection = Task.Run(() => ServeAsync(socket), CancellationToken.None);
            _connections.TryAdd(connection, 0);
            _ = connection.ContinueWith(
                static (done, state) => ((ConcurrentDictionary<Task, byte>)state!).TryRemove(done, out _),
                _connections,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private async Task ServeAsync(Socket socket)
    {
        using (socket)
        {
            try
            {
                var connection = new FtpServerConnection(this, socket, _stopping.Token, _abort.Token);
                await using (connection.ConfigureAwait(false))
                {
                    await connection.RunAsync().ConfigureAwait(false);
                }
            }
            catch (Exception)
            {
                // The peer went away, stalled or failed the handshake, or the server is stopping. Whatever it was, it ends
                // this connection and nothing else.
            }
        }
    }
}
