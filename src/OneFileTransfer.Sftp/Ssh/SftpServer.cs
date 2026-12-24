using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Text;
using RecursiveAI.OneCrypto.Keys;
using RecursiveAI.OneFileTransfer.Events;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Users;
using RecursiveAI.OneSsh;
using RecursiveAI.OneSsh.Server;

namespace RecursiveAI.OneFileTransfer.Sftp;

/// <summary>
/// An SFTP server over SSH, on a <see cref="TransferHost"/>. It accepts connections from the moment it is created. Clients log
/// in with a password or a public key and get the <c>sftp</c> subsystem and nothing else: no shell, command, terminal or
/// forwarding.
/// </summary>
public sealed class SftpServer : IAsyncDisposable
{
    private const string Subsystem = "sftp";

    // How long a client gets to take its last replies and leave once the server is stopping.
    private static readonly TimeSpan Farewell = TimeSpan.FromSeconds(1);

    private readonly Socket _listener;
    private readonly SshServerSettings _ssh;
    private readonly CancellationTokenSource _stopping = new();
    private readonly CancellationTokenSource _abort = new();
    private readonly ConcurrentDictionary<Connection, Task> _connections = new();

    // Set for everything that runs on behalf of one connection, which is how the SSH callbacks find it.
    private readonly AsyncLocal<Connection?> _current = new();
    private readonly Task _accepting;

    private SftpServer(SftpServerSettings settings, TransferHost host, Socket listener)
    {
        Settings = settings;
        Host = host;
        _listener = listener;
        LocalEndPoint = (IPEndPoint)listener.LocalEndPoint!;
        _ssh = new SshServerSettings
        {
            HostKeys = settings.HostKeys,
            Authenticator = new Authenticator(this),
            Policy = new SshSessionPolicy { Subsystems = [Subsystem] },
            Subsystems = ImmutableDictionary<string, SshSessionHandler>.Empty.Add(Subsystem, ServeSftpAsync),
            AdmitConnection = (info, _) => new(Admit(info)),
            Limits = SshLimits.Default with { AuthenticationTimeout = host.Limits.LoginTimeout },
            ServerLimits = new SshServerLimits
            {
                MaxConnections = host.Limits.MaxConnections,

                // The SSH layer would by default drop new connections at random once a few have not logged in, whoever
                // they are from, so one address could turn everybody away. The limits above are the ones that apply.
                MaxStartupsBegin = host.Limits.MaxConnections,
                MaxStartupsFull = host.Limits.MaxConnections,

                // The limit on logins in progress from one address is the host's too.
                MaxStartupsPerSource = host.Limits.MaxConnections,
                MaxSessionsPerPrincipal = host.Limits.MaxSessionsPerUser,
            },
            Audit = new NegotiationAudit(this, settings.SshAudit),
        };
        _accepting = AcceptAsync();
    }

    /// <summary>
    /// The host this server logs users in on, its own when it was started with <c>Listen</c>. Use it to end a user's sessions
    /// (<see cref="TransferHost.EndSessionsAsync"/>).
    /// </summary>
    public TransferHost Host { get; }

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint { get; }

    private SftpServerSettings Settings { get; }


    /// <summary>
    /// Starts a server as the form taking a key does, with its host key kept in a file.
    /// </summary>
    /// <param name="port">The port, 22 by convention; 0 picks a free one.</param>
    /// <param name="hostKeyPath">The file of the key the server proves itself with. If there is no file, a new key is made
    /// and written there, readable by its owner only; see <see cref="SftpHostKey.LoadOrCreate"/>.</param>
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
    /// <exception cref="InvalidDataException">The file is there and is not a private key.</exception>
    public static SftpServer Listen(
        int port,
        string hostKeyPath,
        IUserAuthenticator auth,
        Func<User, VirtualPath, Stream, Task> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        Listen(port, SftpHostKey.LoadOrCreate(hostKeyPath), auth, onUpload, address, preCommit, onError);

    /// <inheritdoc cref="Listen(int, string, IUserAuthenticator, Func{User, VirtualPath, Stream, Task}, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static SftpServer Listen(
        int port,
        string hostKeyPath,
        IUserAuthenticator auth,
        Action<User, VirtualPath, Stream> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        Listen(port, SftpHostKey.LoadOrCreate(hostKeyPath), auth, onUpload, address, preCommit, onError);

    /// <inheritdoc cref="Listen(int, string, IUserAuthenticator, Func{User, VirtualPath, Stream, Task}, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static SftpServer Listen(
        int port,
        string hostKeyPath,
        IUserAuthenticator auth,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        Listen(port, SftpHostKey.LoadOrCreate(hostKeyPath), auth, onUpload, address, preCommit, onError);

    /// <summary>
    /// Starts an SFTP server with the default limits. Other events, limits and audit are set through <see cref="Start"/>.
    /// </summary>
    /// <param name="port">The port, 22 by convention; 0 picks a free one.</param>
    /// <param name="hostKey">The key the server proves itself with: Ed25519, ECDSA or RSA. A client remembers it, so it has
    /// to stay the same from run to run; the form taking a path sees to that. The server does not dispose it.</param>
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
    public static SftpServer Listen(
        int port,
        ISigningKey hostKey,
        IUserAuthenticator auth,
        Func<User, VirtualPath, Stream, Task> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, hostKey, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    /// <inheritdoc cref="Listen(int, ISigningKey, IUserAuthenticator, Func{User, VirtualPath, Stream, Task}, IPAddress, Func{User, VirtualPath, Stream, Task{bool}}, Action{Exception})"/>
    public static SftpServer Listen(
        int port,
        ISigningKey hostKey,
        IUserAuthenticator auth,
        Action<User, VirtualPath, Stream> onUpload,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, hostKey, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    /// <summary>
    /// The same server, told of each upload as an <see cref="UploadEvent"/>, which carries the file's details and the connection.
    /// </summary>
    /// <param name="port">The port, 22 by convention; 0 picks a free one.</param>
    /// <param name="hostKey">The key the server proves itself with: Ed25519, ECDSA or RSA. A client remembers it, so it has
    /// to stay the same from run to run; the form taking a path sees to that. The server does not dispose it.</param>
    /// <param name="auth">Decides who may log in and where their files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed; none when null.</param>
    /// <param name="preCommit">Asked once the whole file has arrived and before anyone can see it, with the user, the path
    /// and the staged content. False refuses the upload and nothing is stored. When null, every upload is accepted.</param>
    /// <param name="onError">Told of an exception thrown by <paramref name="onUpload"/>, <paramref name="preCommit"/> or
    /// <paramref name="auth"/>, and of storage failures. When null, each one's type and stack trace, without its message, is
    /// written to standard error.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    public static SftpServer Listen(
        int port,
        ISigningKey hostKey,
        IUserAuthenticator auth,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null,
        Func<User, VirtualPath, Stream, Task<bool>>? preCommit = null,
        Action<Exception>? onError = null) =>
        StartWith(port, hostKey, auth, HandlerEvents.Create(onUpload, preCommit, onError), address);

    private static SftpServer StartWith(int port, ISigningKey hostKey, IUserAuthenticator auth, TransferEvents events, IPAddress? address) =>
        Start(new SftpServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = auth, Events = events }),
            EndPoint = new IPEndPoint(address ?? (Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any), port),
            HostKeys = [new SshHostKey(hostKey)],
        });

    /// <summary>Starts a server.</summary>
    /// <exception cref="ArgumentException">There is no host or no host key, or a channel setting is out of range.</exception>
    /// <exception cref="SocketException">The address cannot be listened on.</exception>
    public static SftpServer Start(SftpServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.EndPoint);
        if (settings.Host is not { } host)
        {
            throw new ArgumentException("A server needs a transfer host.", nameof(settings));
        }

        if (settings.HostKeys.IsDefaultOrEmpty)
        {
            throw new ArgumentException("A server needs a host key.", nameof(settings));
        }

        settings.Validate();
        var listener = new Socket(settings.EndPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (settings.EndPoint.Address.Equals(IPAddress.IPv6Any))
            {
                listener.DualMode = true;
            }

            listener.Bind(settings.EndPoint);
            listener.Listen(512);
            return new SftpServer(settings, host, listener);
        }
        catch
        {
            listener.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Stops accepting and ends each session once it has no file or directory open and nothing outstanding; a session that
    /// closed an upload less than two seconds before that is left until then, so that the client can still rename it. Transfers in
    /// progress are allowed to finish until <paramref name="cancellationToken"/> is cancelled, after which they are cut off
    /// (uploads are kept for resume where the settings and the storage target allow). Returns when every connection has ended
    /// and every session is closed.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        await _stopping.CancelAsync().ConfigureAwait(false);
        _listener.Dispose();
        await _accepting.ConfigureAwait(false);
        foreach (Connection connection in _connections.Keys)
        {
            connection.Stop();
        }

        using (cancellationToken.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), _abort))
        {
            await Task.WhenAll(_connections.Values).ConfigureAwait(false);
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

    /// <summary>Stops at once: every session is ended and transfers in progress are cut off.</summary>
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

            IPEndPoint? remote;
            try
            {
                remote = (IPEndPoint?)socket.RemoteEndPoint;
                socket.NoDelay = true;
            }
            catch (SocketException)
            {
                socket.Dispose();
                continue;
            }

            var connection = new Connection(remote, _abort.Token);
            var listed = new TaskCompletionSource();
            _connections[connection] = ServeAsync(connection, socket, listed.Task);
            listed.SetResult();
        }
    }

    private async Task ServeAsync(Connection connection, Socket socket, Task listed)
    {
        // Leave the accept loop, and do not remove the entry before it has been added.
        await listed.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
        _current.Value = connection;
        try
        {
            connection.Socket = socket;
            using var transport = new NetworkStream(socket, ownsSocket: true);
            // Returns once the connection's channels have ended and every session opened for it is closed.
            await SshServer.ServeAsync(transport, _ssh, connection.RemoteEndPoint, connection.Closing).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // The peer went away, broke the protocol or was cut off. It ends this connection and nothing else.
        }

        // Keys offered by a client that never logged in count now.
        connection.Exchange?.Dispose();
        connection.Dispose();
        _connections.TryRemove(connection, out _);
    }

    // Called before a byte is exchanged: the connection takes its identity, and the host's connection limits are applied.
    private IDisposable? Admit(SshConnectionInfo info)
    {
        Connection connection = _current.Value!;
        Socket socket = connection.Socket!;
        var peer = new TransferConnection(Subsystem, connection.RemoteEndPoint, isEncrypted: true)
        {
            ConnectionId = info.ConnectionId,
            IsGone = () => SocketAbort.IsClosedByPeer(socket),
            Arrived = Host.Time.GetTimestamp(),
        };
        connection.Peer = peer;
        connection.Exchange = Host.BeginLoginExchange(peer);
        try
        {
            return Host.OpenConnection(peer);
        }
        catch (LimitExceededException)
        {
            return null;
        }
    }

    private async Task<int> ServeSftpAsync(SshSessionContext session, CancellationToken cancellationToken)
    {
        Connection connection = _current.Value!;
        var transfer = (TransferSession)session.Principal.State!;
        if (!connection.TryBeginChannel())
        {
            return 1;
        }

        try
        {
            await SftpServerChannel.ServeAsync(
                transfer, session.StandardInput, session.StandardOutput, Settings, _stopping.Token, cancellationToken).ConfigureAwait(false);
            return 0;
        }
        finally
        {
            connection.EndChannel(Settings.IdleTimeout);
        }
    }

    // The key exchange comes before the login, so the login's audit record can say what was agreed. Every record goes on to
    // the application's sink.
    private sealed class NegotiationAudit(SftpServer server, ISshAuditSink? next) : ISshAuditSink
    {
        public void Record(SshAuditEvent auditEvent)
        {
            if (auditEvent is SshKeyExchangeAudit { IsInitial: true, Transport.Algorithms: var agreed }
                && server._current.Value?.Peer is { } peer)
            {
                string mac = agreed.MacClientToServer is { } name ? " " + name : "";
                peer.Negotiated = $"{agreed.KeyExchange} {agreed.HostKey} {agreed.CipherClientToServer}{mac}";
            }

            next?.Record(auditEvent);
        }
    }

    // What one TCP connection has going on. Its token cuts it off: when the server is disposed, when no SFTP channel has been
    // open for the idle timeout, or when the server is stopping and there is nothing left to finish.
    private sealed class Connection : IDisposable
    {
        private static readonly TimeSpan LongestTimer = TimeSpan.FromDays(30);

        private readonly Lock _lock = new();
        private readonly CancellationTokenSource _closing;
        private int _channels;
        private bool _served;
        private bool _stopping;

        public Connection(IPEndPoint? remoteEndPoint, CancellationToken abort)
        {
            RemoteEndPoint = remoteEndPoint;
            _closing = CancellationTokenSource.CreateLinkedTokenSource(abort);
            Closing = _closing.Token;
        }

        public IPEndPoint? RemoteEndPoint { get; }

        public Socket? Socket { get; set; }

        // Set when the connection is admitted, before anyone can try to log in.
        public LoginExchange? Exchange { get; set; }

        public TransferConnection? Peer { get; set; }

        public CancellationToken Closing { get; }

        public void LoggedIn(TimeSpan idleTimeout)
        {
            lock (_lock)
            {
                if (_channels == 0 && !_stopping)
                {
                    CloseAfter(idleTimeout);
                }
            }
        }

        public bool TryBeginChannel()
        {
            lock (_lock)
            {
                if (_stopping)
                {
                    return false;
                }

                _channels++;
                _served = true;
                CloseAfter(Timeout.InfiniteTimeSpan);
                return true;
            }
        }

        public void EndChannel(TimeSpan idleTimeout)
        {
            lock (_lock)
            {
                if (--_channels == 0)
                {
                    CloseAfter(_stopping ? Farewell : idleTimeout);
                }
            }
        }

        // The user's sessions were ended: the transport goes, whatever it was doing.
        public void Cut()
        {
            lock (_lock)
            {
                try
                {
                    _ = _closing.CancelAsync();
                }
                catch (ObjectDisposedException)
                {
                    // Already over.
                }
            }
        }

        public void Stop()
        {
            lock (_lock)
            {
                _stopping = true;
                if (_channels == 0)
                {
                    CloseAfter(_served ? Farewell : TimeSpan.Zero);
                }
            }
        }

        public void Dispose()
        {
            lock (_lock)
            {
                _closing.Dispose();
            }
        }

        private void CloseAfter(TimeSpan delay)
        {
            // A timer takes at most about seven weeks.
            if (delay > LongestTimer)
            {
                delay = LongestTimer;
            }

            try
            {
                _closing.CancelAfter(delay);
            }
            catch (ObjectDisposedException)
            {
                // The connection is over; a late callback has nothing to close.
            }
        }
    }

    // Turns SSH authentication attempts into logins on the host, which applies the back-off and writes the audit records.
    private sealed class Authenticator(SftpServer server) : ISshAuthenticator
    {
        private static readonly UTF8Encoding StrictUtf8 = new(false, true);

        private const byte UserPresent = 0x01;

        public ImmutableArray<string> Methods => ["publickey", "password"];

        public async ValueTask<SshAuthenticationResult> AuthenticateAsync(SshAuthenticationAttempt attempt, CancellationToken cancellationToken)
        {
            Connection connection = server._current.Value!;
            if (attempt.UserName.Length == 0)
            {
                return SshAuthenticationResult.Reject;
            }

            try
            {
                switch (attempt)
                {
                    case SshPasswordAttempt { NewPassword: null } password:
                        return await LoginAsync(
                            connection, new PasswordCredential(attempt.UserName, StrictUtf8.GetString(password.Password.Span)), cancellationToken).ConfigureAwait(false);

                    // User certificates are not accepted: nothing here checks their authority or validity.
                    case SshPublicKeyAttempt { Certificate: null } key:
                        var credential = new PublicKeyCredential(attempt.UserName, key.Algorithm, key.PublicKey.Blob);
                        if (key.IsSignatureVerified)
                        {
                            // PROTOCOL.u2f: a security key signs that its user touched it. The SSH server refuses a signature
                            // without that whatever is answered here, but only after the answer, so nobody is logged in first.
                            if (key.SecurityKeyFlags is { } flags && (flags & UserPresent) == 0)
                            {
                                connection.Exchange!.RefusePublicKey(attempt.UserName);
                                return SshAuthenticationResult.Reject;
                            }

                            return await LoginAsync(connection, credential, cancellationToken).ConfigureAwait(false);
                        }

                        // A query: the client has proved nothing yet, so nothing is opened for it.
                        return await connection.Exchange!.CheckPublicKeyAsync(credential, cancellationToken).ConfigureAwait(false)
                            ? SshAuthenticationResult.Accept(new SshPrincipal(attempt.UserName))
                            : SshAuthenticationResult.Reject;

                    default:
                        return SshAuthenticationResult.Reject;
                }
            }
            catch (Exception e) when (e is AuthenticationFailedException or LimitExceededException or DecoderFallbackException)
            {
                return SshAuthenticationResult.Reject;
            }
        }

        private async ValueTask<SshAuthenticationResult> LoginAsync(Connection connection, Credential credential, CancellationToken cancellationToken)
        {
            // The SSH server disposes the session once, when the connection has ended and its handlers have returned.
            TransferSession session = await connection.Exchange!.LoginAsync(credential, cancellationToken).ConfigureAwait(false);
            // The registration lasts as long as the session, which the SSH server keeps to the end of the connection.
            session.Ended.UnsafeRegister(static state => ((Connection)state!).Cut(), connection);
            connection.LoggedIn(server.Settings.IdleTimeout);
            return SshAuthenticationResult.Accept(new SshPrincipal(credential.UserName!) { State = session });
        }
    }
}
