using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using RecursiveAI.OneFileTransfer.Sessions;
using RecursiveAI.OneFileTransfer.Tls;

namespace RecursiveAI.OneFileTransfer.Http;

/// <summary>What an <see cref="HttpServer"/> is made of.</summary>
public sealed record HttpServerSettings
{
    /// <summary>Supplies the limits and counts the connections.</summary>
    public required TransferHost Host { get; init; }

    // An XML document to send with the refusal of a request head that cannot be read, given why; the handler never sees such a
    // request. Without one the reply has no body.
    internal Func<string, byte[]>? RefusalDocument { get; init; }

    /// <summary>Serves the requests. It is responsible for authentication: nothing here does it unasked.</summary>
    public required HttpHandler Handler { get; init; }

    /// <summary>Where to listen; port 0 picks a free port.</summary>
    public required IPEndPoint EndPoint { get; init; }

    /// <summary>The TLS setup, or null (the default) for plaintext. The server does not dispose it.</summary>
    public TlsSettings? Tls { get; init; }

    /// <summary>The protocol name in audit events about connections; <c>http</c>.</summary>
    public string Protocol { get; init; } = "http";

    /// <summary>
    /// The host names requests may be addressed to, without ports (an IPv6 address in brackets); any other gets 421. Null (the
    /// default) accepts any name. Set it when a browser could be tricked into reaching the server under another name.
    /// </summary>
    public IReadOnlyCollection<string>? AllowedHosts { get; init; }

    /// <summary>
    /// Told of failures that are not the peer's doing: a handler or storage error, or a failure to accept connections. It runs
    /// on the thread of the failure and should return quickly.
    /// </summary>
    public Action<Exception>? OnError { get; init; }
}

/// <summary>
/// A small HTTP/1.1 server (RFC 9110, RFC 9112) over TCP and TLS: persistent connections, chunked bodies with trailers,
/// <c>Expect: 100-continue</c> and any method. Requests whose framing could be read two ways are refused and the connection
/// closed. Limits come from the host's <see cref="Limits.TransferLimits"/>.
/// </summary>
public sealed class HttpServer : IAsyncDisposable
{
    private static readonly TimeSpan DisposeGrace = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan AbortWait = TimeSpan.FromSeconds(5);

    private readonly Socket _listener;
    private readonly ConcurrentDictionary<Http1Connection, Task> _connections = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly CancellationTokenSource _abort = new();
    private readonly Lock _lock = new();
    private long _idleStamp;
    private Task _accepting = Task.CompletedTask;
    private Task? _stopped;

    private HttpServer(HttpServerSettings settings, Socket listener)
    {
        Settings = settings;
        _listener = listener;
        LocalEndPoint = (IPEndPoint)listener.LocalEndPoint!;
    }

    /// <summary>Where the server listens.</summary>
    public IPEndPoint LocalEndPoint { get; }

    internal HttpServerSettings Settings { get; }

    internal CancellationToken Stopping => _stopping.Token;

    internal CancellationToken Aborting => _abort.Token;

    /// <summary>Binds and starts serving.</summary>
    /// <exception cref="SocketException">The address cannot be used.</exception>
    public static HttpServer Listen(HttpServerSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(settings.Host);
        ArgumentNullException.ThrowIfNull(settings.Handler);
        ArgumentNullException.ThrowIfNull(settings.EndPoint);
        ArgumentException.ThrowIfNullOrEmpty(settings.Protocol);

        var listener = new Socket(settings.EndPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (settings.EndPoint.Address.Equals(IPAddress.IPv6Any))
            {
                listener.DualMode = true;
            }

            listener.Bind(settings.EndPoint);
            listener.Listen(512);
        }
        catch
        {
            listener.Dispose();
            throw;
        }

        var server = new HttpServer(settings, listener);
        server._accepting = Task.Run(server.AcceptAsync);
        return server;
    }

    /// <summary>
    /// Stops accepting, closes idle connections and waits for the requests in progress, each of which closes its connection.
    /// Cancelling the token cuts off whatever is left.
    /// </summary>
    public Task StopAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _stopped ??= StopCoreAsync();
        }

        return WaitOrAbortAsync(_stopped, cancellationToken);
    }
    /// <summary>
    /// Serves until Ctrl+C or SIGTERM, until <paramref name="cancellationToken"/> is cancelled, or until the server is stopped
    /// some other way; then returns once it has stopped. A signal or the token stops it as <see cref="StopAsync"/> does, giving
    /// transfers in progress 10 seconds before they are cut off; a second signal ends the process. The signals are taken only
    /// while this is being awaited.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken = default) =>
        ServerRun.UntilStoppedAsync(StopAsync, Stopping, cancellationToken);

    /// <summary>Stops, giving requests in progress 10 seconds.</summary>
    public async ValueTask DisposeAsync()
    {
        using var grace = new CancellationTokenSource(DisposeGrace);
        await StopAsync(grace.Token).ConfigureAwait(false);
    }

    internal void Report(Exception error)
    {
        try
        {
            Settings.OnError?.Invoke(error);
        }
        catch (Exception)
        {
            // There is nowhere left to report to.
        }
    }

    private async Task WaitOrAbortAsync(Task stopped, CancellationToken cancellationToken)
    {
        try
        {
            await stopped.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            await _abort.CancelAsync().ConfigureAwait(false);
            foreach (Http1Connection connection in _connections.Keys)
            {
                connection.Abort();
            }

            // A handler that ignores cancellation is left behind.
            await Task.WhenAny(stopped, Task.Delay(AbortWait, CancellationToken.None)).ConfigureAwait(false);
        }
    }

    private async Task StopCoreAsync()
    {
        await _stopping.CancelAsync().ConfigureAwait(false);
        _listener.Dispose();
        await _accepting.ConfigureAwait(false);
        await Task.WhenAll(_connections.Values).ConfigureAwait(false);
    }

    // Some clients, the Windows WebDAV client among them, open a new connection for most requests and leave the old ones
    // open. At a connection limit, the one that has waited longest for its next request from the same address makes way
    // (RFC 9112 section 9.5 lets a server close an idle connection at any time).
    private bool CloseOldestIdle(IPEndPoint? remote)
    {
        if (remote is null)
        {
            return false;
        }

        string address = LoginThrottle.AddressKey(remote.Address);
        while (true)
        {
            Http1Connection? oldest = null;
            long since = long.MaxValue;
            foreach (Http1Connection connection in _connections.Keys)
            {
                if (connection.IdleSince is var idle and not 0 && idle < since
                    && LoginThrottle.AddressKey(connection.RemoteEndPoint!.Address) == address)
                {
                    (oldest, since) = (connection, idle);
                }
            }

            if (oldest is null)
            {
                return false;
            }

            // False when a request arrived on it meanwhile: look again.
            if (oldest.TryCloseIdle())
            {
                return true;
            }
        }
    }

    // The order in which connections fell idle.
    internal long NextIdleStamp() => Interlocked.Increment(ref _idleStamp);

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
            catch (SocketException e)
            {
                if (_stopping.IsCancellationRequested)
                {
                    return;
                }

                // Out of descriptors, for one: wait rather than spin.
                Report(e);
                await Task.Delay(100, CancellationToken.None).ConfigureAwait(false);
                continue;
            }

            IDisposable? lease = null;
            try
            {
                var remote = (IPEndPoint?)socket.RemoteEndPoint;
                var peer = new TransferConnection(Settings.Protocol, remote, Settings.Tls is not null);
                lease = Settings.Host.TryOpenConnection(peer)
                    ?? (CloseOldestIdle(remote) ? Settings.Host.TryOpenConnection(peer) : null)
                    ?? Settings.Host.OpenConnection(peer); // Audits the refusal and throws.
                var connection = new Http1Connection(this, socket, lease, remote);

                // Listed before it runs, so that it cannot finish before it is listed.
                var start = new Task<Task>(connection.RunAsync);
                Task running = start.Unwrap();
                _connections[connection] = running;
                _ = running.ContinueWith(
                    (_, state) => _connections.TryRemove((Http1Connection)state!, out Task? _),
                    connection,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default);
                start.Start(TaskScheduler.Default);
            }
            catch (Exception e)
            {
                socket.Dispose();
                lease?.Dispose();
                if (e is not (LimitExceededException or SocketException))
                {
                    Report(e);
                }
            }
        }
    }
}
