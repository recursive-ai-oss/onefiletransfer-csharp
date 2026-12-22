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

    /// <summary>The address and port being listened on.</summary>
    public IPEndPoint LocalEndPoint { get; }

    internal FtpServerSettings Settings { get; }

    /// <summary>
    /// Starts an FTPS server: explicit TLS (<c>AUTH TLS</c>), protected data connections only, no anonymous logins.
    /// </summary>
    /// <param name="port">The port, 21 by convention; 0 picks a free one.</param>
    /// <param name="tls">The server's certificate.</param>
    /// <param name="authenticator">Decides who may log in and where their files live.</param>
    /// <param name="onUpload">Called once for each upload, after the file is committed.</param>
    /// <param name="address">The address to listen on; all addresses when null.</param>
    /// <exception cref="SocketException">The port cannot be listened on.</exception>
    public static FtpServer Listen(
        int port,
        TlsSettings tls,
        IUserAuthenticator authenticator,
        Func<UploadEvent, CancellationToken, ValueTask>? onUpload = null,
        IPAddress? address = null) =>
        Start(new FtpServerSettings
        {
            Host = new TransferHost(new TransferHostSettings { Authenticator = authenticator, Events = new TransferEvents { OnUpload = onUpload } }),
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
